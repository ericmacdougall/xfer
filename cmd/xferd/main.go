// xferd is the unattended transfer daemon.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"xfer/internal/audit"
	"xfer/internal/config"
	"xfer/internal/daemon"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "version":
		fmt.Println("xferd", daemon.Version)
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		cfgPath := fs.String("config", "/etc/xfer/xferd.json", "config file")
		fs.Parse(os.Args[2:])
		cfg, err := config.Load(*cfgPath)
		die(err)
		log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := daemon.Run(ctx, cfg, log); err != nil {
			log.Error("xferd exited", "err", err.Error())
			os.Exit(1)
		}
	case "init":
		fs := flag.NewFlagSet("init", flag.ExitOnError)
		cfgPath := fs.String("config", "/etc/xfer/xferd.json", "config file")
		out := fs.String("token-out", "", "where to write the new admin token (mode 0600)")
		fs.Parse(os.Args[2:])
		if *out == "" {
			die(fmt.Errorf("--token-out is required"))
		}
		cfg, err := config.Load(*cfgPath)
		die(err)
		die(daemon.Init(cfg, *out))
		fmt.Println("admin token written to", *out)
	case "audit-verify":
		fs := flag.NewFlagSet("audit-verify", flag.ExitOnError)
		path := fs.String("file", "", "audit log path (default: <state_dir>/audit.log from --config)")
		cfgPath := fs.String("config", "/etc/xfer/xferd.json", "config file")
		fs.Parse(os.Args[2:])
		p := *path
		if p == "" {
			cfg, err := config.Load(*cfgPath)
			die(err)
			p = cfg.AuditLog
			if p == "" {
				p = cfg.StateDir + "/audit.log"
			}
		}
		n, err := audit.Verify(p)
		die(err)
		fmt.Printf("audit chain ok: %d events\n", n)
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		cfgPath := fs.String("config", "/etc/xfer/xferd.json", "config file")
		fs.Parse(os.Args[2:])
		cfg, err := config.Load(*cfgPath)
		die(err)
		a, err := daemon.Assemble(cfg, slog.Default())
		die(err)
		a.Engine.Close()
		a.Audit.Close()
		fmt.Println("config ok; mode:", a.Mode, "roots:", a.Guard.Roots())
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: xferd run|init|check|audit-verify|version [--config FILE]")
	os.Exit(2)
}

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "xferd:", err)
		os.Exit(1)
	}
}
