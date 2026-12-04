// xfer is the command-line client for xferd. Output is JSON so it is equally usable by scripts and by agents.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"xfer/internal/client"
)

type app struct {
	c      *client.Client
	server string
}

func defaultServer() string {
	if v := os.Getenv("XFER_SERVER"); v != "" {
		return v
	}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		if _, err := os.Stat(filepath.Join(d, "xfer", "xferd.sock")); err == nil {
			return "unix://" + filepath.Join(d, "xfer", "xferd.sock")
		}
	}
	return "unix:///run/xfer/xferd.sock"
}

func loadToken(file string) string {
	if v := os.Getenv("XFER_TOKEN"); v != "" && file == "" {
		return v
	}
	if file == "" {
		file = os.Getenv("XFER_TOKEN_FILE")
	}
	if file == "" {
		if h, err := os.UserConfigDir(); err == nil {
			file = filepath.Join(h, "xfer", "token")
		}
	}
	if st, err := os.Stat(file); err == nil && st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "xfer: token file %s is accessible to others (mode %o); refusing to use it\n", file, st.Mode().Perm())
		os.Exit(1)
	}
	b, _ := os.ReadFile(file)
	return strings.TrimSpace(string(b))
}

func out(v any) { b, _ := json.MarshalIndent(v, "", "  "); fmt.Println(string(b)) }

func die(err error) {
	var ae *client.APIError
	if errors.As(err, &ae) {
		b, _ := json.Marshal(map[string]any{"error": ae.Code, "message": ae.Message, "status": ae.Status})
		fmt.Fprintln(os.Stderr, string(b))
	} else {
		fmt.Fprintln(os.Stderr, "xfer:", err)
	}
	os.Exit(1)
}

func main() {
	args := os.Args[1:]
	g := flag.NewFlagSet("xfer", flag.ExitOnError)
	server := g.String("server", defaultServer(), "xferd address (unix:///path, tcp://host:port, https://host:port)")
	tokFile := g.String("token-file", "", "file with API token (default $XFER_TOKEN_FILE or ~/.config/xfer/token)")
	cert := g.String("cert", "", "client certificate (mTLS)")
	key := g.String("key", "", "client key (mTLS)")
	ca := g.String("ca", "", "CA file for the server certificate")
	g.Usage = usage
	g.Parse(args)
	rest := g.Args()
	if len(rest) == 0 {
		usage()
	}
	if rest[0] == "version" {
		fmt.Println("xfer 0.1.0")
		return
	}
	c, err := client.New(client.Opts{Server: *server, Token: loadToken(*tokFile), CertFile: *cert, KeyFile: *key, CAFile: *ca})
	if err != nil {
		die(err)
	}
	a := &app{c: c, server: *server}
	cmd, rest := rest[0], rest[1:]
	switch cmd {
	case "health":
		a.get("/healthz")
	case "whoami", "stats", "tools":
		a.get(map[string]string{"whoami": "/v1/whoami", "stats": "/v1/stats", "tools": "/v1/tools"}[cmd])
	case "ls":
		fs := flag.NewFlagSet("ls", flag.ExitOnError)
		st := fs.String("state", "", "filter by state")
		fs.Parse(rest)
		p := "/v1/transfers"
		if *st != "" {
			p += "?state=" + url.QueryEscape(*st)
		}
		a.get(p)
	case "status":
		a.get("/v1/transfers/" + need(rest, 0, "transfer id"))
	case "pause", "resume", "cancel":
		a.post("/v1/transfers/"+need(rest, 0, "transfer id")+"/"+cmd, nil)
	case "upload":
		a.upload(rest)
	case "download":
		a.download(rest)
	case "rm":
		a.rm(rest)
	case "watch":
		a.watch(rest)
	case "settings":
		a.settings(rest)
	case "token":
		a.token(rest)
	case "audit":
		fs := flag.NewFlagSet("audit", flag.ExitOnError)
		n := fs.Int("n", 50, "events")
		fs.Parse(rest)
		a.get(fmt.Sprintf("/v1/audit?n=%d", *n))
	case "mcp":
		a.mcp()
	default:
		usage()
	}
}

func need(args []string, i int, what string) string {
	if len(args) <= i || args[i] == "" {
		die(fmt.Errorf("missing %s", what))
	}
	return args[i]
}

func (a *app) get(p string) {
	var v any
	if _, err := a.c.Do("GET", p, nil, &v); err != nil {
		die(err)
	}
	out(v)
}

func (a *app) post(p string, body any) any { return a.postQ(p, body, false) }

func (a *app) postQ(p string, body any, quiet bool) any {
	var v any
	if _, err := a.c.Do("POST", p, body, &v); err != nil {
		die(err)
	}
	if !quiet {
		out(v)
	}
	return v
}

func (a *app) waitFor(id string) {
	for {
		var t map[string]any
		if _, err := a.c.Do("GET", "/v1/transfers/"+id, nil, &t); err != nil {
			die(err)
		}
		switch t["state"] {
		case "completed":
			out(t)
			return
		case "failed", "cancelled":
			out(t)
			os.Exit(1)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// splitArgs lets flags appear before or after the positional argument.
func splitArgs(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for len(args) > 0 {
		fs.Parse(args)
		args = fs.Args()
		if len(args) > 0 {
			pos = append(pos, args[0])
			args = args[1:]
		}
	}
	return pos
}

func (a *app) upload(args []string) {
	fs := flag.NewFlagSet("upload", flag.ExitOnError)
	name := fs.String("name", "", "remote name")
	exp := fs.Duration("expires", 0, "package lifetime, e.g. 72h")
	dry := fs.Bool("dry-run", false, "show the plan, change nothing")
	wait := fs.Bool("wait", false, "wait until finished")
	del := fs.Bool("delete-source", false, "delete the local file after a verified upload (needs delete scope)")
	yes := fs.Bool("yes-delete-source", false, "confirm --delete-source")
	idem := fs.String("idempotency-key", "", "dedupe key")
	chunk := fs.Int64("chunk-mb", 0, "chunk size in MiB")
	pos := splitArgs(fs, args)
	p, err := filepath.Abs(need(pos, 0, "file path"))
	if err != nil {
		die(err)
	}
	body := map[string]any{"kind": "upload", "path": p, "name": *name, "expires_in_s": int64(exp.Seconds()), "delete_source": *del, "confirm_delete_source": *yes, "idempotency_key": *idem, "chunk_size": *chunk << 20}
	path := "/v1/transfers"
	if *dry {
		path += "?dry_run=true"
	}
	v := a.postQ(path, body, *wait && !*dry)
	if *wait && !*dry {
		a.waitFor(v.(map[string]any)["id"].(string))
	}
}

func (a *app) download(args []string) {
	fs := flag.NewFlagSet("download", flag.ExitOnError)
	dir := fs.String("dir", ".", "destination directory")
	name := fs.String("name", "", "local file name (default: remote name)")
	over := fs.Bool("overwrite", false, "replace an existing file")
	dry := fs.Bool("dry-run", false, "")
	wait := fs.Bool("wait", false, "wait until finished")
	pos := splitArgs(fs, args)
	d, _ := filepath.Abs(*dir)
	path := "/v1/transfers"
	if *dry {
		path += "?dry_run=true"
	}
	v := a.postQ(path, map[string]any{"kind": "download", "object_id": need(pos, 0, "object id"), "dest_dir": d, "name": *name, "overwrite": *over}, *wait && !*dry)
	if *wait && !*dry {
		a.waitFor(v.(map[string]any)["id"].(string))
	}
}

func (a *app) rm(args []string) {
	fs := flag.NewFlagSet("rm", flag.ExitOnError)
	remote := fs.Bool("remote", false, "also delete the uploaded package (needs delete scope)")
	confirm := fs.String("confirm", "", "confirmation token from a previous attempt")
	yes := fs.Bool("yes", false, "perform both confirmation steps now")
	pos := splitArgs(fs, args)
	id := need(pos, 0, "transfer id")
	p := "/v1/transfers/" + id
	if *remote {
		p += "?remote=true"
	}
	if *remote && *confirm == "" {
		var v map[string]any
		_, err := a.c.Do("DELETE", p, nil, &v)
		var ae *client.APIError
		if errors.As(err, &ae) && ae.Status == 409 && ae.Raw["confirm_token"] != nil {
			if !*yes {
				out(ae.Raw)
				fmt.Fprintln(os.Stderr, "xfer: nothing deleted. Re-run with --confirm <confirm_token> (or --yes) to delete the remote package.")
				os.Exit(3)
			}
			*confirm = ae.Raw["confirm_token"].(string)
		} else if err != nil {
			die(err)
		}
	}
	if *confirm != "" {
		p += "&confirm=" + url.QueryEscape(*confirm)
	}
	if _, err := a.c.Do("DELETE", p, nil, nil); err != nil {
		die(err)
	}
	out(map[string]any{"removed": id, "remote": *remote})
}

func (a *app) watch(args []string) {
	sub := need(args, 0, "subcommand (add|ls|rm|enable|disable)")
	rest := args[1:]
	switch sub {
	case "ls":
		a.get("/v1/automations")
	case "rm":
		if _, err := a.c.Do("DELETE", "/v1/automations/"+need(rest, 0, "id"), nil, nil); err != nil {
			die(err)
		}
		out(map[string]any{"removed": rest[0]})
	case "enable", "disable":
		if _, err := a.c.Do("POST", "/v1/automations/"+need(rest, 0, "id")+"/"+sub, nil, nil); err != nil {
			die(err)
		}
		out(map[string]any{"ok": true})
	case "add":
		fs := flag.NewFlagSet("watch add", flag.ExitOnError)
		name := fs.String("name", "", "name")
		dir := fs.String("dir", "", "directory")
		rec := fs.Bool("recursive", false, "")
		inc := fs.String("include", "", "comma separated globs")
		exc := fs.String("exclude", "", "comma separated globs")
		stable := fs.Duration("stable-for", 5*time.Second, "file must be unchanged this long")
		iv := fs.Duration("interval", 2*time.Second, "poll interval")
		post := fs.String("post", "none", "none|move|delete")
		yes := fs.Bool("yes-delete-source", false, "confirm post=delete")
		fs.Parse(rest)
		d, _ := filepath.Abs(*dir)
		split := func(s string) []string {
			if s == "" {
				return nil
			}
			return strings.Split(s, ",")
		}
		a.post("/v1/automations", map[string]any{"name": *name, "dir": d, "recursive": *rec, "include": split(*inc), "exclude": split(*exc),
			"stable_for_s": stable.Seconds(), "interval_s": iv.Seconds(), "post": *post, "confirm_delete_source": *yes})
	default:
		die(fmt.Errorf("unknown watch subcommand %q", sub))
	}
}

func (a *app) settings(args []string) {
	fs := flag.NewFlagSet("settings", flag.ExitOnError)
	w := fs.Int("workers", -1, "")
	up := fs.Int64("up-bps", -1, "upload limit bytes/s (0 = unlimited)")
	down := fs.Int64("down-bps", -1, "download limit bytes/s")
	fs.Parse(args)
	if *w < 0 && *up < 0 && *down < 0 {
		a.get("/v1/settings")
		return
	}
	body := map[string]any{}
	if *w >= 0 {
		body["workers"] = *w
	}
	if *up >= 0 {
		body["upload_bps"] = *up
	}
	if *down >= 0 {
		body["download_bps"] = *down
	}
	var v any
	if _, err := a.c.Do("PUT", "/v1/settings", body, &v); err != nil {
		die(err)
	}
	out(v)
}

func (a *app) token(args []string) {
	switch need(args, 0, "subcommand (create|ls|revoke)") {
	case "ls":
		a.get("/v1/tokens")
	case "revoke":
		if _, err := a.c.Do("DELETE", "/v1/tokens/"+need(args, 1, "id"), nil, nil); err != nil {
			die(err)
		}
		out(map[string]any{"revoked": args[1]})
	case "create":
		fs := flag.NewFlagSet("token create", flag.ExitOnError)
		label := fs.String("label", "", "")
		scopes := fs.String("scopes", "read", "comma separated: read,transfer,automation,settings,delete,admin,privileged")
		ttl := fs.Duration("ttl", 0, "")
		dry := fs.Bool("dry-run-only", false, "agent-safe: the token can only read and plan")
		rate := fs.Float64("rate", 0, "requests per second")
		fs.Parse(args[1:])
		a.post("/v1/tokens", map[string]any{"label": *label, "scopes": strings.Split(*scopes, ","), "ttl_s": int64(ttl.Seconds()), "dry_run_only": *dry, "rate_per_sec": *rate})
	default:
		die(errors.New("unknown token subcommand"))
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: xfer [--server ADDR] [--token-file F] <command>

  upload FILE [--name N --expires 72h --dry-run --wait --chunk-mb N]
  download OBJECT_ID --dir D [--name N --overwrite --wait]
  ls [--state S] | status ID | pause ID | resume ID | cancel ID
  rm ID [--remote [--yes | --confirm TOKEN]]
  watch add --name N --dir D [--recursive --include G --exclude G --post none|move|delete] | watch ls|rm ID|enable ID|disable ID
  settings [--workers N --up-bps N --down-bps N]
  token create --label L --scopes read,transfer [--ttl 24h --dry-run-only --rate 5] | token ls | token revoke ID
  audit [-n N] | stats | whoami | health | tools | mcp | version
`)
	os.Exit(2)
}
