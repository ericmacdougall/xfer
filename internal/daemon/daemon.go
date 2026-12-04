// Package daemon wires configuration, policy, engine and API into the long-running xferd process.
package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"xfer/internal/api"
	"xfer/internal/audit"
	"xfer/internal/auth"
	"xfer/internal/backend"
	"xfer/internal/backend/httpbackend"
	"xfer/internal/backend/xcloud"
	"xfer/internal/config"
	"xfer/internal/engine"
	"xfer/internal/policy"
	"xfer/internal/retry"
)

const Version = "0.1.0"

// Overridable in tests so the root-only branches can be exercised without being root.
var (
	euidFn = os.Geteuid
	capFn  = policy.HasCapDACReadSearch
)

// Init prepares the state directory and writes a fresh admin token to tokenOut (mode 0600). The token is never printed.
func Init(cfg *config.Config, tokenOut string) error {
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	store, err := auth.OpenStore(filepath.Join(cfg.StateDir, "tokens.json"))
	if err != nil {
		return err
	}
	tok, _, err := store.Create(auth.CreateOpts{Label: "bootstrap-admin", Scopes: []auth.Scope{auth.ScopeAdmin, auth.ScopeRead, auth.ScopeTransfer, auth.ScopeAutomation, auth.ScopeSettings}})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(tokenOut), 0o700); err != nil {
		return err
	}
	return os.WriteFile(tokenOut, []byte(tok+"\n"), 0o600)
}

func tlsFor(c *config.TLS) (*tls.Config, error) {
	if c == nil {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(c.Cert, c.Key)
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(c.ClientCA)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("tls.client_ca has no certificates")
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}, nil
}

// Assembled holds everything Run builds, exposed for tests.
type Assembled struct {
	Engine *engine.Engine
	Server *api.Server
	Guard  *policy.Guard
	Audit  *audit.Logger
	Limits policy.Limits
	Cfg    *config.Config
	Mode   policy.Mode
}

func Assemble(cfg *config.Config, log *slog.Logger) (*Assembled, error) {
	var pol *policy.AdminPolicy
	trusted := false
	if cfg.PolicyFile != "" {
		p, tr, err := policy.LoadAdminPolicy(cfg.PolicyFile)
		if err != nil && (cfg.Mode == policy.ModePrivileged || !errors.Is(err, os.ErrNotExist)) {
			return nil, fmt.Errorf("admin policy: %w", err)
		}
		pol, trusted = p, tr
		if pol != nil && !trusted {
			return nil, fmt.Errorf("admin policy %s is writable by group/others or owned by another user; refusing to use it", cfg.PolicyFile)
		}
	}
	euid := euidFn()
	if err := policy.CheckStartup(policy.Startup{Mode: cfg.Mode, EUID: euid, OS: runtime.GOOS, Privileged: cfg.Privileged, Policy: pol, PolicyTrusted: trusted, CapDACReadSearch: capFn()}); err != nil {
		return nil, err
	}
	lim := policy.DefaultLimits()
	if cfg.Workers > 0 {
		lim.MaxWorkers = max(lim.MaxWorkers, cfg.Workers)
	}
	lim = pol.Apply(lim)
	roots := cfg.AllowedRoots
	if cfg.Mode == policy.ModePrivileged {
		roots = pol.PrivilegedRoots
		if len(roots) == 0 {
			return nil, errors.New("privileged mode needs privileged_roots in the admin policy (no implicit access to the whole disk)")
		}
	} else {
		roots = pol.ClampRoots(roots)
	}
	if len(roots) == 0 {
		return nil, errors.New("no allowed roots remain after applying the admin policy")
	}
	guard, err := policy.NewGuard(roots, nil)
	if err != nil {
		return nil, err
	}
	tok, err := cfg.BackendToken()
	if err != nil {
		return nil, err
	}
	if pol != nil && len(pol.AllowedBackends) > 0 {
		u, err := url.Parse(cfg.Backend.URL)
		ok := false
		if err == nil {
			for _, h := range pol.AllowedBackends {
				if strings.EqualFold(h, u.Host) {
					ok = true
				}
			}
		}
		if !ok {
			return nil, fmt.Errorf("backend host not permitted by admin policy")
		}
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(cfg.StateDir, 0o700)
	auditPath := cfg.AuditLog
	if auditPath == "" {
		auditPath = filepath.Join(cfg.StateDir, "audit.log")
	}
	al, err := audit.Open(auditPath, nil)
	if err != nil {
		return nil, err
	}
	allowSrc, allowRemote := cfg.AllowSourceDelete, cfg.AllowRemoteDelete
	if pol != nil && pol.AllowSourceDelete != nil && !*pol.AllowSourceDelete {
		allowSrc = false
	}
	var be backend.Backend = httpbackend.New(cfg.Backend.URL, tok)
	if cfg.Backend.Type == "xcloud" {
		be = xcloud.New(cfg.Backend.URL, tok, xcloud.Options{StorageDial: cfg.Backend.StorageDial})
	}
	ecfg := engine.Config{StateDir: filepath.Join(cfg.StateDir, "engine"), Backend: be, Guard: guard, Limits: lim, Audit: al,
		Workers: cfg.Workers, MaxActive: cfg.MaxActive, MemoryBudget: int64(cfg.MemoryBudgetMB) << 20, ChunkSize: int64(cfg.ChunkSizeMB) << 20,
		UploadBPS: cfg.UploadBPS, DownloadBPS: cfg.DownloadBPS, Retry: retry.Default, AutoResume: true,
		DefaultExpiry: time.Duration(cfg.DefaultExpiryH) * time.Hour, MaxExpiry: time.Duration(cfg.MaxExpiryH) * time.Hour,
		StallTimeout: time.Duration(cfg.StallTimeoutS) * time.Second, CleanupAfter: time.Duration(cfg.CleanupDays) * 24 * time.Hour,
		AllowSourceDelete: allowSrc, AllowRemoteDelete: allowRemote}
	if ecfg.MemoryBudget == 0 {
		ecfg.MemoryBudget = min(lim.MaxMemoryBytes, 256<<20)
	}
	// Keep the Go heap close to the buffer budget: live buffers + a fixed allowance for everything else.
	debug.SetMemoryLimit(ecfg.MemoryBudget + 192<<20)
	en, err := engine.New(ecfg)
	if err != nil {
		al.Close()
		return nil, err
	}
	store, err := auth.OpenStore(filepath.Join(cfg.StateDir, "tokens.json"))
	if err != nil {
		al.Close()
		return nil, err
	}
	rate := cfg.RateLimitPerSec
	if rate == 0 {
		rate = 100
	}
	srv := &api.Server{Engine: en, Auth: auth.BearerAuthenticator{Store: store}, Store: store, Audit: al, AuditPath: auditPath, Confirm: auth.NewConfirmer(time.Minute),
		Rate: auth.NewRateLimiter(), Mode: cfg.Mode, DefaultRate: rate, Version: Version}
	return &Assembled{Engine: en, Server: srv, Guard: guard, Audit: al, Limits: lim, Cfg: cfg, Mode: cfg.Mode}, nil
}

func Run(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	a, err := Assemble(cfg, log)
	if err != nil {
		return err
	}
	defer a.Audit.Close()
	tc, err := tlsFor(cfg.TLS)
	if err != nil {
		return err
	}
	var sm os.FileMode
	if cfg.SocketMode != "" {
		v, err := strconv.ParseUint(cfg.SocketMode, 8, 32)
		if err != nil {
			return fmt.Errorf("socket_mode: %w", err)
		}
		sm = os.FileMode(v)
	}
	ln, err := api.Listen(cfg.Listen, api.ListenOpts{SocketMode: sm, AllowedUIDs: cfg.AllowedUIDs, TLS: tc})
	if err != nil {
		a.Engine.Close()
		return err
	}
	if cfg.Mode == policy.ModePrivileged {
		log.Warn("PRIVILEGED MODE: this daemon runs with elevated rights and can read any file under its privileged roots; see DESIGN.md section 6")
		a.Audit.Log(audit.Event{Action: "daemon.privileged_mode", Principal: "daemon", Result: "ok", Detail: "roots=" + strings.Join(a.Guard.Roots(), ",")})
	}
	a.Audit.Log(audit.Event{Action: "daemon.start", Principal: "daemon", Result: "ok", Detail: fmt.Sprintf("version=%s mode=%s listen=%s uid=%d", Version, cfg.Mode, cfg.Listen, euidFn())})
	a.Engine.Start()
	errc := make(chan error, 1)
	go func() { errc <- a.Server.Serve(ln) }()
	notifyReady()
	log.Info("xferd ready", "mode", cfg.Mode, "listen", cfg.Listen, "roots", a.Guard.Roots())
	select {
	case <-ctx.Done():
	case err := <-errc:
		a.Engine.Close()
		return err
	}
	ln.Close()
	err = a.Engine.Close()
	a.Audit.Log(audit.Event{Action: "daemon.stop", Principal: "daemon", Result: "ok"})
	return err
}

// notifyReady tells systemd (Type=notify) that startup finished.
func notifyReady() {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" || (sock[0] != '/' && sock[0] != '@') {
		return
	}
	c, err := net.Dial("unixgram", sock)
	if err != nil {
		return
	}
	defer c.Close()
	c.Write([]byte("READY=1"))
}
