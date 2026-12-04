package daemon

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xfer/internal/config"
	"xfer/internal/policy"
)

func baseCfg(t *testing.T) (*config.Config, string) {
	d := t.TempDir()
	root := filepath.Join(d, "data")
	os.MkdirAll(root, 0o700)
	tok := filepath.Join(d, "bt")
	os.WriteFile(tok, []byte("x"), 0o600)
	return &config.Config{Mode: policy.ModeUnprivileged, StateDir: filepath.Join(d, "state"), Listen: "unix://" + filepath.Join(d, "s", "x.sock"), AllowedRoots: []string{root},
		Backend: config.Backend{Type: "http", URL: "http://127.0.0.1:1", TokenFile: tok}}, d
}

func TestUnprivilegedRefusesRoot(t *testing.T) {
	cfg, _ := baseCfg(t)
	old := euidFn
	defer func() { euidFn = old }()
	euidFn = func() int { return 0 }
	if _, err := Assemble(cfg, slog.Default()); err == nil || !strings.Contains(err.Error(), "refusing to run as root") {
		t.Fatalf("root accepted in unprivileged mode: %v", err)
	}
	euidFn = func() int { return 1000 }
	a, err := Assemble(cfg, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	a.Engine.Close()
	a.Audit.Close()
}

func writePolicy(t *testing.T, dir, body string) string {
	p := filepath.Join(dir, "policy.json")
	os.WriteFile(p, []byte(body), 0o644)
	os.Chmod(p, 0o644)
	return p
}

func TestPrivilegedModeEndToEndGates(t *testing.T) {
	cfg, d := baseCfg(t)
	priv := filepath.Join(d, "srv")
	os.MkdirAll(priv, 0o700)
	cfg.Mode = policy.ModePrivileged
	cfg.Privileged = policy.PrivilegedConfig{Enabled: true, Acknowledge: policy.AckPhrase}
	cfg.PolicyFile = writePolicy(t, d, `{"allow_privileged":true,"privileged_roots":["`+priv+`"]}`)
	oe, oc := euidFn, capFn
	defer func() { euidFn, capFn = oe, oc }()
	euidFn, capFn = func() int { return 0 }, func() bool { return false }
	a, err := Assemble(cfg, slog.Default())
	if err != nil {
		t.Fatalf("all gates satisfied but refused: %v", err)
	}
	if got := a.Guard.Roots(); len(got) != 1 {
		t.Fatalf("privileged roots: %v", got)
	}
	// user-config roots must NOT widen privileged access: only the admin policy's roots apply
	if _, err := a.Guard.Check(cfg.AllowedRoots[0]); err == nil {
		t.Fatal("user-configured root is reachable in privileged mode; only policy roots may apply")
	}
	a.Engine.Close()
	a.Audit.Close()

	for name, mut := range map[string]func(){
		"policy file world-writable": func() { os.Chmod(cfg.PolicyFile, 0o666) },
		"policy missing roots":       func() { writePolicy(t, d, `{"allow_privileged":true}`) },
		"policy forbids":             func() { writePolicy(t, d, `{"allow_privileged":false,"privileged_roots":["`+priv+`"]}`) },
		"no acknowledgement":         func() { cfg.Privileged.Acknowledge = "" },
		"not root":                   func() { euidFn = func() int { return 1000 } },
		"policy file absent":         func() { os.Remove(cfg.PolicyFile) },
	} {
		cfg.Privileged = policy.PrivilegedConfig{Enabled: true, Acknowledge: policy.AckPhrase}
		cfg.PolicyFile = writePolicy(t, d, `{"allow_privileged":true,"privileged_roots":["`+priv+`"]}`)
		euidFn = func() int { return 0 }
		mut()
		if a, err := Assemble(cfg, slog.Default()); err == nil {
			a.Engine.Close()
			a.Audit.Close()
			t.Errorf("%s: privileged mode started", name)
		}
	}
}

func TestAdminPolicyClampsDaemon(t *testing.T) {
	cfg, d := baseCfg(t)
	cfg.Workers = 60
	cfg.MemoryBudgetMB = 400
	cfg.PolicyFile = writePolicy(t, d, `{"max_workers":8,"max_memory_bytes":134217728,"allowed_roots":["`+d+`/data"]}`)
	a, err := Assemble(cfg, slog.Default())
	if err == nil {
		defer a.Engine.Close()
		defer a.Audit.Close()
	}
	// 60 workers and 400 MiB both exceed the administrator's ceiling, so the daemon must not start as configured
	if err == nil {
		t.Fatalf("user config exceeded admin policy and was accepted (workers=%d)", a.Engine.Settings().Workers)
	}
	cfg.Workers, cfg.MemoryBudgetMB = 8, 100
	a, err = Assemble(cfg, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	a.Engine.Close()
	a.Audit.Close()
	// user roots outside admin roots are dropped
	cfg.AllowedRoots = []string{t.TempDir()}
	if a, err := Assemble(cfg, slog.Default()); err == nil {
		a.Engine.Close()
		a.Audit.Close()
		t.Fatal("root outside the admin allowed_roots accepted")
	}
}
