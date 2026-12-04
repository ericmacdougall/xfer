package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerLimitsRejectAbsurd(t *testing.T) {
	l := Limits{MaxWorkers: 64, MaxMemoryBytes: 256 << 20}
	for _, n := range []int{-1, 0, 65, 99999, 1 << 30} {
		if err := l.CheckWorkers(n); err == nil {
			t.Fatalf("workers=%d accepted", n)
		}
	}
	for _, n := range []int{1, 16, 64} {
		if err := l.CheckWorkers(n); err != nil {
			t.Fatalf("workers=%d: %v", n, err)
		}
	}
}

func TestChunkSizeBounds(t *testing.T) {
	l := DefaultLimits()
	if err := l.CheckChunk(4 << 20); err == nil {
		t.Fatal("below min accepted")
	}
	if err := l.CheckChunk(6 << 30); err == nil {
		t.Fatal("above max accepted")
	}
	if err := l.CheckChunk(8 << 20); err != nil {
		t.Fatal(err)
	}
	// 10,000 chunk cap: 1 TiB needs >= ~105MiB chunks
	if _, err := l.ChunkFor(1<<40, 8<<20); err != nil {
		// ChunkFor should grow the chunk, not fail
		t.Fatal(err)
	}
	c, _ := l.ChunkFor(1<<40, 8<<20)
	if (1<<40)/c+1 > 10000 {
		t.Fatalf("chunk %d yields too many chunks", c)
	}
}

func TestPathGuardAllowlist(t *testing.T) {
	root := t.TempDir()
	other := t.TempDir()
	os.WriteFile(filepath.Join(root, "a.txt"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(other, "secret"), []byte("x"), 0o600)
	g, err := NewGuard([]string{root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Check(filepath.Join(root, "a.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Check(filepath.Join(other, "secret")); err == nil {
		t.Fatal("outside root allowed")
	}
	if _, err := g.Check(filepath.Join(root, "..", filepath.Base(other), "secret")); err == nil {
		t.Fatal("dotdot escape allowed")
	}
	if _, err := g.Check("relative/path"); err == nil {
		t.Fatal("relative path allowed")
	}
}

func TestPathGuardSymlinkEscapeAndPrefixTrick(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "data")
	sibling := filepath.Join(base, "data-evil") // shares string prefix with root
	os.MkdirAll(root, 0o700)
	os.MkdirAll(sibling, 0o700)
	os.WriteFile(filepath.Join(sibling, "f"), []byte("x"), 0o600)
	os.Symlink(filepath.Join(sibling, "f"), filepath.Join(root, "link"))
	g, _ := NewGuard([]string{root}, nil)
	if _, err := g.Check(filepath.Join(root, "link")); err == nil {
		t.Fatal("symlink escape allowed")
	}
	if _, err := g.Check(filepath.Join(sibling, "f")); err == nil {
		t.Fatal("string-prefix sibling allowed")
	}
}

func TestPathGuardDeniesSensitive(t *testing.T) {
	if _, err := NewGuard([]string{"/"}, nil); err == nil {
		t.Fatal("root of filesystem must not be an allowed root without explicit override")
	}
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	os.WriteFile(filepath.Join(home, ".ssh", "id"), []byte("k"), 0o600)
	g, _ := NewGuard([]string{home}, nil)
	if _, err := g.Check(filepath.Join(home, ".ssh", "id")); err == nil {
		t.Fatal("sensitive dir allowed")
	}
}

func TestRootRefusedWithoutPrivilegedMode(t *testing.T) {
	if err := CheckStartup(Startup{Mode: ModeUnprivileged, EUID: 0}); err == nil {
		t.Fatal("root in unprivileged mode must refuse")
	}
	if err := CheckStartup(Startup{Mode: ModeUnprivileged, EUID: 1000}); err != nil {
		t.Fatal(err)
	}
}

func TestPrivilegedModeRequiresAllGates(t *testing.T) {
	good := Startup{Mode: ModePrivileged, EUID: 0, OS: "linux", Privileged: PrivilegedConfig{Enabled: true, Acknowledge: AckPhrase},
		Policy: &AdminPolicy{AllowPrivileged: true}, PolicyTrusted: true}
	if err := CheckStartup(good); err != nil {
		t.Fatalf("all gates satisfied but refused: %v", err)
	}
	cases := map[string]func(s *Startup){
		"not enabled":      func(s *Startup) { s.Privileged.Enabled = false },
		"bad ack":          func(s *Startup) { s.Privileged.Acknowledge = "yes" },
		"no policy":        func(s *Startup) { s.Policy = nil },
		"policy forbids":   func(s *Startup) { s.Policy = &AdminPolicy{AllowPrivileged: false} },
		"policy untrusted": func(s *Startup) { s.PolicyTrusted = false },
		"not root":         func(s *Startup) { s.EUID = 1000 },
		"os not supported": func(s *Startup) { s.OS = "plan9" },
	}
	for name, mut := range cases {
		s := good
		mut(&s)
		if err := CheckStartup(s); err == nil {
			t.Errorf("%s: privileged mode started anyway", name)
		}
	}
}

func TestAdminPolicyClampsUserConfig(t *testing.T) {
	user := Limits{MaxWorkers: 128, MaxMemoryBytes: 1 << 30}
	adm := &AdminPolicy{MaxWorkers: 8, MaxMemoryBytes: 64 << 20, AllowedRoots: []string{"/srv/media"}}
	out := adm.Apply(user)
	if out.MaxWorkers != 8 || out.MaxMemoryBytes != 64<<20 {
		t.Fatalf("not clamped: %+v", out)
	}
	roots := adm.ClampRoots([]string{"/srv/media/in", "/home/x", "/srv/mediaevil"})
	if len(roots) != 1 || roots[0] != "/srv/media/in" {
		t.Fatalf("roots %v", roots)
	}
}

func TestPolicyFileMustNotBeWritableByOthers(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(p, []byte(`{"max_workers":4}`), 0o666)
	os.Chmod(p, 0o666)
	if _, trusted, _ := LoadAdminPolicy(p); trusted {
		t.Fatal("world-writable policy must not be trusted")
	}
	os.Chmod(p, 0o644)
	pol, _, err := LoadAdminPolicy(p)
	if err != nil || pol.MaxWorkers != 4 {
		t.Fatal(err, pol)
	}
}

// Whatever path is thrown at the guard, an allowed result must be inside the root after symlink resolution.
func FuzzGuard(f *testing.F) {
	root := f.TempDir()
	outside := f.TempDir()
	os.WriteFile(filepath.Join(outside, "o"), []byte("x"), 0o600)
	os.Symlink(outside, filepath.Join(root, "escape"))
	os.MkdirAll(filepath.Join(root, "sub"), 0o700)
	g, err := NewGuard([]string{root}, nil)
	if err != nil {
		f.Fatal(err)
	}
	res, _ := filepath.EvalSymlinks(root)
	f.Add("/sub/../escape/o")
	f.Add("/escape/o")
	f.Add("/../../etc/passwd")
	f.Add("/sub//./x")
	f.Fuzz(func(t *testing.T, rel string) {
		got, err := g.Check(root + "/" + rel)
		if err != nil {
			return
		}
		r, err := filepath.Rel(res, got)
		if err != nil || r == ".." || strings.HasPrefix(r, "../") {
			t.Fatalf("guard allowed %q -> %q outside root", rel, got)
		}
	})
}
