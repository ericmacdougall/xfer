package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newStore(t *testing.T) (*Store, string) {
	p := filepath.Join(t.TempDir(), "tokens.json")
	s, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	return s, p
}

func TestCreateAuthenticate(t *testing.T) {
	s, _ := newStore(t)
	tok, rec, err := s.Create(CreateOpts{Label: "agent", Scopes: []Scope{ScopeRead, ScopeTransfer}, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Authenticate(tok)
	if err != nil || p.ID != rec.ID || !p.Has(ScopeRead) || p.Has(ScopeAdmin) || p.Has(ScopeDelete) {
		t.Fatalf("%v %+v", err, p)
	}
}

func TestBadTokensRejected(t *testing.T) {
	s, _ := newStore(t)
	tok, _, _ := s.Create(CreateOpts{Label: "a", Scopes: []Scope{ScopeRead}})
	bad := []string{"", "xf_", "xf_x_y", tok + "x", tok[:len(tok)-1], strings.ToUpper(tok), "Bearer " + tok, "xf_00000000_" + strings.Repeat("A", 43)}
	for _, b := range bad {
		if _, err := s.Authenticate(b); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
}

func TestExpiryAndRevoke(t *testing.T) {
	s, _ := newStore(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	tok, rec, _ := s.Create(CreateOpts{Label: "a", Scopes: []Scope{ScopeRead}, TTL: time.Minute})
	s.now = func() time.Time { return now.Add(2 * time.Minute) }
	if _, err := s.Authenticate(tok); err == nil {
		t.Fatal("expired token accepted")
	}
	s.now = time.Now
	tok2, rec2, _ := s.Create(CreateOpts{Label: "b", Scopes: []Scope{ScopeRead}})
	if err := s.Revoke(rec2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(tok2); err == nil {
		t.Fatal("revoked token accepted")
	}
	_ = rec
}

func TestNoPlaintextAtRestAndMode(t *testing.T) {
	s, p := newStore(t)
	tok, _, _ := s.Create(CreateOpts{Label: "a", Scopes: []Scope{ScopeAdmin}})
	b, _ := os.ReadFile(p)
	// The secret is everything after the hex id, as Authenticate parses it. (Before revision 5 this took the text
	// after the last "_", but base64url secrets can contain "_", so the test sometimes searched for a short tail
	// that occurred in the file by chance: about 0.8% of runs failed locally.)
	_, secret, _ := strings.Cut(strings.TrimPrefix(tok, "xf_"), "_")
	if len(secret) < 40 {
		t.Fatalf("unexpected token layout %q", tok)
	}
	if strings.Contains(string(b), secret) {
		t.Fatal("token secret stored in plaintext")
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	// persisted across reopen
	s2, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Authenticate(tok); err != nil {
		t.Fatal(err)
	}
}

func TestLoosePermissionsRefused(t *testing.T) {
	_, p := newStore(t)
	os.WriteFile(p, []byte(`{"tokens":[]}`), 0o644)
	os.Chmod(p, 0o644)
	if _, err := OpenStore(p); err == nil {
		t.Fatal("token file with mode 0644 must be refused")
	}
}

func TestScopeEscalationBlocked(t *testing.T) {
	s, _ := newStore(t)
	if _, _, err := s.Create(CreateOpts{Label: "a", Scopes: []Scope{"root"}}); err == nil {
		t.Fatal("unknown scope accepted")
	}
	if _, _, err := s.Create(CreateOpts{Label: "", Scopes: []Scope{ScopeRead}}); err == nil {
		t.Fatal("empty label accepted")
	}
}

func TestRateLimit(t *testing.T) {
	rl := NewRateLimiter()
	ok, denied := 0, 0
	for i := 0; i < 100; i++ {
		if rl.Allow("p1", 10, 10) { // 10 rps, burst 10
			ok++
		} else {
			denied++
		}
	}
	if ok < 10 || ok > 14 || denied < 85 {
		t.Fatalf("ok=%d denied=%d", ok, denied)
	}
	if !rl.Allow("p2", 10, 10) {
		t.Fatal("limits must be per principal")
	}
}

func TestConfirmTokens(t *testing.T) {
	c := NewConfirmer(time.Minute)
	tk := c.Issue("p1", "delete", "tr_1")
	if !c.Verify(tk, "p1", "delete", "tr_1") {
		t.Fatal("valid confirm rejected")
	}
	if c.Verify(tk, "p2", "delete", "tr_1") || c.Verify(tk, "p1", "delete", "tr_2") || c.Verify(tk, "p1", "cancel", "tr_1") || c.Verify("junk", "p1", "delete", "tr_1") {
		t.Fatal("confirm token accepted for wrong binding")
	}
	now := time.Now()
	c.now = func() time.Time { return now.Add(2 * time.Minute) }
	if c.Verify(tk, "p1", "delete", "tr_1") {
		t.Fatal("expired confirm accepted")
	}
}

func FuzzAuthenticate(f *testing.F) {
	f.Add("xf_abcd1234_secret")
	f.Fuzz(func(t *testing.T, s string) {
		st, _ := OpenStore(filepath.Join(t.TempDir(), "t.json"))
		if _, err := st.Authenticate(s); err == nil {
			t.Fatalf("empty store authenticated %q", s)
		}
	})
}
