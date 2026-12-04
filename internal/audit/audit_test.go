package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChainVerifies(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		l.Log(Event{Action: "transfer.create", Principal: "tok1", Target: "tr", Result: "ok"})
	}
	l.Close()
	n, err := Verify(p)
	if err != nil || n != 20 {
		t.Fatal(n, err)
	}
	// reopen continues the chain
	l, _ = Open(p, nil)
	l.Log(Event{Action: "x"})
	l.Close()
	if n, err := Verify(p); err != nil || n != 21 {
		t.Fatal(n, err)
	}
}

func TestTamperDetected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	l, _ := Open(p, nil)
	for i := 0; i < 5; i++ {
		l.Log(Event{Action: "a", Principal: "alice"})
	}
	l.Close()
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), "alice", "bob_", 1)), 0o600)
	if _, err := Verify(p); err == nil {
		t.Fatal("edit not detected")
	}
	// deleting a line is detected too
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	os.WriteFile(p, []byte(strings.Join(append(lines[:2], lines[3:]...), "\n")+"\n"), 0o600)
	if _, err := Verify(p); err == nil {
		t.Fatal("deletion not detected")
	}
}

func TestSecretsRedacted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	l, _ := Open(p, nil)
	l.Log(Event{Action: "auth.fail", Detail: "Authorization: Bearer xf_deadbeef_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA token=xf_cafe0000_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"})
	l.Close()
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "AAAAAAAAAA") || strings.Contains(string(b), "BBBBBBBBBB") {
		t.Fatalf("token secret leaked into audit log: %s", b)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}
