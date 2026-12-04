package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const base = `{"state_dir":"/var/lib/xfer","allowed_roots":["/srv/in"],"backend":{"url":"http://x","token_file":"/etc/xfer/tok"}}`

func TestDefaultsAreSafe(t *testing.T) {
	c, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "unprivileged" || !strings.HasPrefix(c.Listen, "unix://") || c.AllowSourceDelete || c.AllowRemoteDelete {
		t.Fatalf("unsafe defaults: %+v", c)
	}
}

func TestInlineSecretsAndUnknownKeysRejected(t *testing.T) {
	for _, bad := range []string{
		`{"state_dir":"/v","allowed_roots":["/a"],"backend":{"url":"http://x","token":"hunter2"}}`,
		`{"state_dir":"/v","allowed_roots":["/a"],"api_key":"x","backend":{"url":"http://x","token_env":"E"}}`,
		`{"state_dir":"/v","allowed_roots":["/a"],"backend":{"url":"http://x"}}`,
		`{"state_dir":"/v","allowed_roots":["/a"],"backend":{"url":"http://x","token_env":"E","token_file":"/f"}}`,
		`{"state_dir":"rel","allowed_roots":["/a"],"backend":{"url":"http://x","token_env":"E"}}`,
		`{"state_dir":"/v","backend":{"url":"http://x","token_env":"E"}}`,
		`{"mode":"god","state_dir":"/v","allowed_roots":["/a"],"backend":{"url":"http://x","token_env":"E"}}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestLoadRefusesWritableConfigAndLooseTokenFile(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "c.json")
	os.WriteFile(p, []byte(base), 0o666)
	os.Chmod(p, 0o666)
	if _, err := Load(p); err == nil {
		t.Fatal("world-writable config accepted")
	}
	os.Chmod(p, 0o640)
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	tf := filepath.Join(d, "tok")
	os.WriteFile(tf, []byte("secret\n"), 0o644)
	os.Chmod(tf, 0o644)
	c := &Config{Backend: Backend{TokenFile: tf}}
	if _, err := c.BackendToken(); err == nil {
		t.Fatal("world-readable token file accepted")
	}
	os.Chmod(tf, 0o600)
	if tok, err := c.BackendToken(); err != nil || tok != "secret" {
		t.Fatal(tok, err)
	}
	t.Setenv("XFER_T", "envtok")
	if tok, _ := (&Config{Backend: Backend{TokenEnv: "XFER_T"}}).BackendToken(); tok != "envtok" {
		t.Fatal(tok)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", d)
	os.WriteFile(filepath.Join(d, "bt"), []byte("credtok"), 0o400)
	if tok, _ := (&Config{Backend: Backend{TokenCredential: "bt"}}).BackendToken(); tok != "credtok" {
		t.Fatal(tok)
	}
	if _, err := (&Config{Backend: Backend{TokenCredential: "../x"}}).BackendToken(); err == nil {
		t.Fatal("credential path traversal")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(base))
	f.Add([]byte(`{"state_dir":"/v","allowed_roots":["/a"],"backend":{"url":"http://x","token_env":"E"},"mode":"privileged"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Parse(b)
		if err != nil {
			return
		}
		// anything accepted must satisfy the safety invariants
		if c.Mode != "unprivileged" && c.Mode != "privileged" || c.StateDir == "" || c.StateDir[0] != '/' || c.Backend.URL == "" {
			t.Fatalf("accepted invalid config: %+v", c)
		}
	})
}
