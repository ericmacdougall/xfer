package policy

import (
	"os"
	"path/filepath"
	"testing"
)

// A read-only Windows file attribute provides no evidence of ACL ownership.
func TestWindowsUnverifiedPolicyOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0600)
	_, trusted, err := LoadAdminPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if trusted {
		t.Fatal("unverified policy ownership treated as trusted")
	}
}
