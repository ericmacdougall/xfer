package policy

import (
	"os"
	"path/filepath"
	"testing"
)

// A path that resolves to the allowed root itself is inside it; a sibling with a shared prefix is not.
func TestGuardSymlinkToRootAllowedSiblingDenied(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "data")
	sib := filepath.Join(base, "data2")
	os.MkdirAll(root, 0o700)
	os.MkdirAll(sib, 0o700)
	elsewhere := t.TempDir()
	toRoot := filepath.Join(elsewhere, "to-root")
	toSib := filepath.Join(elsewhere, "to-sib")
	if err := os.Symlink(root, toRoot); err != nil {
		t.Skipf("symlink: %v", err)
	}
	os.Symlink(sib, toSib)
	g, err := NewGuard([]string{root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	canonRoot, _ := filepath.EvalSymlinks(root)
	if got, err := g.Check(toRoot); err != nil || got != canonRoot {
		t.Fatalf("symlink to the root itself: %q %v, want %q", got, err, canonRoot)
	}
	if got, err := g.Check(root); err != nil || got != canonRoot {
		t.Fatalf("root itself: %q %v", got, err)
	}
	if _, err := g.Check(toSib); err == nil {
		t.Fatal("symlink to a sibling of the root allowed")
	}
}

// An in-root symlink to an allowed file is allowed and Check returns its canonical target;
// an in-root symlink to a file outside the root is still refused.
func TestGuardReturnsCanonicalSymlinkTarget(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "real"), []byte("x"), 0o600)
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "alias")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	out := filepath.Join(t.TempDir(), "out")
	os.WriteFile(out, []byte("y"), 0o600)
	os.Symlink(out, filepath.Join(root, "escape"))
	g, err := NewGuard([]string{root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(filepath.Join(root, "real"))
	if got, err := g.Check(filepath.Join(root, "alias")); err != nil || got != want {
		t.Fatalf("in-root alias: %q %v, want canonical %q", got, err, want)
	}
	if _, err := g.Check(filepath.Join(root, "escape")); err == nil {
		t.Fatal("in-root symlink to an outside file allowed")
	}
}
