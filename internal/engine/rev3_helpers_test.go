package engine

import (
	"path/filepath"
	"testing"
)

// Regression tests from revision 3 of the hardening series (independent review findings).

func stagingFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*.xfer-part"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func uploadDone(t *testing.T, e *env, en *Engine, name string, size int) (string, string) {
	t.Helper()
	p, h := e.file(name, size)
	u, err := en.Upload(UploadReq{Path: p})
	if err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State != StateCompleted {
		t.Fatalf("upload %s: %s", u.State, u.Error)
	}
	return u.ObjectID, h
}
