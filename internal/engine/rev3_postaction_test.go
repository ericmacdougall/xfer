package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// a post-action move that fails must not be recorded as finished. The transfer keeps its durable pending
// intent, is not reported completed, and Resume retries the move without uploading again.
func TestFailedMoveKeepsRetryablePendingIntent(t *testing.T) {
	var c *uploadCounter
	e := newEnv(t, withCounter(&c), nil)
	en := e.engine()
	src, want := e.file("upload.bin", 1000)
	dest, _ := e.file("occupied", 10)
	tr, err := en.Upload(UploadReq{Path: src, moveTo: dest})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.State == StateCompleted || !tr.PostPending {
		t.Fatalf("failed source move: state %s, pending %v", tr.State, tr.PostPending)
	}
	if fileSum(t, src) != want {
		t.Fatal("source changed")
	}
	// The pending intent is durable: a restart still knows the move is owed and does not report completion.
	en.Close()
	en = e.replayed()
	if d, _ := en.Get(tr.ID); d.State != StateFailed || !d.PostPending || d.Checksum == "" {
		t.Fatalf("durable state after failed move: %s, pending %v, checksum %q", d.State, d.PostPending, d.Checksum)
	}
	en.Start()
	defer en.Close()
	if err := os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	puts, creates, completes := c.puts.Load(), c.creates.Load(), c.completes.Load()
	if err := en.Resume(tr.ID); err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.State != StateCompleted || tr.PostPending || c.puts.Load() != puts || c.creates.Load() != creates || c.completes.Load() != completes {
		t.Fatalf("retry: state %s (%s), pending %v, parts re-sent %d", tr.State, tr.Error, tr.PostPending, c.puts.Load()-puts)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) || fileSum(t, filepath.Join(dest, "upload.bin")) != want {
		t.Fatal("source was not moved on retry")
	}
}

// the same for a failed delete (the source directory is read-only).
func TestFailedDeleteKeepsRetryablePendingIntent(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix permissions as a non-root user")
	}
	e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
	en := e.engine()
	defer en.Close()
	dir := filepath.Join(e.root, "ro")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "d.bin")
	data := bytes.Repeat([]byte("d"), 1000)
	if err := os.WriteFile(src, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	tr, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.State == StateCompleted || !tr.PostPending {
		t.Fatalf("failed source delete: state %s, pending %v", tr.State, tr.PostPending)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := en.Resume(tr.ID); err != nil {
		t.Fatal(err)
	}
	if tr = wait(t, en, tr.ID); tr.State != StateCompleted || tr.PostPending {
		t.Fatalf("retry: state %s (%s), pending %v", tr.State, tr.Error, tr.PostPending)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("source was not deleted on retry")
	}
}
