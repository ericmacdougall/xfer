package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Regression tests from revision 4 of the hardening series (independent review findings).

// automatic retention must not discard a failed transfer whose post-action is still pending.
func TestRetentionKeepsPendingPostAction(t *testing.T) {
	e := newEnv(t, nil, func(c *Config) { c.CleanupAfter = 20 * time.Millisecond })
	en := e.engine()
	src, want := e.file("s", 100)
	dest, _ := e.file("occupied", 20)
	done, _ := e.file("plain", 100)
	u, err := en.Upload(UploadReq{Path: src, moveTo: dest})
	if err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if u.State != StateFailed || !u.PostPending {
		t.Fatal(u)
	}
	p, err := en.Upload(UploadReq{Path: done})
	if err != nil {
		t.Fatal(err)
	}
	if p = wait(t, en, p.ID); p.State != StateCompleted {
		t.Fatal(p)
	}
	time.Sleep(40 * time.Millisecond)
	en.cleanup()
	if _, ok := en.Get(p.ID); ok {
		t.Fatal("control: an ordinary completed transfer was not cleaned up")
	}
	if err = en.Close(); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	en.Start()
	defer en.Close()
	if _, ok := en.Get(u.ID); !ok {
		t.Fatal("pending transfer discarded by retention")
	}
	if err = os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	if err = en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State != StateCompleted || fileSum(t, filepath.Join(dest, "s")) != want {
		t.Fatalf("retry after retention: %s (%s)", u.State, u.Error)
	}
}
