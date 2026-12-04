package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// a verified, published download whose completed record failed must still be recovered automatically on
// restart after a compaction: the compacted snapshot keeps the durable state, not the in-memory failure.
func TestCompactionKeepsReplayableStateOfUnrecordedCompletion(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	obj, want := uploadDone(t, e, en, "src", 500)
	injectJournal(en, func(r rec) bool { return r.Tr != nil && r.Tr.Kind == "download" && r.Tr.State == StateCompleted })
	d, err := en.Download(DownloadReq{ObjectID: obj, DestDir: e.root, Name: "out"})
	if err != nil {
		t.Fatal(err)
	}
	d = wait(t, en, d.ID)
	if d.State != StateFailed || fileSum(t, filepath.Join(e.root, "out")) != want {
		t.Fatal(d)
	}
	if err = en.Compact(); err != nil {
		t.Fatal(err)
	}
	if err = en.Close(); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	en.Start()
	defer en.Close()
	d = wait(t, en, d.ID)
	if d.State != StateCompleted || fileSum(t, filepath.Join(e.root, "out")) != want {
		t.Fatalf("replay after compaction: %s (%s)", d.State, d.Error)
	}
}

// retention must not discard a transfer whose in-memory state is terminal but whose durable state is not
// (an unrecorded completion), so the restart still recovers it.
func TestRetentionKeepsUnrecordedCompletion(t *testing.T) {
	e := newEnv(t, nil, func(c *Config) { c.CleanupAfter = 20 * time.Millisecond })
	en := e.engine()
	obj, want := uploadDone(t, e, en, "src", 500)
	injectJournal(en, func(r rec) bool { return r.Tr != nil && r.Tr.Kind == "download" && r.Tr.State == StateCompleted })
	d, err := en.Download(DownloadReq{ObjectID: obj, DestDir: e.root, Name: "out"})
	if err != nil {
		t.Fatal(err)
	}
	if d = wait(t, en, d.ID); d.State != StateFailed {
		t.Fatal(d)
	}
	time.Sleep(40 * time.Millisecond)
	en.cleanup()
	if _, ok := en.Get(d.ID); !ok {
		t.Fatal("retention removed a transfer whose durable state is still running")
	}
	if err = en.Close(); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	en.Start()
	defer en.Close()
	if d = wait(t, en, d.ID); d.State != StateCompleted || fileSum(t, filepath.Join(e.root, "out")) != want {
		t.Fatalf("replay after retention: %s (%s)", d.State, d.Error)
	}
}

// through the production maintenance loop:.
func TestMaintenanceLoopKeepsRecoverableTransfers(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the 5 s maintenance tick")
	}
	t.Run("compact", func(t *testing.T) {
		e := newEnv(t, nil, func(c *Config) { c.CompactBytes = 1 })
		en := e.engine()
		obj, want := uploadDone(t, e, en, "input", 500)
		injectJournal(en, func(r rec) bool { return r.Tr != nil && r.Tr.Kind == "download" && r.Tr.State == StateCompleted })
		d, err := en.Download(DownloadReq{ObjectID: obj, DestDir: e.root, Name: "output"})
		if err != nil {
			t.Fatal(err)
		}
		if d = wait(t, en, d.ID); d.State != StateFailed {
			t.Fatal(d)
		}
		jpath := filepath.Join(e.state, "journal.log")
		before, err := os.Stat(jpath)
		if err != nil {
			t.Fatal(err)
		}
		waitFor(t, 8*time.Second, "automatic compact", func() bool { after, err := os.Stat(jpath); return err == nil && !os.SameFile(before, after) })
		if err = en.Close(); err != nil {
			t.Fatal(err)
		}
		en = e.replayed()
		en.Start()
		defer en.Close()
		if d = wait(t, en, d.ID); d.State != StateCompleted || fileSum(t, filepath.Join(e.root, "output")) != want {
			t.Fatalf("automatic compaction then restart: %s (%s)", d.State, d.Error)
		}
	})
	t.Run("retention", func(t *testing.T) {
		e := newEnv(t, nil, func(c *Config) { c.CleanupAfter = 50 * time.Millisecond })
		en := e.engine()
		src, want := e.file("src", 200)
		dest, _ := e.file("occupied", 10)
		plain, _ := e.file("plain", 10)
		u, err := en.Upload(UploadReq{Path: src, moveTo: dest})
		if err != nil {
			t.Fatal(err)
		}
		if u = wait(t, en, u.ID); u.State != StateFailed || !u.PostPending {
			t.Fatal(u)
		}
		p, err := en.Upload(UploadReq{Path: plain})
		if err != nil {
			t.Fatal(err)
		}
		wait(t, en, p.ID)
		waitFor(t, 8*time.Second, "automatic cleanup of the control", func() bool { _, ok := en.Get(p.ID); return !ok })
		if _, ok := en.Get(u.ID); !ok {
			t.Fatal("pending transfer removed by the maintenance loop")
		}
		if err = en.Close(); err != nil {
			t.Fatal(err)
		}
		en = e.replayed()
		en.Start()
		defer en.Close()
		if err = os.Remove(dest); err != nil {
			t.Fatal(err)
		}
		if err = en.Resume(u.ID); err != nil {
			t.Fatalf("after automatic cleanup and restart: %v", err)
		}
		if u = wait(t, en, u.ID); u.State != StateCompleted || fileSum(t, filepath.Join(dest, "src")) != want {
			t.Fatalf("retry: %s (%s)", u.State, u.Error)
		}
	})
}
