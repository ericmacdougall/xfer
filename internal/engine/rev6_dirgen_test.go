package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"xfer/internal/backend"
)

// Regression tests from revision 6 of the hardening series (independent review findings).

// failedUnlinkSync uploads spool/upload with source deletion, fails the spool directory's sync after the
// unlink, and returns the stopped engine's environment, the transfer and the recorder.
func failedUnlinkSync(t *testing.T) (*env, *Transfer, string, *dirSyncs) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
	dir := filepath.Join(e.root, "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src, _ := e.file("spool/upload", 90)
	ds := recordDirSyncs(t, "spool")
	en := e.engine()
	u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if !u.PostPending || u.State != StateFailed || !ds.synced(dir) {
		t.Fatalf("setup %+v", u)
	}
	if _, err = os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("unlink precondition", err)
	}
	if err = en.Close(); err != nil {
		t.Fatal(err)
	}
	return e, u, dir, ds
}

// resumeTwice resumes id, then reopens again and returns the durable state.
func resumeTwice(t *testing.T, e *env, id string) *Transfer {
	t.Helper()
	en := e.replayed()
	en.Start()
	if err := en.Resume(id); err != nil {
		t.Fatal(err)
	}
	wait(t, en, id)
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	defer en.Close()
	u, _ := en.Get(id)
	return u
}

// after the unlink and a failed sync, the spool is removed and
// created again at its name while the engine is stopped. The retry must not sync the replacement and must not
// record the deletion durable, also when the replacement has the original's device and inode.
func TestDeleteRetryNeverSyncsRecreatedDirectory(t *testing.T) {
	e, u, dir, ds := failedUnlinkSync(t)
	before, _ := os.Stat(dir)
	orig, _ := dirIdentity(before)
	// Recreate until the filesystem hands out the same inode again (bounded; tmpfs, for one, never does).
	var repl string
	tries := 0
	for repl != orig && tries < 200 {
		tries++
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		after, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		repl, _ = dirIdentity(after)
	}
	t.Logf("recreations: %d", tries)
	ds.clear()
	u = resumeTwice(t, e, u.ID)
	t.Logf("recorded=%s original=%s recreated=%s (same inode: %v) replacement synced=%v durable state=%s pending=%v (%s)",
		u.SrcDirID, orig, repl, orig == repl, ds.synced(dir), u.State, u.PostPending, u.Error)
	if !u.PostPending || u.State != StateFailed || ds.synced(dir) {
		t.Fatal("acknowledged a recreated spool after the original's sync failure")
	}
}

// a record from revision 5 holds device and inode without a generation. With the source still there, the
// held directory's full identity is recorded before anything is done, and the deletion completes.
func TestRev5DirectoryRecordWithSourceUpgradesIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no directory identity on Windows")
	}
	var gate *statGate
	e := newEnv(t, func(b backend.Backend) backend.Backend { gate = &statGate{Backend: b}; return gate },
		func(c *Config) { c.AllowSourceDelete = true })
	gate.closed.Store(true)
	en := e.engine()
	src, _ := e.file("r5.bin", 200)
	u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State != StateFailed || !u.PostPending {
		t.Fatalf("setup: %s pending %v", u.State, u.PostPending)
	}
	fi, _ := os.Stat(filepath.Dir(src))
	base, _ := dirIdentity(fi)
	en.mu.Lock()
	tr := en.tr[u.ID]
	en.mu.Unlock()
	if err := en.mutate(tr, func() { tr.SrcDirID = base }); err != nil {
		t.Fatal(err)
	}
	en.Close()
	gate.closed.Store(false)
	en = e.replayed()
	defer en.Close()
	en.Start()
	if err = en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State != StateCompleted {
		t.Fatalf("revision 5 record with the source present: %s (%s)", u.State, u.Error)
	}
	d, err := os.Open(filepath.Dir(src))
	if err != nil {
		t.Fatal(err)
	}
	_, gen := dirGeneration(d)
	d.Close()
	if gen && !strings.HasPrefix(u.SrcDirID, base+":") {
		t.Fatalf("identity not upgraded: %q", u.SrcDirID)
	}
}

// a record from revision 5 (device and inode only) whose source is gone: the directory now at the path
// cannot be told from a recreated one, so the deletion stays pending and the directory is not synced.
func TestRev5DirectoryRecordWithoutSourceStaysPending(t *testing.T) {
	e, u, dir, ds := failedUnlinkSync(t)
	en := e.replayed()
	fi, _ := os.Stat(dir)
	base, _ := dirIdentity(fi)
	en.mu.Lock()
	tr := en.tr[u.ID]
	en.mu.Unlock()
	if err := en.mutate(tr, func() { tr.SrcDirID = base }); err != nil {
		t.Fatal(err)
	}
	en.Close()
	ds.clear()
	u = resumeTwice(t, e, u.ID)
	if !u.PostPending || u.State != StateFailed || ds.synced(dir) {
		t.Fatalf("acknowledged without a directory generation: %s pending %v synced %v", u.State, u.PostPending, ds.synced(dir))
	}
	if !strings.Contains(u.Error, "generation") {
		t.Fatalf("reason: %s", u.Error)
	}
}

// where the filesystem reports no birth time, a directory's identity has no generation. A retry that
// would only acknowledge an earlier attempt's unlink (the source is gone) stays pending without syncing,
// even though the directory is the original; an attempt that finds the source still acts in the held
// directory and completes.
func TestNoDirectoryGenerationFailsClosedOnSyncOnlyRetry(t *testing.T) {
	old := dirGeneration
	dirGeneration = func(*os.File) (string, bool) { return "", false }
	t.Cleanup(func() { dirGeneration = old })
	e, u, dir, ds := failedUnlinkSync(t)
	if strings.Count(u.SrcDirID, ":") != 1 {
		t.Fatalf("identity without generation expected, got %q", u.SrcDirID)
	}
	ds.clear()
	u = resumeTwice(t, e, u.ID)
	if !u.PostPending || u.State != StateFailed || ds.synced(dir) {
		t.Fatalf("sync-only retry without a generation: %s pending %v synced %v", u.State, u.PostPending, ds.synced(dir))
	}
	if !strings.Contains(u.Error, "generation") {
		t.Fatalf("reason: %s", u.Error)
	}
	// Control: the first attempt, with the source present, completes in the held directory.
	src, _ := e.file("spool/second", 90)
	en := e.engine()
	defer en.Close()
	v, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	if v = wait(t, en, v.ID); v.State != StateCompleted {
		t.Fatalf("first attempt without a generation: %s (%s)", v.State, v.Error)
	}
}
