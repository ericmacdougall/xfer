package engine

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"xfer/internal/backend"
)

// Regression tests from revision 5 of the hardening series (independent review findings).

// failDirInode fails every sync of the directory that is dir now (by device and inode, whatever its later
// name) and counts syncs of any other directory that has dir's name when synced.
func failDirInode(t *testing.T, dir string) (attempted, replacement *atomic.Int64) {
	orig, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	attempted, replacement = &atomic.Int64{}, &atomic.Int64{}
	old := syncFile
	syncFile = func(f *os.File) error {
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		if fi.IsDir() && os.SameFile(orig, fi) {
			attempted.Add(1)
			return errors.New("injected persistent directory sync failure: input/output error")
		}
		if fi.IsDir() && filepath.Clean(f.Name()) == filepath.Clean(dir) {
			replacement.Add(1)
		}
		return old(f)
	}
	t.Cleanup(func() { syncFile = old })
	return attempted, replacement
}

// after the unlink, the original source directory fails to sync. While the engine is stopped the
// directory is rotated and an empty one created at its name. The retry must not sync the replacement and
// record the deletion durable; it stays pending, across restarts.
func TestDeleteRetryNeverSyncsReplacementDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
	dir := filepath.Join(e.root, "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src, _ := e.file("spool/upload", 90)
	attempted, replacement := failDirInode(t, dir)
	en := e.engine()
	u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if u.State != StateFailed || !u.PostPending || attempted.Load() != 1 {
		t.Fatalf("setup: %s pending %v original syncs %d", u.State, u.PostPending, attempted.Load())
	}
	if _, err = os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("setup: the unlink should have happened", err)
	}
	if err = en.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(dir, filepath.Join(e.root, "spool.1")); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	en.Start()
	if err = en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if err = en.Close(); err != nil {
		t.Fatal(err)
	}
	verify := e.replayed()
	defer verify.Close()
	d, _ := verify.Get(u.ID)
	if d == nil || d.State == StateCompleted || !d.PostPending {
		t.Fatalf("completed from a replacement directory: durable %+v (replacement syncs %d)", d, replacement.Load())
	}
	if replacement.Load() != 0 {
		t.Fatalf("the replacement directory was synced %d times on behalf of the original", replacement.Load())
	}
}

// the same for a move: the source directory is replaced before the retry.
func TestMoveRetryNeverSyncsReplacementSourceDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	e := newEnv(t, nil, nil)
	dir := filepath.Join(e.root, "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src, want := e.file("spool/upload", 90)
	dest := filepath.Join(e.root, "done")
	attempted, replacement := failDirInode(t, dir)
	en := e.engine()
	u, err := en.Upload(UploadReq{Path: src, moveTo: dest})
	if err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if u.State != StateFailed || !u.PostPending || attempted.Load() != 1 || fileSum(t, filepath.Join(dest, "upload")) != want {
		t.Fatalf("setup: %s pending %v original syncs %d", u.State, u.PostPending, attempted.Load())
	}
	if err = en.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(dir, filepath.Join(e.root, "spool.1")); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	defer en.Close()
	en.Start()
	if err = en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State == StateCompleted || !u.PostPending || replacement.Load() != 0 {
		t.Fatalf("move completed from a replacement directory: %s pending %v replacement syncs %d", u.State, u.PostPending, replacement.Load())
	}
}

// a source directory that no longer exists when the retry runs cannot be synced; the deletion stays
// pending instead of being recorded durable.
func TestDeleteRetryWithSourceDirectoryGoneStaysPending(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
	dir := filepath.Join(e.root, "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src, _ := e.file("spool/upload", 90)
	failDirInode(t, dir)
	en := e.engine()
	defer en.Close()
	u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State != StateFailed || !u.PostPending {
		t.Fatalf("setup: %s pending %v", u.State, u.PostPending)
	}
	if err = os.Rename(dir, filepath.Join(e.root, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	if err = en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State == StateCompleted || !u.PostPending {
		t.Fatalf("completed although the source directory is gone: %s pending %v", u.State, u.PostPending)
	}
}

// legacy rewrites the transfer's durable record without the source directory identity, as a record
// written before revision 5 would be.
func legacy(t *testing.T, en *Engine, id string) {
	en.mu.Lock()
	tr := en.tr[id]
	en.mu.Unlock()
	if err := en.mutate(tr, func() { tr.SrcDirID = "" }); err != nil {
		t.Fatal(err)
	}
}

// a pending deletion recorded without a directory identity, whose source is still there: the
// identity is recorded before anything is done, and the deletion then completes.
func TestLegacyPendingDeleteWithSourceRecordsDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no directory identity on Windows")
	}
	var gate *statGate
	e := newEnv(t, func(b backend.Backend) backend.Backend { gate = &statGate{Backend: b}; return gate },
		func(c *Config) { c.AllowSourceDelete = true })
	gate.closed.Store(true)
	en := e.engine()
	src, _ := e.file("legacy.bin", 200)
	u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State != StateFailed || !u.PostPending || u.SrcDirID == "" {
		t.Fatalf("setup: %s pending %v dir %q", u.State, u.PostPending, u.SrcDirID)
	}
	legacy(t, en, u.ID)
	en.Close()
	gate.closed.Store(false)
	en = e.replayed()
	defer en.Close()
	en.Start()
	if err = en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State != StateCompleted || u.SrcDirID == "" {
		t.Fatalf("legacy retry with the source present: %s (%s) dir %q", u.State, u.Error, u.SrcDirID)
	}
	if _, err = os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("source not deleted")
	}
}

// a pending deletion recorded without a directory identity, whose source is already gone: the
// directory that was acted in cannot be identified, so the deletion stays pending.
func TestLegacyPendingDeleteWithoutSourceStaysPending(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no directory identity on Windows")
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
	if u = wait(t, en, u.ID); u.State != StateFailed || !u.PostPending {
		t.Fatalf("setup: %s pending %v", u.State, u.PostPending)
	}
	legacy(t, en, u.ID)
	en.Close()
	ds.clear()
	en = e.replayed()
	defer en.Close()
	en.Start()
	if err = en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State == StateCompleted || !u.PostPending {
		t.Fatalf("legacy retry without the source completed: %s pending %v", u.State, u.PostPending)
	}
}

// the directory is rotated during the attempt itself, after the unlink and before its sync: the
// held original directory is what gets synced, never the replacement at its path.
func TestDeleteSyncsHeldDirectoryNotPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
	dir := filepath.Join(e.root, "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src, _ := e.file("spool/upload", 90)
	orig, _ := os.Stat(dir)
	var origSyncs, otherSyncs atomic.Int64
	old := syncFile
	syncFile = func(f *os.File) error {
		if fi, err := f.Stat(); err == nil && fi.IsDir() {
			if os.SameFile(orig, fi) {
				origSyncs.Add(1)
			} else if filepath.Clean(f.Name()) == dir {
				otherSyncs.Add(1)
			}
		}
		return old(f)
	}
	t.Cleanup(func() { syncFile = old })
	setHook(t, func(point, arg string) {
		if point == "before-source-dir-sync" && arg == dir {
			if err := os.Rename(dir, dir+".1"); err == nil {
				os.Mkdir(dir, 0o700)
			}
		}
	})
	en := e.engine()
	defer en.Close()
	u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if origSyncs.Load() == 0 || otherSyncs.Load() != 0 {
		t.Fatalf("original directory synced %d times, replacement %d (state %s)", origSyncs.Load(), otherSyncs.Load(), u.State)
	}
}
