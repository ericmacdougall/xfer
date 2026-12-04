package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// a download whose bytes were published but whose completed record was lost must finish on replay by
// recognising its own verified output.
func TestPublishedDownloadReplaysAfterLostCompletedRecord(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	obj, want := uploadDone(t, e, en, "src.bin", 3*256<<10+17)
	injectJournal(en, func(r rec) bool { return r.T == "tr" && r.Tr.Kind == "download" && r.Tr.State == StateCompleted })
	d, err := en.Download(DownloadReq{ObjectID: obj, DestDir: e.root, Name: "invoice"})
	if err != nil {
		t.Fatal(err)
	}
	d = wait(t, en, d.ID)
	if d.State != StateFailed || fileSum(t, filepath.Join(e.root, "invoice")) != want {
		t.Fatalf("injection missed or bytes not published: %s %s", d.State, d.Error)
	}
	en.Close()
	en = e.replayed()
	en.Start()
	defer en.Close()
	d = wait(t, en, d.ID)
	if d.State != StateCompleted {
		t.Fatalf("verified download failed replay: %s: %s", d.State, d.Error)
	}
	if fileSum(t, filepath.Join(e.root, "invoice")) != want || len(stagingFiles(t, e.root)) != 0 {
		t.Fatalf("replay changed the published file or left staging files %v", stagingFiles(t, e.root))
	}
}

// (adoption must be by identity): after the completed record was lost, the published file is replaced by
// a different file with identical bytes (usually on the same, reused, inode number). Replay must not adopt it.
func TestLostCompletedRecordDoesNotAdoptUnrelatedFile(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	obj, want := uploadDone(t, e, en, "src.bin", 1000)
	injectJournal(en, func(r rec) bool { return r.T == "tr" && r.Tr.Kind == "download" && r.Tr.State == StateCompleted })
	d, err := en.Download(DownloadReq{ObjectID: obj, DestDir: e.root, Name: "out"})
	if err != nil {
		t.Fatal(err)
	}
	if d = wait(t, en, d.ID); d.State != StateFailed {
		t.Fatal("injection missed")
	}
	en.Close()
	dest := filepath.Join(e.root, "out")
	b, _ := os.ReadFile(dest)
	if err := os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	// The freed inode number is typically reused by the next file. Wait out coarse kernel timestamps so the
	// replacement differs from the recorded file only in what an unrelated file would differ in.
	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(dest+".tmp", b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dest+".tmp", dest); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Lstat(dest)
	en = e.replayed()
	en.Start()
	defer en.Close()
	d = wait(t, en, d.ID)
	after, err := os.Lstat(dest)
	if d.State == StateCompleted || err != nil || !os.SameFile(before, after) || fileSum(t, dest) != want {
		t.Fatalf("replay adopted or replaced an unrelated file: state %s (%s)", d.State, d.Error)
	}
}

// the final name is swapped right after link(2). The post-link identity check must refuse to report the
// download complete (kills the skip-postlink-identity mutation).
func TestPublishChecksFinalNameAfterLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("link-based publish is exercised on unix")
	}
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	obj, _ := uploadDone(t, e, en, "s.bin", 1000)
	evil := []byte("swapped in after the link")
	setHook(t, func(p, name string) {
		if p == "after-link" {
			tmp := filepath.Join(e.root, "evil.tmp")
			if err := os.WriteFile(tmp, evil, 0o600); err != nil {
				t.Error(err)
			}
			if err := os.Rename(tmp, filepath.Join(e.root, name)); err != nil {
				t.Error(err)
			}
		}
	})
	d, err := en.Download(DownloadReq{ObjectID: obj, DestDir: e.root, Name: "l.out"})
	if err != nil {
		t.Fatal(err)
	}
	if d = wait(t, en, d.ID); d.State == StateCompleted {
		t.Fatal("download reported complete although the final name is not the verified file")
	}
}

// lostCompletion publishes a download whose completed record is lost, then closes the engine.
func lostCompletion(t *testing.T, e *env, name string) (*Transfer, string) {
	t.Helper()
	en := e.engine()
	obj, want := uploadDone(t, e, en, "src-"+name, 1000)
	injectJournal(en, func(r rec) bool { return r.T == "tr" && r.Tr.Kind == "download" && r.Tr.State == StateCompleted })
	d, err := en.Download(DownloadReq{ObjectID: obj, DestDir: e.root, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if d = wait(t, en, d.ID); d.State != StateFailed {
		t.Fatal("injection missed")
	}
	en.Close()
	return d, want
}

// the published file rewritten in place with identical bytes (same inode, later mtime) is no longer the
// recorded file. Deterministic counterpart of the replacement test, which depends on inode reuse.
func TestLostCompletedRecordRefusesFileRewrittenInPlace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file identity is unix-only")
	}
	e := newEnv(t, nil, nil)
	d, want := lostCompletion(t, e, "rw")
	dest := filepath.Join(e.root, "rw")
	b, _ := os.ReadFile(dest)
	before, _ := os.Lstat(dest)
	time.Sleep(50 * time.Millisecond) // past coarse kernel timestamps
	if err := os.WriteFile(dest, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Lstat(dest); !os.SameFile(before, after) || after.ModTime().Equal(before.ModTime()) {
		t.Fatal("setup: want the same inode with a new mtime")
	}
	en := e.replayed()
	en.Start()
	defer en.Close()
	if d = wait(t, en, d.ID); d.State == StateCompleted || fileSum(t, dest) != want {
		t.Fatalf("replay adopted a file rewritten after it was recorded: %s", d.State)
	}
}

// identity alone is not enough. The published file's bytes are changed in place with size and mtime
// restored, so the recorded identity still matches; only the re-hash can refuse it.
func TestLostCompletedRecordRehashesBeforeAdopting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file identity is unix-only")
	}
	e := newEnv(t, nil, nil)
	d, _ := lostCompletion(t, e, "rh")
	dest := filepath.Join(e.root, "rh")
	st, _ := os.Lstat(dest)
	f, err := os.OpenFile(dest, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("CORRUPT"), 100); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.Chtimes(dest, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	en := e.replayed()
	en.Start()
	defer en.Close()
	if d = wait(t, en, d.ID); d.State == StateCompleted {
		t.Fatal("replay adopted its recorded file without re-hashing it against the object")
	}
}
