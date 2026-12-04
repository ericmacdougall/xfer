package journal

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Regression tests from revision 4 of the hardening series (independent review findings).

// an opener that opened the old journal file before a compaction replaced it, and only locked it after
// the compaction released the old lock, must not be handed the unlinked file. Either Open refuses (the live
// journal is locked by its owner) or every acknowledged append survives reopen.
func TestDelayedOpenerNeverGetsUnlinkedJournal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j")
	owner, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err = owner.Append([]byte("base")); err != nil {
		t.Fatal(err)
	}
	opened := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	var competitor *Journal
	var openErr error
	testHookBeforeOpenLock = func() { testHookBeforeOpenLock = nil; close(opened); <-release }
	t.Cleanup(func() { testHookBeforeOpenLock = nil })
	go func() { defer close(done); competitor, _, openErr = Open(p) }()
	<-opened
	cerr := owner.Compact([][]byte{[]byte("base")})
	close(release)
	<-done
	if cerr != nil {
		t.Fatal(cerr)
	}
	if openErr == nil {
		ack := competitor.Append([]byte("competitor"))
		competitor.Close()
		t.Fatalf("delayed opener was handed a journal (append error %v); the live journal is still locked by its owner", ack)
	}
	if err = owner.Append([]byte("owner")); err != nil {
		t.Fatal(err)
	}
	if err = owner.Close(); err != nil {
		t.Fatal(err)
	}
	again, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if len(recs) != 2 || string(recs[0]) != "base" || string(recs[1]) != "owner" {
		t.Fatalf("replay=%q", recs)
	}
}

// when the owner closes after the competitor opened the old file, the delayed opener must still end up
// on the file that the path names, so its appends are replayed.
func TestDelayedOpenerAfterCompactionAndCloseUsesLiveJournal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j")
	owner, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = owner.Append([]byte("base")); err != nil {
		t.Fatal(err)
	}
	opened := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	var competitor *Journal
	var openErr error
	testHookBeforeOpenLock = func() { testHookBeforeOpenLock = nil; close(opened); <-release }
	t.Cleanup(func() { testHookBeforeOpenLock = nil })
	go func() { defer close(done); competitor, _, openErr = Open(p) }()
	<-opened
	if err = owner.Compact([][]byte{[]byte("base")}); err != nil {
		t.Fatal(err)
	}
	if err = owner.Close(); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	if openErr != nil {
		t.Fatalf("open after the owner closed: %v", openErr)
	}
	if err = competitor.Append([]byte("competitor")); err != nil {
		t.Fatal(err)
	}
	if err = competitor.Close(); err != nil {
		t.Fatal(err)
	}
	again, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if len(recs) != 2 || string(recs[1]) != "competitor" {
		t.Fatalf("acknowledged append missing on replay: %q", recs)
	}
}

// Open created the engine directory inside an existing state directory, and syncing that state
// directory fails. The append is refused; after close and reopen the obligation must still hold, so the next
// append is refused too, until the state directory syncs.
func TestReopenKeepsAncestorBarrier(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	base := t.TempDir()
	p := filepath.Join(base, "engine", "journal.log")
	old := fsync
	t.Cleanup(func() { fsync = old })
	failing := true
	attempts := 0
	fsync = func(f *os.File) error {
		if f.Name() == base {
			attempts++
			if failing {
				return errors.New("injected state parent sync failure")
			}
		}
		return old(f)
	}
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Append([]byte("first")); err == nil || attempts == 0 {
		t.Fatalf("first append=%v parent sync attempts=%d", err, attempts)
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	attempts = 0
	j, _, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Append([]byte("second")); err == nil {
		j.Close()
		t.Fatalf("reopened append acknowledged while the new directory's parent cannot sync (parent sync attempts after reopen=%d)", attempts)
	}
	failing = false
	if err = j.Append([]byte("third")); err != nil {
		t.Fatal(err)
	}
	j.Close()
	again, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if len(recs) != 1 || string(recs[0]) != "third" {
		t.Fatalf("replay=%q", recs)
	}
}

// first creation of two nested directories needs every created entry,
// including the one in the pre-existing base directory, to sync before the first acknowledgement.
func TestFreshParentsAllSyncedBeforeAck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	base := t.TempDir()
	p := filepath.Join(base, "state", "engine", "j")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	old := fsync
	t.Cleanup(func() { fsync = old })
	seen := map[string]int{}
	bad := true
	fsync = func(f *os.File) error {
		if fi, e := f.Stat(); e == nil && fi.IsDir() {
			seen[f.Name()]++
		}
		if f.Name() == base && bad {
			return errors.New("parent IO")
		}
		return old(f)
	}
	if err = j.Append([]byte("blocked")); err == nil {
		j.Close()
		t.Fatalf("acknowledged without durable ancestors: %v", seen)
	}
	bad = false
	if err = j.Append([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{base, filepath.Join(base, "state"), filepath.Dir(p)} {
		if seen[dir] == 0 {
			t.Errorf("missing directory sync %s", dir)
		}
	}
	again, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if len(recs) != 1 || string(recs[0]) != "ok" {
		t.Fatalf("replay=%q", recs)
	}
}
