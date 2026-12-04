package journal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func failSync(t *testing.T) {
	old := fsync
	fsync = func(*os.File) error { return errors.New("injected fsync failure") }
	t.Cleanup(func() { fsync = old })
}

func TestOpenRepairSyncErrorPropagates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Append([]byte("good")); err != nil {
		t.Fatal(err)
	}
	j.Close()
	f, _ := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	f.Write([]byte{0, 0, 0, 9, 1, 2}) // torn header
	f.Close()
	failSync(t)
	if j, _, err := Open(p); err == nil {
		j.Close()
		t.Fatal("Open succeeded although the repair truncation could not be synced")
	}
}

// A failed Append must not leave its bytes behind to be replayed later as if it had succeeded,
// and must not corrupt the records appended after it.
func TestFailedAppendIsRolledBack(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Append([]byte("a")); err != nil {
		t.Fatal(err)
	}
	old := fsync
	first := true
	fsync = func(f *os.File) error { // the append's sync fails; the rollback's sync succeeds
		if first {
			first = false
			return errors.New("injected fsync failure")
		}
		return old(f)
	}
	err = j.Append([]byte("b"))
	fsync = old
	if err == nil {
		t.Fatal("Append reported success although fsync failed")
	}
	if err := j.Append([]byte("c")); err != nil {
		t.Fatal(err)
	}
	j.Close()
	_, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range recs {
		got = append(got, string(r))
	}
	if len(got) != 2 || got[0] != "a" || got[1] != "c" {
		t.Fatalf("replayed %q, want [a c]", got)
	}
}

// the rollback truncation of a failed append is itself synced, so the failed record cannot
// reappear after power loss.
func TestRollbackTruncationIsSynced(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if err := j.Append([]byte("a")); err != nil { // includes the directory sync every Open requires
		t.Fatal(err)
	}
	calls := 0
	old := fsync
	fsync = func(f *os.File) error {
		calls++
		if calls == 1 {
			return errors.New("injected fsync failure")
		}
		return old(f)
	}
	defer func() { fsync = old }()
	if err := j.Append([]byte("b")); err == nil {
		t.Fatal("Append reported success although fsync failed")
	}
	if calls != 2 {
		t.Fatalf("rollback truncation not synced: %d fsync calls, want 2", calls)
	}
}

// If even the rollback cannot be synced, the on-disk state is unknown: the journal must refuse further
// appends instead of acknowledging records behind a failed one that may reappear.
func TestUnsyncedRollbackStopsAppends(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if err := j.Append([]byte("a")); err != nil { // includes the directory sync every Open requires
		t.Fatal(err)
	}
	old := fsync
	fsync = func(*os.File) error { return errors.New("injected fsync failure") }
	err = j.Append([]byte("b"))
	fsync = old
	if err == nil {
		t.Fatal("Append reported success although fsync failed")
	}
	if err := j.Append([]byte("c")); err == nil {
		t.Fatal("Append acknowledged after a rollback that was not made durable")
	}
}

// The directory sync after a compaction rename is checked; until it succeeds, appends are not acknowledged
// (they would go to a file whose name might not survive power loss).
func TestCompactDirSyncErrorPropagates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if err := j.Append([]byte("a")); err != nil {
		t.Fatal(err)
	}
	old := fsync
	failDir := true
	fsync = func(f *os.File) error {
		if st, err := f.Stat(); err == nil && st.IsDir() && failDir {
			return errors.New("injected directory fsync failure")
		}
		return old(f)
	}
	defer func() { fsync = old }()
	if err := j.Compact([][]byte{[]byte("a")}); err == nil {
		t.Fatal("Compact reported success although the directory sync failed")
	}
	if err := j.Append([]byte("b")); err == nil {
		t.Fatal("Append acknowledged while the compacted journal's directory entry was not durable")
	}
	failDir = false
	if err := j.Append([]byte("c")); err != nil {
		t.Fatalf("Append after the directory sync recovered: %v", err)
	}
	j.Close()
	_, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || string(recs[0]) != "a" || string(recs[1]) != "c" {
		t.Fatalf("replayed %q", recs)
	}
}
