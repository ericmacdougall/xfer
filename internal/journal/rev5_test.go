package journal

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// Regression tests from revision 5 of the hardening series (independent review findings).

// eioOnce returns one EIO once at least after bytes have been delivered, like a transient storage read error.
type eioOnce struct {
	r     io.Reader
	after int64
	read  int64
	fired bool
}

func (e *eioOnce) Read(p []byte) (int, error) {
	if !e.fired && e.read >= e.after {
		e.fired = true
		return 0, &os.PathError{Op: "read", Path: "journal", Err: syscall.EIO}
	}
	if !e.fired && e.read+int64(len(p)) > e.after {
		p = p[:e.after-e.read]
	}
	n, err := e.r.Read(p)
	e.read += int64(n)
	return n, err
}

func injectReadError(t *testing.T, after int64) {
	old := openReader
	openReader = func(f *os.File) io.Reader {
		openReader = old // only the next open sees the fault
		return &eioOnce{r: f, after: after}
	}
	t.Cleanup(func() { openReader = old })
}

// a transient read error while replaying on reopen must fail the open and leave the file as it was;
// a later healthy open replays every acknowledged record.
func TestTransientReadErrorOnReopenNeverTruncates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	a := bytes.Repeat([]byte{'a'}, 65528) // fills the replay buffer exactly with its header
	if err = j.Append(a); err != nil {
		t.Fatal(err)
	}
	if err = j.Append([]byte("b")); err != nil {
		t.Fatal(err)
	}
	j.Close()
	before, _ := os.Stat(p)
	for _, at := range []int64{100, 65536} { // inside the first record's payload; the second record's header
		injectReadError(t, at)
		j2, recs, err := Open(p)
		if err == nil {
			j2.Close()
			t.Fatalf("read error at %d: open succeeded with %d records", at, len(recs))
		}
		if !errors.Is(err, syscall.EIO) {
			t.Fatalf("read error at %d: open error does not carry it: %v", at, err)
		}
		after, _ := os.Stat(p)
		if after.Size() != before.Size() {
			t.Fatalf("read error at %d: file length changed from %d to %d after a failed open", at, before.Size(), after.Size())
		}
	}
	j3, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j3.Close()
	if len(recs) != 2 || !bytes.Equal(recs[0], a) || string(recs[1]) != "b" {
		t.Fatalf("healthy reopen replayed %d records", len(recs))
	}
}

// an invalid record followed by more bytes than it declares is not a torn tail (a crash during one
// append can only leave a prefix of that append at the end of the file): open fails and nothing is truncated.
func TestInvalidRecordBeforeValidDataFailsOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"one", "two", "three"} {
		if err = j.Append([]byte(r)); err != nil {
			t.Fatal(err)
		}
	}
	j.Close()
	b, _ := os.ReadFile(p)
	b[8+3+8] ^= 0x01 // first payload byte of "two"
	if err = os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	j2, recs, err := Open(p)
	if err == nil {
		j2.Close()
		t.Fatalf("open accepted a corrupt record before valid data (%d records)", len(recs))
	}
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(after, b) {
		t.Fatal("a failed open changed the journal")
	}
}

// the last record, whose payload is present in full length but does not match its CRC, is still a
// torn tail (the file size was extended before the data reached the disk) and is repaired.
func TestFullLengthBadLastRecordIsTornTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	j.Append([]byte("one"))
	j.Append([]byte("two"))
	j.Close()
	b, _ := os.ReadFile(p)
	b[len(b)-1] ^= 0x01
	os.WriteFile(p, b, 0o600)
	j2, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j2.Close()
	if st, _ := os.Stat(p); len(recs) != 1 || st.Size() != 8+3 {
		t.Fatalf("got %d records, file %d bytes", len(recs), st.Size())
	}
}

// Regression test for the "omit the filesystem root" substitution: every open re-establishes the
// barrier on the root itself; an append is refused while the root fails to sync, on every open.
func TestRootBarrierOnEveryOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	path := filepath.Join(t.TempDir(), "state", "j")
	old := fsync
	t.Cleanup(func() { fsync = old })
	rejectRoot := false
	rootCalls := 0
	fsync = func(f *os.File) error {
		if f.Name() == string(filepath.Separator) {
			rootCalls++
			if rejectRoot {
				return errors.New("injected volume root fsync failure")
			}
		}
		return old(f)
	}
	for i := 0; i < 2; i++ {
		j, records, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(records) != i {
			t.Fatalf("open %d replayed %q", i, records)
		}
		rejectRoot, rootCalls = true, 0
		if err := j.Append([]byte("blocked")); err == nil || rootCalls != 1 {
			t.Fatalf("open %d: append=%v root sync attempts=%d", i, err, rootCalls)
		}
		rejectRoot = false
		if err := j.Append([]byte("ack")); err != nil || rootCalls != 2 {
			t.Fatalf("open %d: retry=%v root sync attempts=%d", i, err, rootCalls)
		}
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
	}
	j, records, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if len(records) != 2 || string(records[0]) != "ack" || string(records[1]) != "ack" {
		t.Fatalf("final replay %q", records)
	}
}
