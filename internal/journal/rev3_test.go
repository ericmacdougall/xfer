package journal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Regression tests from revision 3 of the hardening series (independent review findings).

func failDirSync(t *testing.T) (stop func()) {
	old := fsync
	on := true
	fsync = func(f *os.File) error {
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if on && st.IsDir() {
			return errors.New("persistent dir sync failure")
		}
		return old(f)
	}
	t.Cleanup(func() { fsync = old })
	return func() { on = false }
}

// a directory sync failure must keep blocking appends after the journal is reopened, until a directory
// sync succeeds.
func TestReopenRequiresDirectorySync(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Append([]byte("a")); err != nil {
		t.Fatal(err)
	}
	stop := failDirSync(t)
	if err = j.Compact([][]byte{[]byte("a")}); err == nil {
		t.Fatal("injection missed")
	}
	if err = j.Append([]byte("b")); err == nil {
		t.Fatal("append before reopen succeeded")
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	j, _, err = Open(p)
	if err == nil {
		if err = j.Append([]byte("c")); err == nil {
			t.Fatal("append after reopen acknowledged with directory sync failure still active")
		}
		j.Close()
	}
	stop()
	j, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Append([]byte("d")); err != nil {
		t.Fatalf("append once the directory syncs: %v", err)
	}
	j.Close()
	_, recs, _ = Open(p)
	if len(recs) != 2 || string(recs[1]) != "d" {
		t.Fatalf("replay got %q", recs)
	}
}

// first creation, including a newly created parent directory, needs a successful directory sync before
// the first append is acknowledged.
func TestFirstCreationRequiresDirectorySync(t *testing.T) {
	p := filepath.Join(t.TempDir(), "new", "j")
	failDirSync(t)
	j, _, err := Open(p)
	if err != nil {
		return
	}
	defer j.Close()
	if err = j.Append([]byte("x")); err == nil {
		t.Fatal("first append acknowledged although the new journal's directory entry is not durable")
	}
}

// the replacement journal must be locked before it is published. A competing opener arriving while the
// compaction syncs the directory must be refused, and every acknowledged append must survive reopen.
func TestCompactLocksReplacementBeforePublishing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Append([]byte("a")); err != nil {
		t.Fatal(err)
	}
	old := fsync
	defer func() { fsync = old }()
	var other *Journal
	var otherErr error
	tried := false
	fsync = func(f *os.File) error {
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if st.IsDir() && !tried {
			tried = true
			other, _, otherErr = Open(p)
		}
		return old(f)
	}
	cerr := j.Compact([][]byte{[]byte("a")})
	if !tried {
		t.Fatal("hook not reached")
	}
	if otherErr == nil {
		other.Close()
		j.Close()
		t.Fatalf("a second opener acquired the published replacement during compaction (compact error: %v)", cerr)
	}
	if cerr != nil {
		t.Fatalf("compaction failed: %v", cerr)
	}
	if err = j.Append([]byte("ack")); err != nil {
		t.Fatalf("append after compaction: %v", err)
	}
	j.Close()
	again, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if len(recs) != 2 || string(recs[0]) != "a" || string(recs[1]) != "ack" {
		t.Fatalf("replay after compaction got %q", recs)
	}
}
