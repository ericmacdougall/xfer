package journal

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestAppendReplay(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, recs, err := Open(p)
	if err != nil || len(recs) != 0 {
		t.Fatalf("open: %v %d", err, len(recs))
	}
	for i := 0; i < 100; i++ {
		if err := j.Append([]byte(fmt.Sprintf("rec-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	j.Close()
	j2, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j2.Close()
	if len(recs) != 100 || string(recs[99]) != "rec-99" || string(recs[0]) != "rec-0" {
		t.Fatalf("replay mismatch: %d", len(recs))
	}
}

// A torn tail (crash mid-write) must be dropped, earlier records kept, and the file truncated so new appends are readable.
func TestTornTailTruncated(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, _ := Open(p)
	for i := 0; i < 10; i++ {
		j.Append([]byte(fmt.Sprintf("r%d", i)))
	}
	j.Close()
	st, _ := os.Stat(p)
	for cut := int64(1); cut < 10; cut++ { // chop every possible partial length off the last record
		b, _ := os.ReadFile(p)
		q := p + fmt.Sprint(cut)
		os.WriteFile(q, b[:int64(len(b))-cut], 0o600)
		j2, recs, err := Open(q)
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		if len(recs) != 9 {
			t.Fatalf("cut %d: want 9 recs got %d (size %d)", cut, len(recs), st.Size())
		}
		j2.Append([]byte("after"))
		j2.Close()
		_, recs, _ = Open(q)
		if len(recs) != 10 || string(recs[9]) != "after" {
			t.Fatalf("cut %d: append after truncate lost", cut)
		}
	}
}

// Damage in the middle is not a torn tail: the open fails with ErrCorrupt and the file is left as it was
// (revision 5; before, replay stopped at the damage and truncated the acknowledged records after it).
func TestCorruptMiddleFailsOpenWithoutTruncating(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, _ := Open(p)
	for i := 0; i < 5; i++ {
		j.Append(bytes.Repeat([]byte{byte('a' + i)}, 20))
	}
	j.Close()
	b, _ := os.ReadFile(p)
	b[len(b)/2] ^= 0xff
	os.WriteFile(p, b, 0o600)
	j2, recs, err := Open(p)
	if err == nil {
		j2.Close()
		t.Fatalf("corruption not detected, got %d records", len(recs))
	}
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(after, b) {
		t.Fatal("failed open changed the file")
	}
}

func TestCompact(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, _ := Open(p)
	for i := 0; i < 50; i++ {
		j.Append([]byte("x"))
	}
	if err := j.Compact([][]byte{[]byte("snap1"), []byte("snap2")}); err != nil {
		t.Fatal(err)
	}
	j.Append([]byte("post"))
	j.Close()
	_, recs, _ := Open(p)
	if len(recs) != 3 || string(recs[2]) != "post" {
		t.Fatalf("got %d", len(recs))
	}
}

func TestFileModeAndLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if _, _, err := Open(p); err == nil {
		t.Fatal("second open of a locked journal must fail")
	}
}

func TestOversizeRecordRejected(t *testing.T) {
	j, _, _ := Open(filepath.Join(t.TempDir(), "j.log"))
	defer j.Close()
	if err := j.Append(make([]byte, MaxRecord+1)); err == nil {
		t.Fatal("expected error")
	}
}

func FuzzReplay(f *testing.F) {
	f.Add([]byte("garbage"))
	f.Add([]byte{0, 0, 0, 5, 1, 2, 3, 4, 'h', 'e', 'l', 'l', 'o'})
	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(t.TempDir(), "j.log")
		os.WriteFile(p, b, 0o600)
		j, _, err := Open(p)
		if err != nil {
			// Arbitrary content either replays (a torn tail repaired) or is refused as corrupt, untouched.
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Open failed on arbitrary content with %v, want ErrCorrupt", err)
			}
			if after, _ := os.ReadFile(p); !bytes.Equal(after, b) {
				t.Fatal("refused open changed the file")
			}
			return
		}
		if err := j.Append([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		j.Close()
		_, recs, _ := Open(p)
		if len(recs) == 0 || string(recs[len(recs)-1]) != "ok" {
			t.Fatal("append after garbage lost")
		}
	})
}
