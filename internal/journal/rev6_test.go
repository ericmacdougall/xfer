package journal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Regression tests from revision 6 of the hardening series (independent review findings).

// threeRecords writes the acknowledged records "one", "two" and "three" (35 bytes) and returns the path and
// the file's bytes.
func threeRecords(t *testing.T) (string, []byte) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "journal")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"one", "two", "three"} {
		if err := j.Append([]byte(r)); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, b
}

// setLength rewrites the length field of the record at off and writes the file.
func setLength(t *testing.T, p string, b []byte, off int, n uint32) []byte {
	t.Helper()
	c := append([]byte(nil), b...)
	binary.BigEndian.PutUint32(c[off:], n)
	if err := os.WriteFile(p, c, 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

// mustRefuse requires Open to fail with ErrCorrupt and leave the file unchanged.
func mustRefuse(t *testing.T, p string, want []byte) {
	t.Helper()
	j, recs, err := Open(p)
	if j != nil {
		j.Close()
	}
	after, rerr := os.ReadFile(p)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !errors.Is(err, ErrCorrupt) || !bytes.Equal(after, want) {
		t.Fatalf("open: err %v, %d records, file %d bytes (was %d); a later acknowledged record was not preserved for recovery", err, len(recs), len(after), len(want))
	}
}

// a length above what the writer can produce is never a torn append, even when its extent passes the
// end of the file. The middle record's length 3 with bit 24 flipped (16,777,219), and MaxRecord+1.
func TestImpossibleLengthFailsOpenWithoutTruncating(t *testing.T) {
	for _, n := range []uint32{3 ^ 1<<24, MaxRecord + 1} {
		p, b := threeRecords(t)
		mustRefuse(t, p, setLength(t, p, b, 11, n))
	}
	// The last record too: a torn append cannot declare more than MaxRecord either.
	p, b := threeRecords(t)
	mustRefuse(t, p, setLength(t, p, b, 22, 1<<31))
}

// A fully present, correctly checksummed frame above the writer limit fails
// the open without changing the file.
func TestOversizeCompleteFrameFailsOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal")
	b := encode(make([]byte, MaxRecord+1))
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, p, b)
}

// a plausible damaged length in the middle record, whose extent passes the end of the file (3 with bit
// 8 flipped, 259) or reaches it exactly (16, so the CRC fails on the last byte), is followed by a complete,
// checksummed record; the region is therefore not one torn append and the open fails.
func TestPlausibleDamagedLengthBeforeValidRecordFailsOpen(t *testing.T) {
	for _, n := range []uint32{3 ^ 1<<8, 16} {
		p, b := threeRecords(t)
		mustRefuse(t, p, setLength(t, p, b, 11, n))
	}
}

// residual, pinned: a damaged length in the last record cannot be told from a torn append (nothing
// follows it), so that record is discarded as a torn tail. README failure semantics documents this.
func TestDamagedLengthOfLastRecordIsRepairedAsTornTail(t *testing.T) {
	p, b := threeRecords(t)
	setLength(t, p, b, 22, 300)
	j, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if st, _ := os.Stat(p); len(recs) != 2 || st.Size() != 22 {
		t.Fatalf("got %d records, file %d bytes", len(recs), st.Size())
	}
}

// control: a torn append whose size was extended before its data arrived (the rest reads as zeros) is
// still repaired.
func TestZeroFilledTornAppendIsRepaired(t *testing.T) {
	p, b := threeRecords(t)
	frame := encode([]byte("a record that did not reach the disk"))
	torn := append(append([]byte(nil), frame[:10]...), make([]byte, len(frame)-10)...)
	if err := os.WriteFile(p, append(append([]byte(nil), b...), torn...), 0o600); err != nil {
		t.Fatal(err)
	}
	j, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if st, _ := os.Stat(p); len(recs) != 3 || st.Size() != int64(len(b)) {
		t.Fatalf("got %d records, file %d bytes", len(recs), st.Size())
	}
}
