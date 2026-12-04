package journal

import (
	"os"
	"path/filepath"
	"testing"
)

// Flipping only the high bit of the stored CRC (its low byte unchanged) must invalidate the record.
func TestCRCHighBitFlipRejected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Append([]byte("record")); err != nil {
		t.Fatal(err)
	}
	j.Close()
	b, _ := os.ReadFile(p)
	b[4] ^= 0x80 // header: 4-byte big-endian length, then 4-byte big-endian CRC; b[4] is the CRC's high byte
	os.WriteFile(p, b, 0o600)
	j, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if len(recs) != 0 {
		t.Fatalf("record with corrupted CRC high bit replayed: %q", recs)
	}
}

// The torn tail must be cut back to exactly the last good record, observable before any further append.
func TestTornTailRepairedToExactLength(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.log")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	j.Append([]byte("one"))
	j.Append([]byte("three"))
	j.Close()
	good := int64(8+3) + int64(8+5)
	f, _ := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	f.Write([]byte{0, 0, 0, 20, 9, 9, 9, 9, 'p', 'a'}) // header plus 2 of 20 payload bytes
	f.Close()
	j, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	st, _ := os.Stat(p)
	if len(recs) != 2 || st.Size() != good || j.Size() != good {
		t.Fatalf("after repair: %d records, file %d bytes, journal size %d; want 2, %d, %d", len(recs), st.Size(), j.Size(), good, good)
	}
}
