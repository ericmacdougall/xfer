package journal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Regression tests from revision 7 of the hardening series (independent review findings).

// A record of exactly MaxRecord bytes is legal: Append accepts it and Open replays it.
func TestMaxRecordRoundTrips(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("A"), MaxRecord)
	if err = j.Append(want); err != nil {
		t.Fatal(err)
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	j, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if len(recs) != 1 || !bytes.Equal(recs[0], want) {
		t.Fatal("a record of exactly MaxRecord bytes did not round trip")
	}
}

// A complete, valid frame between a damaged length and a torn final frame proves acknowledged records follow
// the damage, even though it does not end at the end of the file: Open fails and leaves every byte.
func TestInteriorValidFrameBlocksTruncation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"first", "middle", "intact", "last"} {
		if err := j.Append([]byte(r)); err != nil {
			t.Fatal(err)
		}
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	// Lose the last payload byte and damage the second record's length so its extent crosses the end of the
	// file. "intact" survives complete between them.
	blob = blob[:len(blob)-1]
	binary.BigEndian.PutUint32(blob[13:], 261)
	if err = os.WriteFile(p, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	j, _, err = Open(p)
	if j != nil {
		j.Close()
	}
	after, rerr := os.ReadFile(p)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !errors.Is(err, ErrCorrupt) || !bytes.Equal(blob, after) {
		t.Fatalf("an intact interior frame must prevent truncation: err=%v, %d bytes before, %d after", err, len(blob), len(after))
	}
}

// Compact never publishes a snapshot Open would refuse: an entry over MaxRecord fails the compaction, the
// journal file is unchanged, the instance keeps appending to it, and it reopens with every record.
func TestCompactRefusesEntryOverMaxRecord(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"one", "two"} {
		if err := j.Append([]byte(r)); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	err = j.Compact([][]byte{[]byte("one"), bytes.Repeat([]byte("B"), MaxRecord+1)})
	if err == nil {
		t.Error("Compact published an entry larger than MaxRecord")
	}
	after, rerr := os.ReadFile(p)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("a refused compaction changed the journal: %d bytes before, %d after", len(before), len(after))
	}
	if _, serr := os.Stat(p + ".compact"); !os.IsNotExist(serr) {
		t.Errorf("a refused compaction left its replacement file: %v", serr)
	}
	if err := j.Append([]byte("three")); err != nil {
		t.Fatalf("append after a refused compaction: %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, recs, err := Open(p)
	if err != nil {
		t.Fatalf("reopen after a compaction attempt: %v", err)
	}
	defer j.Close()
	if len(recs) != 3 || string(recs[2]) != "three" {
		t.Fatalf("records after reopen: %q", recs)
	}
}

// The Compact check admits exactly what Open admits: an entry of MaxRecord bytes is compacted, published and
// replayed.
func TestCompactKeepsEntryOfExactlyMaxRecord(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("C"), MaxRecord)
	if err := j.Compact([][]byte{[]byte("one"), want}); err != nil {
		t.Fatalf("Compact refused an entry of exactly MaxRecord bytes: %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, recs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if len(recs) != 2 || !bytes.Equal(recs[1], want) {
		t.Fatalf("compacted records did not round trip: %d records", len(recs))
	}
}
