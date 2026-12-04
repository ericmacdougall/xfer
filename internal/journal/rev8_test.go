package journal

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// regression test for InteriorOversizePreservesFiles: an oversized entry in the middle of
// a snapshot is refused like a first or last one. The active journal keeps its bytes and file identity, an
// existing replacement-path file is untouched, and the journal stays writable.
func TestCompactRefusesOversizeInteriorEntry(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal")
	j, _, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Append([]byte("original")); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p+".compact", []byte("scratch sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = j.Compact([][]byte{[]byte("first"), bytes.Repeat([]byte("a"), MaxRecord+1), []byte("last")}); err == nil {
		t.Fatal("accepted an oversized interior entry")
	}
	after, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	active, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := os.ReadFile(p + ".compact")
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || !bytes.Equal(active, original) || string(scratch) != "scratch sentinel" {
		t.Fatalf("refusal altered the journal (%d bytes, was %d; same file %v) or the replacement path (%q)", len(active), len(original), os.SameFile(before, after), scratch)
	}
	if err = j.Append([]byte("next")); err != nil {
		t.Fatal(err)
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	j, rs, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if len(rs) != 2 || string(rs[0]) != "original" || string(rs[1]) != "next" {
		t.Fatalf("unexpected records: %q", rs)
	}
}
