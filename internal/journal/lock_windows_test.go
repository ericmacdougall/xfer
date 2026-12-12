package journal

import (
	"path/filepath"
	"testing"
)

// This is a native Windows test. Cross-compiling the package cannot test locks.
func TestWindowsJournalExcludesSecondWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	j, _, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if err := j.Append([]byte("first")); err != nil {
		t.Fatal(err)
	}
	if other, _, err := Open(path); err == nil {
		other.Close()
		t.Fatal("second writer accepted while journal is locked")
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	next, records, err := Open(path)
	if err != nil {
		t.Fatalf("reopen after close: %v", err)
	}
	defer next.Close()
	if len(records) != 1 || string(records[0]) != "first" {
		t.Fatalf("unexpected replay after close: %q", records)
	}
}

func TestWindowsJournalCompactionKeepsWriterExclusion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	j, _, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if err := j.Append([]byte("original")); err != nil {
		t.Fatal(err)
	}
	first := "replacement"
	if err := j.Compact([][]byte{[]byte(first)}); err != nil {
		// Windows may refuse renaming either open file. In that case
		// the old journal must remain locked and usable.
		first = "original"
		t.Logf("compaction refused: %v", err)
	}
	if other, _, err := Open(path); err == nil {
		other.Close()
		t.Fatal("second writer accepted after compaction attempt")
	}
	if err := j.Append([]byte("next")); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	next, records, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if len(records) != 2 || string(records[0]) != first || string(records[1]) != "next" {
		t.Fatalf("bad replay after compaction attempt: %q", records)
	}
}
