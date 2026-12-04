package engine

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"xfer/internal/journal"
)

// Regression tests from revision 5 of the hardening series (independent review findings).

// Regression test for the "stop before the common ancestor" substitution.
// The destination and all its parents below the common directory are absent
// when the upload begins. A failed sync of the common directory must survive
// restart even though the source rename has already completed.
func TestMoveSyncsCommonAncestor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync is a no-op on Windows")
	}
	e := newEnv(t, nil, nil)
	top := filepath.Join(e.root, "common")
	sourceDir := filepath.Join(top, "in", "deep")
	dest := filepath.Join(top, "new", "deep", "done")
	if err := os.MkdirAll(sourceDir, 0700); err != nil {
		t.Fatal(err)
	}
	src, want := e.file("common/in/deep/input", 80)
	ds := recordDirSyncs(t, "common")
	en := e.engine()
	u, err := en.Upload(UploadReq{Path: src, moveTo: dest})
	if err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if fileSum(t, filepath.Join(dest, "input")) != want {
		t.Fatal("renamed bytes differ")
	}
	if u.State != StateFailed || !u.PostPending || !ds.synced(top) {
		t.Fatalf("failed common barrier: state=%s pending=%v common attempted=%v", u.State, u.PostPending, ds.synced(top))
	}
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	defer en.Close()
	u, _ = en.Get(u.ID)
	if u == nil || u.State != StateFailed || !u.PostPending {
		t.Fatal("lost pending move")
	}
	en.Start()
	if err := en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if u.State != StateFailed || !u.PostPending {
		t.Fatalf("common failure persisted across restart but state=%s pending=%v", u.State, u.PostPending)
	}
	ds.clear()
	if err := en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if u.State != StateCompleted || u.PostPending {
		t.Fatalf("healthy restart: %+v", u)
	}
	for _, d := range []string{sourceDir, dest, filepath.Dir(dest), filepath.Dir(filepath.Dir(dest)), top} {
		if !ds.synced(d) {
			t.Errorf("missing directory barrier %s", d)
		}
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) || fileSum(t, filepath.Join(dest, "input")) != want {
		t.Fatal("unexpected files after rename")
	}
	t.Log("common directory failure kept pending on first attempt and again after restart; source, destination and three ancestors synced after recovery")
}

// Regression test for the "omit the durable bytes on replay" substitution: a replayed
// completed transfer keeps its exact last record through two reopen and compaction cycles.
func TestCompactionKeepsReplayedTransferRecord(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	src, _ := e.file("input", 500)
	u, err := en.Upload(UploadReq{Path: src})
	if err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if u.State != StateCompleted || u.PartsDone != u.PartsTotal || u.PartsDone == 0 {
		t.Fatal(u)
	}
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	readRecord := func() []byte {
		j, records, err := journal.Open(filepath.Join(e.state, "journal.log"))
		if err != nil {
			t.Fatal(err)
		}
		defer j.Close()
		var last []byte
		for _, raw := range records {
			var r rec
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			if r.Tr != nil && r.Tr.ID == u.ID {
				last = raw
			}
		}
		if last == nil {
			t.Fatal("replayed completed transfer missing from the compacted journal")
		}
		return last
	}
	original := readRecord()
	for i := 0; i < 2; i++ {
		en = e.replayed()
		tu, ok := en.Get(u.ID)
		if !ok || tu.State != StateCompleted || tu.PartsDone != u.PartsDone {
			t.Fatal(tu)
		}
		if err := en.Compact(); err != nil {
			t.Fatal(err)
		}
		if err := en.Close(); err != nil {
			t.Fatal(err)
		}
		if got := readRecord(); !bytes.Equal(got, original) {
			t.Fatalf("cycle %d changed the last record", i)
		}
	}
}
