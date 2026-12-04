package engine

import (
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"sync"
	"testing"
)

// faultyJournal wraps the engine's journal and fails the appends selected by fail.
type faultyJournal struct {
	journalLog
	fail  func(r rec) bool // guarded by mu; change it with setFail
	mu    sync.Mutex
	parts int // part records that reached the real journal
}

func (f *faultyJournal) setFail(fn func(r rec) bool) { f.mu.Lock(); f.fail = fn; f.mu.Unlock() }

func (f *faultyJournal) Append(b []byte) error {
	var r rec
	_ = json.Unmarshal(b, &r)
	f.mu.Lock()
	fail := f.fail(r)
	f.mu.Unlock()
	if fail {
		return errors.New("injected journal failure: no space left on device")
	}
	if err := f.journalLog.Append(b); err != nil {
		return err
	}
	if r.T == "part" {
		f.mu.Lock()
		f.parts++
		f.mu.Unlock()
	}
	return nil
}

func (f *faultyJournal) durableParts() int { f.mu.Lock(); defer f.mu.Unlock(); return f.parts }

func injectJournal(en *Engine, fail func(r rec) bool) *faultyJournal {
	en.jmu.Lock()
	defer en.jmu.Unlock()
	en.mu.Lock()
	defer en.mu.Unlock()
	fj := &faultyJournal{journalLog: en.j, fail: fail}
	en.j = fj
	return fj
}

func injectSync(t *testing.T, fail func(fi os.FileInfo) bool) {
	old := syncFile
	syncFile = func(f *os.File) error {
		if fi, err := f.Stat(); err == nil && fail(fi) {
			return errors.New("injected fsync failure: input/output error")
		}
		return old(f)
	}
	t.Cleanup(func() { syncFile = old })
}

func TestUploadPartAppendFailureStopsTransferAndKeepsSource(t *testing.T) {
	e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
	en := e.engine()
	defer en.Close()
	fj := injectJournal(en, func(r rec) bool { return r.T == "part" })
	src, want := e.file("p.bin", 3*256<<10)
	tr, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.State == StateCompleted || tr.PartsDone != 0 || fj.durableParts() != 0 {
		t.Fatalf("progress acknowledged although its journal record failed: state %s parts %d", tr.State, tr.PartsDone)
	}
	if fileSum(t, src) != want {
		t.Fatal("source changed")
	}
}

func TestUploadChecksumRecordFailurePreventsSourceDelete(t *testing.T) {
	e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
	en := e.engine()
	defer en.Close()
	injectJournal(en, func(r rec) bool { return r.T == "tr" && r.Tr != nil && r.Tr.Checksum != "" })
	src, want := e.file("c.bin", 1000)
	tr, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.State == StateCompleted {
		t.Fatalf("completion acknowledged although it could not be recorded: %+v", tr)
	}
	if _, err := os.Stat(src); err != nil || fileSum(t, src) != want {
		t.Fatalf("source deleted before its verified completion was durable: %v", err)
	}
}

func TestDownloadPartAppendFailureStopsTransfer(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("d.bin", 3*256<<10)
	up, _ := en.Upload(UploadReq{Path: src})
	up = wait(t, en, up.ID)
	fj := injectJournal(en, func(r rec) bool { return r.T == "part" })
	dl, err := en.Download(DownloadReq{ObjectID: up.ObjectID, DestDir: e.root, Name: "d.out"})
	if err != nil {
		t.Fatal(err)
	}
	dl = wait(t, en, dl.ID)
	if dl.State == StateCompleted || dl.PartsDone != 0 || fj.durableParts() != 0 {
		t.Fatalf("download progress acknowledged although its journal record failed: state %s parts %d", dl.State, dl.PartsDone)
	}
}

// Kills the "data sync ordering" mutation: a part may only be journalled after its bytes are synced.
func TestDownloadDataSyncBeforeProgress(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("s.bin", 3*256<<10)
	up, _ := en.Upload(UploadReq{Path: src})
	up = wait(t, en, up.ID)
	fj := injectJournal(en, func(rec) bool { return false })
	injectSync(t, func(fi os.FileInfo) bool { return fi.Mode().IsRegular() })
	dl, err := en.Download(DownloadReq{ObjectID: up.ObjectID, DestDir: e.root, Name: "s.out"})
	if err != nil {
		t.Fatal(err)
	}
	dl = wait(t, en, dl.ID)
	if dl.State == StateCompleted || dl.PartsDone != 0 || fj.durableParts() != 0 {
		t.Fatalf("part recorded although its data sync failed: state %s parts %d durable %d", dl.State, dl.PartsDone, fj.durableParts())
	}
}

func TestDownloadDirSyncFailureNotCompleted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory fsync is not supported on windows")
	}
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("y.bin", 1000)
	up, _ := en.Upload(UploadReq{Path: src})
	up = wait(t, en, up.ID)
	injectSync(t, func(fi os.FileInfo) bool { return fi.IsDir() })
	dl, err := en.Download(DownloadReq{ObjectID: up.ObjectID, DestDir: e.root, Name: "y.out"})
	if err != nil {
		t.Fatal(err)
	}
	dl = wait(t, en, dl.ID)
	if dl.State == StateCompleted {
		t.Fatalf("download reported complete although the directory entry was not made durable: %+v", dl)
	}
}

func TestCreateNotAcknowledgedWhenRecordFails(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	injectJournal(en, func(r rec) bool { return r.T == "tr" })
	src, _ := e.file("n.bin", 1000)
	if tr, err := en.Upload(UploadReq{Path: src, IdemKey: "k1"}); err == nil {
		t.Fatalf("upload accepted although it could not be recorded: %+v", tr)
	}
	if tr, err := en.Download(DownloadReq{ObjectID: "whatever", DestDir: e.root, Name: "n.out"}); err == nil {
		t.Fatalf("download accepted although it could not be recorded: %+v", tr)
	}
	if n := len(en.List()); n != 0 {
		t.Fatalf("%d unrecorded transfers left in memory", n)
	}
}

// a failed "running" record must stop the dispatch; the transfer
// must not run, complete or touch its source.
func TestRunningRecordFailureBlocksDispatch(t *testing.T) {
	e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
	en := e.engine()
	defer en.Close()
	var mu sync.Mutex
	hit := false
	injectJournal(en, func(r rec) bool {
		mu.Lock()
		defer mu.Unlock()
		if !hit && r.T == "tr" && r.Tr != nil && r.Tr.State == StateRunning {
			hit = true
			return true
		}
		return false
	})
	src, want := e.file("run.bin", 1000)
	tr, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	mu.Lock()
	h := hit
	mu.Unlock()
	if !h {
		t.Fatal("injection missed")
	}
	if tr.State != StateFailed {
		t.Fatalf("transfer dispatched although its running record failed: state %s", tr.State)
	}
	if _, err := os.Stat(src); err != nil || fileSum(t, src) != want {
		t.Fatalf("source touched although the running record failed: %v", err)
	}
}

// Remove must not acknowledge or forget a transfer whose "rm" record failed.
func TestRemoveRecordFailureKeepsTransfer(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("rm.bin", 1000)
	tr, err := en.Upload(UploadReq{Path: src, IdemKey: "rm-k"})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	injectJournal(en, func(r rec) bool { return r.T == "rm" })
	if err := en.Remove(tr.ID, false); err == nil {
		t.Fatal("Remove acknowledged a failed rm append")
	}
	if _, ok := en.Get(tr.ID); !ok {
		t.Fatal("transfer forgotten in memory although its removal was not recorded")
	}
	if again, err := en.Upload(UploadReq{Path: src, IdemKey: "rm-k"}); err != nil || again.ID != tr.ID {
		t.Fatalf("idempotency mapping lost after a failed removal: %v %+v", err, again)
	}
}
