package engine

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// a resumed download re-hashes the chunks its journal says are done before
// skipping them. Bytes of a journalled chunk damaged while the daemon was down must be fetched again, not
// published.
func TestDownloadResumeRehashesJournalledParts(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), func(c *Config) { c.Workers = 1 })
	en := e.engine()
	src, want := e.file("rb.bin", 10*256<<10)
	tr, _ := en.Upload(UploadReq{Path: src})
	tr = wait(t, en, tr.ID)
	block := make(chan struct{})
	s.getHook = func(call int64, rc io.ReadCloser) (io.ReadCloser, error) {
		if call > 4 {
			<-block
		}
		return rc, nil
	}
	dl, _ := en.Download(DownloadReq{ObjectID: tr.ObjectID, DestDir: e.root, Name: "rb.out"})
	for s.getCalls.Load() < 5 {
		time.Sleep(5 * time.Millisecond)
	}
	en.Crash()
	close(block)
	en.Drain()
	s.getHook = nil
	// damage the first chunk, which the journal records as done
	f, err := os.OpenFile(filepath.Join(e.root, stagingName(dl.ID)), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("CORRUPTED"), 10); err != nil {
		t.Fatal(err)
	}
	f.Close()
	en2 := e.engine()
	defer en2.Close()
	dl2 := wait(t, en2, dl.ID)
	if dl2.State == StateCompleted && fileSum(t, filepath.Join(e.root, "rb.out")) != want {
		t.Fatal("resumed download published bytes that do not match the object (journalled chunk not re-verified)")
	}
	if dl2.State != StateCompleted {
		t.Fatalf("resumed download did not recover: %+v", dl2)
	}
}
