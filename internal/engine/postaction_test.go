package engine

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"xfer/internal/backend"
)

// uploadCounter counts the calls that would mean "uploading again".
type uploadCounter struct {
	backend.Backend
	creates, puts, completes atomic.Int64
}

func (c *uploadCounter) CreateUpload(ctx context.Context, r backend.CreateReq) (*backend.Object, error) {
	c.creates.Add(1)
	return c.Backend.CreateUpload(ctx, r)
}

func (c *uploadCounter) PutPart(ctx context.Context, id string, n int, sha string, size int64, body io.Reader) error {
	c.puts.Add(1)
	return c.Backend.PutPart(ctx, id, n, sha, size, body)
}

func (c *uploadCounter) Complete(ctx context.Context, id string, parts []backend.Part) (*backend.Object, error) {
	c.completes.Add(1)
	return c.Backend.Complete(ctx, id, parts)
}

func withCounter(c **uploadCounter) func(backend.Backend) backend.Backend {
	return func(b backend.Backend) backend.Backend { *c = &uploadCounter{Backend: b}; return *c }
}

// replayed opens a second engine on the same state without starting it, so the durable state can be inspected.
func (e *env) replayed() *Engine {
	e.t.Helper()
	cfg := e.cfg
	cfg.Backend = e.be
	en, err := New(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return en
}

// fail exactly the completed-state append after the source was deleted. The durable state
// must say "finalized, post-action pending", and a restart must finish without uploading again.
func TestCompletedRecordFailureAfterDeleteReplaysPostAction(t *testing.T) {
	var c *uploadCounter
	e := newEnv(t, withCounter(&c), func(cf *Config) { cf.AllowSourceDelete = true })
	en := e.engine()
	injectJournal(en, func(r rec) bool { return r.T == "tr" && r.Tr != nil && r.Tr.State == StateCompleted })
	src, _ := e.file("del.bin", 3*256<<10)
	tr, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.State == StateCompleted {
		t.Fatalf("completion reported although it was not recorded: %+v", tr)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("test premise: the source should have been deleted before the completed append (%v)", err)
	}
	en.Close()

	en2 := e.replayed()
	d, ok := en2.Get(tr.ID)
	if !ok || d.Checksum == "" || !d.PostPending || d.State == StateCompleted {
		t.Fatalf("durable state does not record finalized + post-action pending: %+v", d)
	}
	creates, puts, completes := c.creates.Load(), c.puts.Load(), c.completes.Load()
	en2.Start()
	defer en2.Close()
	d = wait(t, en2, tr.ID)
	if d.State != StateCompleted || d.PostPending || d.Checksum != tr.Checksum {
		t.Fatalf("replay did not finish the transfer: %+v", d)
	}
	if c.creates.Load() != creates || c.puts.Load() != puts || c.completes.Load() != completes {
		t.Fatalf("replay uploaded again: creates %d puts %d completes %d", c.creates.Load()-creates, c.puts.Load()-puts, c.completes.Load()-completes)
	}
}

// Same for the move post-action (watch folders): the moved file must not be moved again or re-uploaded.
func TestCompletedRecordFailureAfterMoveReplaysPostAction(t *testing.T) {
	var c *uploadCounter
	e := newEnv(t, withCounter(&c), nil)
	en := e.engine()
	injectJournal(en, func(r rec) bool { return r.T == "tr" && r.Tr != nil && r.Tr.State == StateCompleted })
	src, want := e.file("mv.bin", 1000)
	doneDir := filepath.Join(e.root, ".xfer-done")
	tr, err := en.Upload(UploadReq{Path: src, moveTo: doneDir})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	en.Close()
	en2 := e.replayed()
	if d, _ := en2.Get(tr.ID); d == nil || d.Checksum == "" || !d.PostPending {
		t.Fatalf("durable state does not record finalized + post-action pending: %+v", d)
	}
	puts, completes := c.puts.Load(), c.completes.Load()
	en2.Start()
	defer en2.Close()
	if d := wait(t, en2, tr.ID); d.State != StateCompleted {
		t.Fatalf("replay did not finish the transfer: %+v", d)
	}
	if c.puts.Load() != puts || c.completes.Load() != completes {
		t.Fatal("replay uploaded again")
	}
	ents, _ := os.ReadDir(doneDir)
	if len(ents) != 1 || fileSum(t, filepath.Join(doneDir, ents[0].Name())) != want {
		t.Fatalf("moved file missing or duplicated: %v", ents)
	}
}

// The earlier record (verified checksum + post-action intent) failing: nothing destructive happens, the durable
// state is "not finalized", and a restart completes it (finalize is idempotent) and only then deletes.
func TestIntentRecordFailureReplaysWithoutReupload(t *testing.T) {
	var c *uploadCounter
	e := newEnv(t, withCounter(&c), func(cf *Config) { cf.AllowSourceDelete = true })
	en := e.engine()
	injectJournal(en, func(r rec) bool { return r.T == "tr" && r.Tr != nil && r.Tr.Checksum != "" })
	src, want := e.file("int.bin", 3*256<<10)
	tr, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.State == StateCompleted || fileSum(t, src) != want {
		t.Fatalf("source touched or completion claimed without a durable intent: %+v", tr)
	}
	en.Close()
	en2 := e.replayed()
	if d, _ := en2.Get(tr.ID); d == nil || d.Checksum != "" || d.PostPending {
		t.Fatalf("durable state claims finalization that was never recorded: %+v", d)
	}
	puts := c.puts.Load()
	en2.Start()
	defer en2.Close()
	if err := en2.Resume(tr.ID); err != nil {
		if d, _ := en2.Get(tr.ID); d == nil || d.State == StateFailed {
			t.Fatalf("resume: %v", err)
		}
	}
	d := wait(t, en2, tr.ID)
	if d.State != StateCompleted {
		t.Fatalf("replay did not finish: %+v", d)
	}
	if c.puts.Load() != puts {
		t.Fatalf("replay re-sent %d parts", c.puts.Load()-puts)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("source not deleted after the replayed completion: %v", err)
	}
}
