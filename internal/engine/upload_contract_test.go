package engine

import (
	"context"
	"os"
	"strings"
	"testing"
	"xfer/internal/backend"
)

type uploadResponse struct {
	backend.Backend
	mode string
}

func (b uploadResponse) CreateUpload(ctx context.Context, r backend.CreateReq) (*backend.Object, error) {
	o, err := b.Backend.CreateUpload(ctx, r)
	if err == nil {
		switch b.mode {
		case "wrong-plan":
			o.Parts++
		case "wrong-length":
			o.Size++
		case "wrong-chunk":
			o.ChunkSize++
		}
	}
	return o, err
}

func (b uploadResponse) Complete(ctx context.Context, id string, p []backend.Part) (*backend.Object, error) {
	o, err := b.Backend.Complete(ctx, id, p)
	if err == nil {
		switch b.mode {
		case "unrelated":
			o.ID = "other"
		case "short":
			o.Size--
		case "pending":
			o.State = "uploading"
		}
	}
	return o, err
}

func TestUploadBindsReceiptsToPlan(t *testing.T) {
	for _, mode := range []string{"ok", "wrong-plan", "wrong-length", "wrong-chunk", "unrelated", "short", "pending"} {
		t.Run(mode, func(t *testing.T) {
			env := newEnv(t, func(b backend.Backend) backend.Backend { return uploadResponse{b, mode} }, func(c *Config) { c.AllowSourceDelete = true })
			src, digest := env.file("original", 123)
			e := env.engine()
			defer e.Close()
			tr, err := e.Upload(UploadReq{Path: src, DeleteSource: true})
			if err != nil {
				t.Fatal(err)
			}
			tr = wait(t, e, tr.ID)
			if mode == "ok" {
				if tr.State != StateCompleted {
					t.Fatal(tr.State, tr.Error)
				}
				if _, err := os.Stat(src); !os.IsNotExist(err) {
					t.Fatal("source cleanup missing")
				}
				return
			}
			if tr.State != StateFailed || tr.Checksum != "" || tr.PostPending {
				t.Fatalf("inconsistent receipt was trusted: %s, checksum=%q", tr.State, tr.Checksum)
			}
			if strings.HasPrefix(mode, "wrong") && tr.ObjectID != "" {
				t.Fatal("persisted inconsistent plan")
			}
			if fileSum(t, src) != digest {
				t.Fatal("source changed")
			}
		})
	}
}

// Simulate death after recording a missing tail, but before a replacement
// PUT. A journal snapshot and a full replay must both retain the hole.
func TestReplayMissingReceipt(t *testing.T) {
	for _, mode := range []string{"hole", "compact", "no-list", "failed-append"} {
		t.Run(mode, func(t *testing.T) {
			env := newEnv(t, nil, nil)
			path, _ := env.file("source", 15)
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			e, err := New(env.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			tr := &Transfer{ID: "resume", Path: path, Size: 15, ChunkSize: 10, PartsTotal: 2, State: StatePaused, parts: map[int]string{}}
			e.tr[tr.ID] = tr
			if err := e.saveLocked(tr); err != nil {
				t.Fatal(err)
			}
			first := sum([]byte("0123456789"))
			if err := e.setProgress(tr, 1, first, 10); err != nil {
				t.Fatal(err)
			}
			if err := e.setProgress(tr, 2, sum([]byte("abcde")), 5); err != nil {
				t.Fatal(err)
			}
			remote := []backend.Part{{N: 1, Size: 10, SHA256: first}}
			want := int64(10)
			switch mode {
			case "failed-append":
				injectJournal(e, func(r rec) bool { return r.T == "unpart" })
				want = 15
			case "no-list":
				remote = nil
				want = 15
			}
			if err := e.reconcileUpload(context.Background(), file, tr, remote); (err != nil) != (mode == "failed-append") {
				t.Fatalf("reconcile error: %v", err)
			}
			if tr.BytesDone != want {
				t.Fatalf("RAM progress = %d, want %d", tr.BytesDone, want)
			}
			if mode == "compact" {
				if err := e.j.Compact(e.snapshot()); err != nil {
					t.Fatal(err)
				}
			}
			e.Crash()
			next, err := New(env.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Close()
			restored, _ := next.Get(tr.ID)
			if restored.BytesDone != want || restored.PartsDone != int((want+9)/10) {
				t.Fatalf("replayed progress = %d in %d parts", restored.BytesDone, restored.PartsDone)
			}
		})
	}
}
