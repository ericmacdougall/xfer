package engine

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xfer/internal/backend"
)

// resumeReplyGate uses the ordinary HTTP backend and mockcloud. Two successful
// remote writes remain unacknowledged to the engine, while a third succeeds
// normally. Part four remains in flight without being committed anywhere.
type resumeReplyGate struct {
	backend.Backend
	restarting atomic.Bool
	noListing  bool
	accepted   chan int
	hold       chan struct{}
	mu         sync.Mutex
	resent     map[int]int
}

func (b *resumeReplyGate) ListParts(ctx context.Context, id string) ([]backend.Part, error) {
	if b.noListing {
		return nil, nil
	}
	return b.Backend.ListParts(ctx, id)
}

func (b *resumeReplyGate) PutPart(ctx context.Context, id string, n int, digest string, size int64, body io.Reader) error {
	if b.restarting.Load() {
		b.mu.Lock()
		b.resent[n]++
		b.mu.Unlock()
		return b.Backend.PutPart(ctx, id, n, digest, size, body)
	}
	if n != 4 {
		if err := b.Backend.PutPart(ctx, id, n, digest, size, body); err != nil {
			return err
		}
		if n == 3 {
			return nil
		}
	}
	b.accepted <- n
	<-b.hold
	return ctx.Err()
}

func TestResumeReconcilesConcurrentLostPartReplies(t *testing.T) {
	for _, tc := range []struct {
		name        string
		replacePart int
		noListing   bool
	}{
		{name: "genuine-lost-replies"},
		{name: "unacknowledged-part-changed-before-restart", replacePart: 1},
		{name: "acknowledged-part-changed-before-restart", replacePart: 3},
		{name: "unavailable-list-resends-uncertain-parts", noListing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const chunk = 256 << 10
			var back *resumeReplyGate
			fix := newEnv(t, func(b backend.Backend) backend.Backend {
				back = &resumeReplyGate{
					Backend: b, noListing: tc.noListing, accepted: make(chan int, 3), hold: make(chan struct{}), resent: map[int]int{},
				}
				return back
			}, func(c *Config) {
				c.Workers = 3
				c.AllowSourceDelete = true
			})
			// Three full parts plus an uneven tail exercise the normal part plan.
			path := filepath.Join(fix.root, "reconcile.bin")
			source := bytes.Repeat([]byte{0x27}, 3*chunk+73)
			if err := os.WriteFile(path, source, 0o600); err != nil {
				t.Fatal(err)
			}
			first := fix.engine()
			stopped := false
			halt := func() {
				if !stopped {
					first.Crash()
					close(back.hold)
					first.Drain()
					stopped = true
				}
			}
			t.Cleanup(halt)
			job, err := first.Upload(UploadReq{Path: path, DeleteSource: true})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			accepted := map[int]bool{}
			for len(accepted) < 3 {
				select {
				case n := <-back.accepted:
					accepted[n] = true
				case <-ctx.Done():
					t.Fatalf("timed out waiting for independent worker outcomes: %v", accepted)
				}
			}

			before, _ := first.Get(job.ID)
			if !accepted[1] || !accepted[2] || !accepted[4] || before.PartsDone != 1 || before.BytesDone != chunk {
				t.Fatalf("expected two accepted but unacknowledged PUTs, one durable part and an unsent tail, got %v, progress %d parts / %d bytes",
					accepted, before.PartsDone, before.BytesDone)
			}
			halt()
			parts, err := back.Backend.ListParts(ctx, before.ObjectID)
			if err != nil || len(parts) != 3 {
				t.Fatalf("storage should have three parts before restart: %v, %v", parts, err)
			}
			if tc.replacePart != 0 {
				// This is a real replacement in storage via the normal multipart
				// API, not a forged ListParts response. The local source is untouched.
				other := bytes.Repeat([]byte{0x52}, chunk)
				if err := back.Backend.PutPart(ctx, before.ObjectID, tc.replacePart, sum(other), chunk, bytes.NewReader(other)); err != nil {
					t.Fatal(err)
				}
				listed, err := back.Backend.ListParts(ctx, before.ObjectID)
				if err != nil || len(listed) != 3 || listed[tc.replacePart-1].SHA256 != sum(other) {
					t.Fatalf("fixture did not store the replacement: %v, %v", listed, err)
				}
			}

			back.restarting.Store(true)
			restarted := fix.engine()
			defer restarted.Close()
			result := wait(t, restarted, job.ID)
			t.Logf("restart outcome: %s, %d parts, %d bytes; PUTs on restart: %v; error: %s",
				result.State, result.PartsDone, result.BytesDone, back.resent, result.Error)
			if result.State != StateCompleted || result.Checksum == "" || result.PartsDone != 4 || result.BytesDone != int64(len(source)) {
				t.Fatalf("did not recover a complete upload after restart: %s: %s", result.State, result.Error)
			}
			body, err := back.Backend.GetRange(ctx, result.ObjectID, 0, int64(len(source)))
			if err != nil {
				t.Fatal(err)
			}
			stored, err := io.ReadAll(body)
			body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(stored, source) {
				_, statErr := os.Stat(path)
				t.Fatalf("completed with bytes that differ from the untouched source: remote digest %s, source digest %s; local source state: %v",
					sum(stored), sum(source), statErr)
			}
			wantResent := 1
			if tc.noListing {
				wantResent += 2
				if back.resent[1] != 1 || back.resent[2] != 1 {
					t.Fatalf("restart without part listing did not retry both uncertain parts: %v", back.resent)
				}
			}
			if tc.replacePart != 0 {
				wantResent++
				if back.resent[tc.replacePart] != 1 {
					t.Fatalf("restart did not replace the mismatching part %d exactly once: %v", tc.replacePart, back.resent)
				}
			}
			if len(back.resent) != wantResent || back.resent[4] != 1 {
				t.Fatalf("restart should PUT only the missing or mismatching parts, got %v", back.resent)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("verified upload did not finish requested source cleanup: %v", err)
			}
		})
	}
}
