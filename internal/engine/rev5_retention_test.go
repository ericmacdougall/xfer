package engine

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xfer/internal/backend"
)

// Regression tests from revision 5 of the hardening series (independent review findings).

// completeGate refuses Complete permanently while closed.
type completeGate struct {
	backend.Backend
	closed atomic.Bool
}

func (g *completeGate) Complete(ctx context.Context, id string, parts []backend.Part) (*backend.Object, error) {
	if g.closed.Load() {
		return nil, &backend.Error{Status: 422, Code: "refused", Message: "injected: completion refused"}
	}
	return g.Backend.Complete(ctx, id, parts)
}

// oldFailures creates n uploads that failed before finalizing (nothing pending), whose retry will finalize
// and then fail the move into an occupied destination, leaving the move pending.
func oldFailures(t *testing.T, n int) (*env, *Engine, *completeGate, []string) {
	var gate *completeGate
	e := newEnv(t, func(b backend.Backend) backend.Backend { gate = &completeGate{Backend: b}; return gate },
		func(c *Config) { c.CleanupAfter = 30 * time.Millisecond })
	gate.closed.Store(true)
	en := e.engine()
	src, _ := e.file("src", 120)
	dest, _ := e.file("occupied", 10) // a file where the move expects a directory
	var ids []string
	for i := 0; i < n; i++ {
		u, err := en.Upload(UploadReq{Path: src, moveTo: dest})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, u.ID)
	}
	for _, id := range ids {
		if u := wait(t, en, id); u.State != StateFailed || u.PostPending || u.Checksum != "" {
			t.Fatalf("setup: %s pending %v checksum %q", u.State, u.PostPending, u.Checksum)
		}
	}
	time.Sleep(60 * time.Millisecond)
	gate.closed.Store(false)
	return e, en, gate, ids
}

// a maintenance pass that selected an old failure, then a Resume that made the transfer's post-action
// pending before the removal: the removal must not forget the pending action.
func TestRetentionRechecksEligibilityAfterResume(t *testing.T) {
	e, en, _, ids := oldFailures(t, 1)
	id := ids[0]
	selected, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	setHook(t, func(point, arg string) {
		if point == "before-retention-removal" && arg == id {
			once.Do(func() { close(selected); <-release })
		}
	})
	done := make(chan struct{})
	go func() { en.cleanup(); close(done) }()
	select {
	case <-selected:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup did not select the old failure")
	}
	if err := en.Resume(id); err != nil {
		t.Fatal(err)
	}
	u := wait(t, en, id)
	if u.State != StateFailed || !u.PostPending || u.Checksum == "" {
		t.Fatalf("expected a new durable pending move: %s pending %v (%s)", u.State, u.PostPending, u.Error)
	}
	close(release)
	<-done
	if _, ok := en.Get(id); !ok {
		t.Fatal("automatic retention forgot the new pending move")
	}
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	defer en.Close()
	if u, ok := en.Get(id); !ok || !u.PostPending {
		t.Fatalf("after restart: present %v (%+v); Resume: %v", ok, u, en.Resume(id))
	}
}

// the same transition under load: resumes run while one maintenance pass removes many old failures
// with slow (but successful) removal appends. No transfer that became pending may be removed.
func TestRetentionBatchKeepsTransfersResumedDuringPass(t *testing.T) {
	e, en, _, ids := oldFailures(t, 80)
	defer func() { en.Close() }()
	started := make(chan struct{})
	var first sync.Once
	var mu sync.Mutex
	pending, removed := map[string]bool{}, map[string]bool{}
	injectJournal(en, func(r rec) bool {
		if r.T == "tr" && r.Tr != nil && r.Tr.State == StateFailed && r.Tr.PostPending {
			mu.Lock()
			pending[r.Tr.ID] = true
			mu.Unlock()
		}
		if r.T == "rm" {
			first.Do(func() { close(started) })
			time.Sleep(3 * time.Millisecond)
			mu.Lock()
			if pending[r.ID] {
				removed[r.ID] = true
			}
			mu.Unlock()
		}
		return false
	})
	done := make(chan struct{})
	go func() { en.cleanup(); close(done) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no removals started")
	}
	var wg sync.WaitGroup
	for _, id := range ids[len(ids)-8:] { // map order: some of these are still waiting for removal
		wg.Add(1)
		go func(id string) { defer wg.Done(); _ = en.Resume(id) }(id)
	}
	wg.Wait()
	for _, id := range ids[len(ids)-8:] {
		if _, ok := en.Get(id); ok {
			wait(t, en, id)
		}
	}
	<-done
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	mu.Lock()
	defer mu.Unlock()
	t.Logf("transfers that became pending: %d, removed afterwards in the same pass: %d", len(pending), len(removed))
	if len(pending) == 0 {
		t.Fatal("precondition: no resumed transfer reached pending")
	}
	for id := range pending {
		if _, ok := en.Get(id); !ok && !errors.Is(en.Resume(id), ErrNotFound) {
			t.Fatal("inconsistent replay", id)
		}
	}
	if len(removed) != 0 {
		t.Fatalf("automatic retention removed %d transfers whose move had become pending", len(removed))
	}
}
