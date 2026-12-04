package engine

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// a compaction that starts right after a part record is appended must not
// produce a snapshot without that part. The hook runs at the exact point between the durable append and the
// in-memory insert; compaction must not be able to complete there.
func TestCompactionCannotSplitPartAppendFromProgress(t *testing.T) {
	e := newEnv(t, nil, func(c *Config) { c.Workers = 1 })
	en := e.engine()
	var once sync.Once
	var compactedInGap atomic.Bool
	setHook(t, func(point, _ string) {
		if point != "after-part-append" {
			return
		}
		once.Do(func() {
			done := make(chan error, 1)
			go func() { done <- en.Compact() }()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
				compactedInGap.Store(true)
			case <-time.After(300 * time.Millisecond): // blocked until the part is visible: correct
			}
		})
	})
	src, _ := e.file("c.bin", 4*256<<10)
	tr, err := en.Upload(UploadReq{Path: src})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.State != StateCompleted {
		t.Fatalf("%+v", tr)
	}
	en.Close()
	en2 := e.replayed()
	defer en2.Close()
	got, _ := en2.Get(tr.ID)
	if compactedInGap.Load() || got == nil || got.PartsDone != got.PartsTotal {
		t.Fatalf("compaction ran between a part append and its in-memory insert (in gap: %v); replayed parts %d of %d",
			compactedInGap.Load(), got.PartsDone, got.PartsTotal)
	}
}

// Stress (run under -race too): compaction racing part appends and state records must neither deadlock
// (engine mutex vs journal lock order) nor lose acknowledged parts.
func TestCompactionRacesAppends(t *testing.T) {
	e := newEnv(t, nil, func(c *Config) { c.Workers = 4; c.MaxActive = 4 })
	en := e.engine()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := en.Compact(); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	var ids []string
	for i := 0; i < 8; i++ {
		src, _ := e.file("r"+string(rune('a'+i))+".bin", 6*256<<10)
		tr, err := en.Upload(UploadReq{Path: src})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, tr.ID)
		// state records under the engine mutex while compaction holds the journal lock
		if en.Pause(tr.ID) == nil {
			deadline := time.Now().Add(20 * time.Second)
			for {
				g, _ := en.Get(tr.ID)
				if g.State == StatePaused {
					if err := en.Resume(tr.ID); err != nil {
						t.Fatal(err)
					}
					break
				}
				if terminal(g.State) || time.Now().After(deadline) {
					break
				}
				time.Sleep(time.Millisecond)
			}
		}
	}
	finished := make(chan struct{})
	go func() {
		for _, id := range ids {
			wait(t, en, id)
		}
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(60 * time.Second):
		t.Fatal("deadlock: transfers did not finish while compaction was running")
	}
	close(stop)
	wg.Wait()
	en.Close()
	en2 := e.replayed()
	defer en2.Close()
	for _, id := range ids {
		got, _ := en2.Get(id)
		if got == nil || got.State != StateCompleted || got.PartsDone != got.PartsTotal {
			t.Fatalf("after replay: %+v", got)
		}
	}
}
