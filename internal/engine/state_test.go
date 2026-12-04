package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// pause, cancel and resume are acknowledged only once their state record is durable.
func TestPauseCancelResumeRecordFailureNotAcknowledged(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), func(c *Config) { c.MaxActive = 1; c.Workers = 1 })
	block := make(chan struct{})
	s.putHook = func(int, int64) error { <-block; return nil }
	en := e.engine()
	defer en.Close()
	srcA, _ := e.file("a.bin", 1000)
	srcB, _ := e.file("b.bin", 1000)
	a, _ := en.Upload(UploadReq{Path: srcA})
	for s.putCalls.Load() == 0 { // A is running (blocked in PutPart)
		time.Sleep(time.Millisecond)
	}
	b, _ := en.Upload(UploadReq{Path: srcB}) // B stays queued behind it (MaxActive 1)
	fj := injectJournal(en, func(r rec) bool {
		return r.T == "tr" && r.Tr != nil && (r.Tr.State == StatePaused || r.Tr.State == StateCancelled)
	})
	if err := en.Pause(b.ID); err == nil {
		t.Fatal("Pause acknowledged although its record failed")
	}
	if err := en.Cancel(b.ID); err == nil {
		t.Fatal("Cancel acknowledged although its record failed")
	}
	if g, _ := en.Get(b.ID); g.State != StateQueued {
		t.Fatalf("in-memory state diverged from the journal: %s", g.State)
	}
	fj.setFail(func(rec) bool { return false })
	if err := en.Pause(b.ID); err != nil {
		t.Fatal(err)
	}
	fj.setFail(func(r rec) bool { return r.T == "tr" && r.Tr != nil && r.Tr.State == StateQueued })
	if err := en.Resume(b.ID); err == nil {
		t.Fatal("Resume acknowledged although its record failed")
	}
	if g, _ := en.Get(b.ID); g.State != StatePaused {
		t.Fatalf("in-memory state diverged from the journal: %s", g.State)
	}
	// A running transfer: the pause takes effect when the run stops; its record failing must be reported.
	fj.setFail(func(r rec) bool { return r.T == "tr" && r.Tr != nil && r.Tr.State == StatePaused })
	errc := make(chan error, 1)
	go func() { errc <- en.Pause(a.ID) }()
	time.Sleep(20 * time.Millisecond) // let the pause request land, then let the blocked PutPart return
	close(block)
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("Pause of a running transfer acknowledged although its record failed")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Pause did not return")
	}
}

func TestAutomationRecordFailureNotAcknowledged(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	dir := filepath.Join(e.root, "w")
	os.MkdirAll(dir, 0o700)
	fj := injectJournal(en, func(r rec) bool { return r.T == "auto" || r.T == "autorm" })
	if _, err := en.AddAutomation(Automation{Name: "w", Dir: dir, Interval: time.Hour}); err == nil {
		t.Fatal("AddAutomation acknowledged although its record failed")
	}
	if n := len(en.ListAutomations()); n != 0 {
		t.Fatalf("%d unrecorded automations in memory", n)
	}
	fj.setFail(func(rec) bool { return false })
	a, err := en.AddAutomation(Automation{Name: "w", Dir: dir, Interval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	fj.setFail(func(r rec) bool { return r.T == "auto" || r.T == "autorm" })
	if err := en.SetAutomationEnabled(a.ID, true); err == nil {
		t.Fatal("SetAutomationEnabled acknowledged although its record failed")
	}
	if l := en.ListAutomations(); len(l) != 1 || l[0].Enabled {
		t.Fatalf("in-memory automation diverged from the journal: %+v", l)
	}
	if err := en.RemoveAutomation(a.ID); err == nil {
		t.Fatal("RemoveAutomation acknowledged although its record failed")
	}
	if n := len(en.ListAutomations()); n != 1 {
		t.Fatal("automation forgotten although its removal was not recorded")
	}
}

// A "seen" record that fails is not marked in memory, so the next scan retries it (the upload itself is
// deduplicated by its durable idempotency key).
func TestSeenRecordFailureNotMarked(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	dir := filepath.Join(e.root, "w")
	os.MkdirAll(dir, 0o700)
	p := filepath.Join(dir, "old.bin")
	os.WriteFile(p, []byte("hello"), 0o600)
	old := time.Now().Add(-time.Hour)
	os.Chtimes(p, old, old)
	t0 := time.Now()
	clock := t0
	saved := scanNow
	scanNow = func() time.Time { return clock }
	defer func() { scanNow = saved }()
	injectJournal(en, func(r rec) bool { return r.T == "seen" })
	a := &Automation{ID: "au_seen", Name: "w", Dir: dir, StableFor: time.Second, Interval: time.Hour, Enabled: true}
	cands := map[string]*cand{}
	en.scan(en.ctx, a, cands)
	clock = t0.Add(2 * time.Second)
	en.scan(en.ctx, a, cands)
	en.mu.Lock()
	n := len(en.seen)
	en.mu.Unlock()
	if len(en.List()) != 1 || n != 0 {
		t.Fatalf("transfers %d, seen marked %d (want 1, 0)", len(en.List()), n)
	}
}
