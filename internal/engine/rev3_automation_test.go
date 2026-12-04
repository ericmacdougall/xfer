package engine

import (
	"testing"
	"time"
)

// two concurrent SetAutomationEnabled calls. Whatever order they take effect in memory must be the order
// in which they replay.
func TestAutomationToggleReplaysInEffectOrder(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	a, err := en.AddAutomation(Automation{Name: "w", Dir: e.root})
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan chan struct{})
	setHook(t, func(p, _ string) {
		if p == "after-auto-append" {
			release := make(chan struct{})
			ready <- release
			<-release
		}
	})
	done := make(chan error)
	go func() { done <- en.SetAutomationEnabled(a.ID, true) }()
	first := <-ready
	go func() { done <- en.SetAutomationEnabled(a.ID, false) }()
	select {
	case second := <-ready:
		// Not serialized: let the second change apply first, as in the review probe.
		close(second)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		close(first)
	case <-time.After(300 * time.Millisecond):
		close(first)
		close(<-ready)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	before := en.ListAutomations()[0].Enabled
	en.Close()
	en = e.replayed()
	defer en.Close()
	if after := en.ListAutomations()[0].Enabled; after != before {
		t.Fatalf("enabled before restart %t, after %t", before, after)
	}
}

// an automation added disabled while the engine runs, and enabled later, must start watching.
func TestAutomationAddedDisabledThenEnabledWatches(t *testing.T) {
	e, en, dir := autoEnv(t, nil)
	defer en.Close()
	a, err := en.AddAutomation(Automation{Name: "w", Dir: dir, StableFor: 10 * time.Millisecond, Interval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	e.file("watch/late.bin", 1000)
	if err := en.SetAutomationEnabled(a.ID, true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "upload after enabling", func() bool { return completed(en) == 1 })
}
