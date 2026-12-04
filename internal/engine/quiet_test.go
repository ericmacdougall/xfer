package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An old-mtime file seen twice within the quiet period (here at 3/4 of StableFor) must not be enqueued;
// once StableFor has elapsed since it was first seen unchanged, it is.
func TestQuietPeriodCountsFromFirstObservation(t *testing.T) {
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

	a := &Automation{ID: "au_test", Name: "w", Dir: dir, StableFor: 10 * time.Second, Interval: time.Hour, Enabled: true}
	cands := map[string]*cand{}
	en.scan(en.ctx, a, cands) // first observation at t0
	clock = t0.Add(a.StableFor * 3 / 4)
	en.scan(en.ctx, a, cands) // second observation, still inside the quiet period
	if n := len(en.List()); n != 0 {
		t.Fatalf("file enqueued %v after first seen, before the %v quiet period: %d transfers", a.StableFor*3/4, a.StableFor, n)
	}
	clock = t0.Add(a.StableFor)
	en.scan(en.ctx, a, cands)
	if n := len(en.List()); n != 1 {
		t.Fatalf("file not enqueued after the quiet period: %d transfers", n)
	}
}
