package engine

import (
	"path/filepath"
	"testing"
)

// two downloads of different objects to the same absent destination (overwrite off) both pass admission.
// Each must stage in its own file: the one that completes must have published its own bytes, and the other must
// fail without touching them.
func TestConcurrentDownloadsSameDestinationDoNotShareStaging(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	a, ha := uploadDone(t, e, en, "a", 1024)
	b, hb := uploadDone(t, e, en, "b", 1024)
	ready := make(chan chan struct{})
	var staged [][]string
	setHook(t, func(p, dir string) {
		if p == "before-publish" {
			staged = append(staged, stagingFiles(t, dir))
			release := make(chan struct{})
			ready <- release
			<-release
		}
	})
	start := func(id string) *Transfer {
		d, err := en.Download(DownloadReq{ObjectID: id, DestDir: e.root, Name: "same"})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	first := start(a)
	r1 := <-ready
	second := start(b)
	r2 := <-ready
	close(r1)
	first = wait(t, en, first.ID)
	close(r2)
	second = wait(t, en, second.ID)
	got := fileSum(t, filepath.Join(e.root, "same"))
	if first.State != StateCompleted || got != ha || second.State != StateFailed {
		t.Fatalf("first %s, second %s (%s); final hash is first object %v, second object %v; staging files seen %v",
			first.State, second.State, second.Error, got == ha, got == hb, staged)
	}
	if len(staged) != 2 || len(staged[1]) != 2 {
		t.Fatalf("the two transfers did not stage in two separate files: %v", staged)
	}
	if left := stagingFiles(t, e.root); len(left) != 1 {
		// the failed transfer keeps its own staging file (for Resume); the completed one removed its own
		t.Fatalf("staging files after both finished: %v", left)
	}
	if err := en.Remove(second.ID, false); err != nil {
		t.Fatal(err)
	}
	if left := stagingFiles(t, e.root); len(left) != 0 || fileSum(t, filepath.Join(e.root, "same")) != ha {
		t.Fatalf("removing the failed transfer left %v or touched the published file", left)
	}
}
