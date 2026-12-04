package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"xfer/internal/backend"
)

// Regression tests from revision 6 of the hardening series (independent review findings).

// Regression test for the "ignore the staged-record append error" substitution (a survivor through
// revision 5): a download whose staging record fails must not publish the final name, keeps its verified bytes
// private, and completes on Resume.
func TestStagedRecordFailureNeverPublishes(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	obj, want := uploadDone(t, e, en, "src", 1234)
	hit := false
	injectJournal(en, func(r rec) bool {
		if !hit && r.Tr != nil && r.Tr.Kind == "download" && r.Tr.StagedID != "" {
			hit = true
			return true
		}
		return false
	})
	d, err := en.Download(DownloadReq{ObjectID: obj, DestDir: e.root, Name: "result"})
	if err != nil {
		t.Fatal(err)
	}
	d = wait(t, en, d.ID)
	if !hit || d.State != StateFailed {
		t.Fatalf("injection=%t, state=%s", hit, d.State)
	}
	if _, err = os.Stat(filepath.Join(e.root, "result")); !os.IsNotExist(err) {
		t.Fatalf("final name after staging-record failure: %v", err)
	}
	if fileSum(t, filepath.Join(e.root, "."+d.ID+".xfer-part")) != want {
		t.Fatal("missing private verified bytes")
	}
	if err = en.Resume(d.ID); err != nil {
		t.Fatal(err)
	}
	d = wait(t, en, d.ID)
	if d.State != StateCompleted || fileSum(t, filepath.Join(e.root, "result")) != want {
		t.Fatal(d)
	}
}

// Regression test for the "unlocked automation removal" substitution: an enable racing a removal that
// has appended its record must not resurrect the automation, before or after restart.
func TestEnableDuringRemovalNeverResurrects(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	a, err := en.AddAutomation(Automation{Name: "w", Dir: e.root})
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	setHook(t, func(p, _ string) {
		if p == "after-autorm-append" {
			close(entered)
			<-release
		}
	})
	done := make(chan error, 1)
	toggle := make(chan error, 1)
	started := make(chan struct{})
	go func() { done <- en.RemoveAutomation(a.ID) }()
	<-entered
	go func() { close(started); toggle <- en.SetAutomationEnabled(a.ID, true) }()
	<-started
	select {
	case err = <-toggle:
		close(release)
	case <-time.After(80 * time.Millisecond):
		close(release)
		err = <-toggle
	}
	if r := <-done; r != nil {
		t.Fatal(r)
	}
	if n := len(en.ListAutomations()); n != 0 {
		t.Fatal(n)
	}
	if r := en.Close(); r != nil {
		t.Fatal(r)
	}
	en = e.replayed()
	defer en.Close()
	if !errors.Is(err, ErrNotFound) || len(en.ListAutomations()) != 0 {
		t.Fatalf("enable result=%v, absent before restart, count after restart=%d", err, len(en.ListAutomations()))
	}
}

// Regression test for the "timestamp-only identity" substitution: a destination restored from a copy
// with the same size and timestamps is another file, and a lost completed record must not adopt it.
func TestLostCompletionRefusesRestoredCopy(t *testing.T) {
	e := newEnv(t, nil, nil)
	d, want := lostCompletion(t, e, "restored")
	p := filepath.Join(e.root, "restored")
	orig, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	backup := p + ".backup"
	if err = os.WriteFile(backup, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(backup, orig.ModTime(), orig.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(backup, p); err != nil {
		t.Fatal(err)
	}
	restored, err := os.Stat(p)
	if err != nil || os.SameFile(orig, restored) || !orig.ModTime().Equal(restored.ModTime()) {
		t.Fatal("fixture must preserve timestamps on a separate file")
	}
	en := e.replayed()
	en.Start()
	defer en.Close()
	d = wait(t, en, d.ID)
	if d.State != StateFailed || fileSum(t, p) != want {
		t.Fatalf("restored destination: state=%s error=%s", d.State, d.Error)
	}
}

// slowReportedExpiry reports an expiry that passes while Stat is still answering.
type slowReportedExpiry struct{ backend.Backend }

func (b slowReportedExpiry) Stat(ctx context.Context, id string) (*backend.Object, error) {
	o, err := b.Backend.Stat(ctx, id)
	if err != nil {
		return nil, err
	}
	o.ExpiresAt = time.Now().Add(20 * time.Millisecond)
	time.Sleep(time.Until(o.ExpiresAt) + 10*time.Millisecond)
	return o, nil
}

// Regression test for the "pre-Stat clock for the reported expiry" substitution: a reported deadline
// crossed inside Stat keeps the source although the recorded deadline is still in the future.
func TestReportedDeadlineCrossedDuringStatKeepsSource(t *testing.T) {
	e := newEnv(t, func(b backend.Backend) backend.Backend { return slowReportedExpiry{b} }, func(c *Config) { c.AllowSourceDelete = true })
	en := e.engine()
	defer en.Close()
	src, want := e.file("short-lived", 100)
	u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	_, serr := os.Stat(src)
	t.Logf("recorded deadline future=%v state=%s pending=%v source-present=%v", time.Now().Before(u.ExpiresAt), u.State, u.PostPending, serr == nil)
	if !time.Now().Before(u.ExpiresAt) || u.State != StateFailed || !u.PostPending || serr != nil || fileSum(t, src) != want {
		t.Fatal("backend deadline expired while answering")
	}
}

// Regression test for the "drop freshness from retention" substitution: a retry that fails again with
// nothing pending is protected only by its fresh timestamp, and survives the same cleanup pass and restart.
func TestRetentionKeepsFreshlyRetriedFailure(t *testing.T) {
	e, en, gate, ids := oldFailures(t, 2)
	// A normal retry that fails completion again is terminal and has no pending action.
	// Its fresh timestamp is its sole protection in this cleanup pass.
	gate.closed.Store(true)
	var resumed bool
	setHook(t, func(s, id string) {
		if s != "before-retention-removal" || id != ids[0] {
			return
		}
		if err := en.Resume(id); err != nil {
			t.Fatal(err)
		}
		u := wait(t, en, id)
		if u.State != StateFailed || u.PostPending || u.Checksum != "" {
			t.Fatal("expected fresh terminal failure")
		}
		resumed = true
	})
	en.cleanup()
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	defer en.Close()
	_, fresh := en.Get(ids[0])
	_, old := en.Get(ids[1])
	t.Logf("resumed=%v fresh terminal retained=%v old control retained=%v", resumed, fresh, old)
	if !resumed || !fresh || old {
		t.Fatal("wrong retention after refresh")
	}
}
