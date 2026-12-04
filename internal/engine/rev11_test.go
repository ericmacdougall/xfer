package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Regression tests from revision 11 of the hardening series (independent review findings).

// Deletion disabled by policy and the source changed, in a directory with an
// identity but no generation (birth time): the retry cannot tell that directory from one created again with
// the same inode, so it stays failed with the delete pending. Policy does not bypass the directory check;
// the changed bytes stay and the backend is not asked.
func TestDisabledChangedSourceWithoutGenerationStaysPending(t *testing.T) {
	old := dirGeneration
	dirGeneration = func(*os.File) (string, bool) { return "", false }
	t.Cleanup(func() { dirGeneration = old })
	r := legacyPendingDelete(t, time.Hour, false)
	r.e.cfg.AllowSourceDelete = false
	if err := os.WriteFile(r.src, []byte("changed after upload"), 0600); err != nil {
		t.Fatal(err)
	}
	want, calls := fileSum(t, r.src), r.b.stats.Load()
	tr, present := r.resume(t)
	if tr.SrcDirID == "" {
		t.Skip("no directory identity on this platform")
	}
	if !present || fileSum(t, r.src) != want || !tr.PlanKnown || !tr.PostPending || tr.State != StateFailed ||
		!strings.Contains(tr.Error, "generation") || r.b.stats.Load() != calls {
		t.Fatalf("state=%s pending=%t present=%t reason=%q extra Stat=%d", tr.State, tr.PostPending, present, tr.Error, r.b.stats.Load()-calls)
	}
}

// Deletion disabled by policy, source unchanged: the policy skip finishes the
// post-action, but the completion record cannot be appended. The transfer must not be reported completed
// (a restart would not know it); it is reported failed with the post-action pending, the source is kept, and
// a replay of the journal does not show it completed.
func TestDisabledSkipWithLostCompletionNotReportedCompleted(t *testing.T) {
	r := legacyPendingDelete(t, time.Hour, false)
	r.e.cfg.AllowSourceDelete = false
	en := r.e.replayed()
	injectJournal(en, func(rec rec) bool { return rec.T == "tr" && rec.Tr != nil && rec.Tr.State == StateCompleted })
	en.Start()
	if err := en.Resume(r.id); err != nil {
		en.Close()
		t.Fatal(err)
	}
	tr := wait(t, en, r.id)
	if tr.State != StateFailed || !tr.PostPending || fileSum(t, r.src) != r.sum {
		en.Close()
		t.Fatalf("state=%s pending=%t source SHA-256=%s reason=%q", tr.State, tr.PostPending, fileSum(t, r.src), tr.Error)
	}
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	en = r.e.replayed()
	defer en.Close()
	d, ok := en.Get(r.id)
	if !ok || !d.PostPending || d.State == StateCompleted {
		t.Fatalf("after replay: ok=%t state=%v", ok, d)
	}
}

// A known planned deadline that has passed, deletion disabled, a source with the
// same bytes and mtime, but in a directory that replaced the recorded one: the directory check refuses before
// the policy skip is reached, so the transfer stays failed with the delete pending (expiry does not stop a
// policy skip, but it does not bypass the directory check either). No backend Stat.
func TestExpiredDisabledDeleteInReplacedDirectoryStaysPending(t *testing.T) {
	r := legacyPendingDelete(t, 500*time.Millisecond, false)
	r.e.cfg.AllowSourceDelete = false
	info, err := os.Stat(r.src)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(r.src)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(r.e.root, filepath.Join(t.TempDir(), "original")); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(r.e.root, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(r.src, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(r.src, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(r.planned) + 20*time.Millisecond)
	calls := r.b.stats.Load()
	tr, present := r.resume(t)
	if tr.SrcDirID == "" {
		t.Skip("no directory identity on this platform")
	}
	if !present || !tr.PlanKnown || tr.State != StateFailed || !tr.PostPending || fileSum(t, r.src) != r.sum ||
		!strings.Contains(tr.Error, "replaced") || r.b.stats.Load() != calls {
		t.Fatalf("present=%t known=%t state=%s pending=%t reason=%q extra Stat=%d", present, tr.PlanKnown, tr.State, tr.PostPending, tr.Error, r.b.stats.Load()-calls)
	}
}
