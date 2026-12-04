package engine

import (
	"os"
	"testing"
	"time"
)

// Regression tests from revision 10 of the hardening series (independent review findings).

// withGeneration simulates a filesystem that records a directory birth time, so a retry that finds a changed
// source can acknowledge it without depending on the filesystem the test runs on.
func withGeneration(t *testing.T) {
	t.Helper()
	old := dirGeneration
	dirGeneration = func(*os.File) (string, bool) { return "1", true }
	t.Cleanup(func() { dirGeneration = old })
}

// A pending delete whose plan is known (recovered from the creation record),
// with an unchanged source and the original directory, resumed while deletion is disabled by policy:
// the delete is skipped, the transfer completes with the original bytes at the path and the backend is
// not asked.
func TestKnownPlanPolicyDisabledDeleteCompletes(t *testing.T) {
	r := legacyPendingDelete(t, time.Hour, false)
	r.e.cfg.AllowSourceDelete = false
	calls := r.b.stats.Load()
	tr, present := r.resume(t)
	if !present || fileSum(t, r.src) != r.sum || !tr.PlanKnown || tr.PostPending || tr.State != StateCompleted || r.b.stats.Load() != calls {
		t.Fatalf("known=%v state=%s pending=%v reason=%q present=%v extra Stat calls=%d", tr.PlanKnown, tr.State, tr.PostPending, tr.Error, present, r.b.stats.Load()-calls)
	}
}

// After a known planned deadline has passed, a delete that would not unlink
// (deletion disabled, or a changed source in a directory with a generation) completes with the bytes at
// the path and without asking the backend: expiry stops only an unlink, not completion.
func TestKnownExpiredPlanIneligibleDeleteCompletes(t *testing.T) {
	for _, mode := range []string{"disabled", "changed"} {
		t.Run(mode, func(t *testing.T) {
			withGeneration(t)
			r := legacyPendingDelete(t, 500*time.Millisecond, false)
			if mode == "disabled" {
				r.e.cfg.AllowSourceDelete = false
			} else if err := os.WriteFile(r.src, []byte("replacement contents"), 0600); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Until(r.planned) + 20*time.Millisecond)
			before, calls := fileSum(t, r.src), r.b.stats.Load()
			tr, present := r.resume(t)
			if !present || !tr.PlanKnown || tr.State != StateCompleted || tr.PostPending || fileSum(t, r.src) != before || r.b.stats.Load() != calls {
				t.Fatalf("present %v known %v state %s pending %v bytes kept %v Stat calls %d (%s)", present, tr.PlanKnown, tr.State, tr.PostPending,
					fileSum(t, r.src) == before, r.b.stats.Load()-calls, tr.Error)
			}
		})
	}
}

// A marked row that already carries a pending post-action, followed by an
// unmarked later row of the same transfer: the plan is carried forward from the marked row.
func TestMarkedPlanCarriedAcrossLaterPendingRow(t *testing.T) {
	e := newEnv(t, nil, nil)
	plan := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	earlier := Transfer{ID: "persisted", Kind: "upload", State: StateFailed, ObjectID: "fixture", DeleteSource: true, PostPending: true,
		Created: plan.Add(-time.Hour), Updated: plan.Add(-time.Minute), PlannedExpiresAt: plan, PlanKnown: true, ExpiresAt: plan.Add(24 * time.Hour)}
	later := earlier
	later.PlanKnown = false
	later.Updated = later.Updated.Add(time.Second)
	writeRecords(t, e, earlier, later)
	en := e.replayed()
	defer en.Close()
	tr, ok := en.Get(earlier.ID)
	if !ok || !tr.PlanKnown || !tr.PlannedExpiresAt.Equal(earlier.PlannedExpiresAt) {
		t.Fatalf("old marked row followed by unmarked update: known=%v recovered=%s want=%s", tr.PlanKnown, tr.PlannedExpiresAt, earlier.PlannedExpiresAt)
	}
}
