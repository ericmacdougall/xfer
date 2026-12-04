package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xfer/internal/journal"
)

// Regression tests from revision 9 of the hardening series (independent review findings).

// A compacted later row of a pending delete, with an object ID and an unmarked
// planned_expires_at equal to its expires_at (the backend's later expiry, as a revision 6 replay could save it):
// an object ID establishes the object, not the plan. Resumed after the user's deadline, the source is kept
// without asking the backend.
func TestEqualUnmarkedDeadlinesOnIdentifiedPendingDeleteNotTrusted(t *testing.T) {
	r := legacyPendingDelete(t, 500*time.Millisecond, true)
	rewriteJournal(t, r.e.state, func(rows []map[string]any) []map[string]any {
		count := 0
		for _, rec := range rows {
			tr, ok := rec["tr"].(map[string]any)
			if !ok || tr["id"] != r.id {
				continue
			}
			if obj, ok := tr["object_id"].(string); !ok || obj == "" || tr["post_pending"] != true || tr["plan_known"] != nil {
				t.Fatalf("fixture has unexpected identity or provenance: %+v", tr)
			}
			tr["planned_expires_at"] = tr["expires_at"]
			count++
		}
		if count != 1 {
			t.Fatalf("wanted one compacted transfer, found %d", count)
		}
		return rows
	})
	time.Sleep(time.Until(r.planned) + 20*time.Millisecond)
	before := r.b.stats.Load()
	got, present := r.resume(t)
	if !present || got.State != StateFailed || !got.PostPending || got.PlanKnown || !got.PlannedExpiresAt.IsZero() ||
		!strings.Contains(got.Error, "planned expiry") || r.b.stats.Load() != before || fileSum(t, r.src) != r.sum {
		t.Fatalf("unmarked plan on identified row: source present %v, state %s, pending %v, plan %v, known %v, reason %q, Stat calls %d",
			present, got.State, got.PostPending, got.PlannedExpiresAt, got.PlanKnown, got.Error, r.b.stats.Load()-before)
	}
}

// An intact legacy history is migrated and compacted by this release; on the
// next open only the marked record remains, whose recorded backend deadline is a day later than the plan.
// After the plan passes, the source is kept without asking the backend.
func TestMarkedMigratedDeleteAfterCompactionAndExpiry(t *testing.T) {
	r := legacyPendingDelete(t, 500*time.Millisecond, false)
	en := r.e.replayed()
	if err := en.Compact(); err != nil {
		t.Fatal(err)
	}
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(r.planned) + 20*time.Millisecond)
	before := r.b.stats.Load()
	got, present := r.resume(t)
	if !present || got.State != StateFailed || !got.PostPending || !got.PlanKnown || !got.PlannedExpiresAt.Equal(r.planned) ||
		!strings.Contains(got.Error, "expired") || r.b.stats.Load() != before || fileSum(t, r.src) != r.sum {
		t.Fatalf("compacted marked plan: source present %v, state %s, pending %v, recovered %v, original %v, recorded %v, known %v, reason %q, Stat calls %d",
			present, got.State, got.PostPending, got.PlannedExpiresAt, r.planned, got.ExpiresAt, got.PlanKnown, got.Error, r.b.stats.Load()-before)
	}
}

// a later test runs it for each directory capability. With the plan unknown, only an
// eligible unlink (deletion permitted and the source unchanged) leaves the delete pending, with one
// exception: where the source directory's identity has no generation (no birth time), a changed source also
// stays pending, because a retry that finds the source gone or changed cannot tell the held directory from
// one created again with the same inode (TestNoDirectoryGenerationFailsClosedOnSyncOnlyRetry). Disabled
// deletion completes without an unlink in both cases. The capability is simulated, so the result does not
// depend on the filesystem the test runs on. In every case the bytes at the path are kept and the backend
// is not asked.
func TestUnknownPlanPendingOnlyForEligibleUnlink(t *testing.T) {
	gens := map[string]func(*os.File) (string, bool){
		"generation":    func(*os.File) (string, bool) { return "1", true },
		"no-generation": func(*os.File) (string, bool) { return "", false },
	}
	for _, capability := range []string{"generation", "no-generation"} {
		for _, mode := range []string{"eligible", "disabled", "changed"} {
			t.Run(capability+"/"+mode, func(t *testing.T) {
				old := dirGeneration
				dirGeneration = gens[capability]
				t.Cleanup(func() { dirGeneration = old })
				r := legacyPendingDelete(t, time.Hour, true)
				switch mode {
				case "disabled":
					r.e.cfg.AllowSourceDelete = false
				case "changed":
					if err := os.WriteFile(r.src, []byte("replacement payload"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				before := fileSum(t, r.src)
				calls := r.b.stats.Load()
				tr, present := r.resume(t)
				if !present || before != fileSum(t, r.src) || tr.PlanKnown || !tr.PlannedExpiresAt.IsZero() || r.b.stats.Load() != calls {
					t.Fatalf("present %v, bytes kept %v, known %v, plan %v, Stat calls %d", present, before == fileSum(t, r.src), tr.PlanKnown, tr.PlannedExpiresAt, r.b.stats.Load()-calls)
				}
				// The directory identity exists only on Unix builds; elsewhere the generation rule does not apply.
				noGen := capability == "no-generation" && tr.SrcDirID != ""
				pending := mode == "eligible" || (mode == "changed" && noGen)
				if tr.PostPending != pending || (pending && tr.State != StateFailed) || (!pending && tr.State != StateCompleted) {
					t.Fatalf("state %s pending %v (%s)", tr.State, tr.PostPending, tr.Error)
				}
				if mode == "changed" && noGen && !strings.Contains(tr.Error, "generation") {
					t.Fatalf("changed source without a generation pending for another reason: %s", tr.Error)
				}
			})
		}
	}
}

// an unknown plan is written as the absence of both fields: a compacted identified row with no
// creation history, carrying an unmarked planned_expires_at, loses planned_expires_at and gains no plan_known.
func TestUnknownPlanOmitsBothFieldsOnDisk(t *testing.T) {
	r := legacyPendingDelete(t, time.Hour, true)
	rewriteJournal(t, r.e.state, func(rows []map[string]any) []map[string]any {
		for _, rec := range rows {
			if tr, ok := rec["tr"].(map[string]any); ok && tr["id"] == r.id {
				tr["planned_expires_at"] = tr["expires_at"]
			}
		}
		return rows
	})
	en := r.e.replayed()
	if err := en.Compact(); err != nil {
		t.Fatal(err)
	}
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	j, recs, err := journal.Open(filepath.Join(r.e.state, "journal.log"))
	if err != nil {
		t.Fatal(err)
	}
	j.Close()
	found := 0
	for _, b := range recs {
		if !bytes.Contains(b, []byte(r.id)) {
			continue
		}
		found++
		if bytes.Contains(b, []byte("planned_expires_at")) || bytes.Contains(b, []byte("plan_known")) {
			t.Fatalf("unknown plan written with a field: %s", b)
		}
	}
	if found == 0 {
		t.Fatal("transfer missing from compacted journal")
	}
}
