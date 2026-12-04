package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xfer/internal/backend"
	"xfer/internal/journal"
)

// Regression tests from revision 8 of the hardening series (independent review findings).

// loadJournal installs a committed journal fixture as the whole journal of e.
func loadJournal(t *testing.T, e *env, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.state, "journal.log"), b, 0600); err != nil {
		t.Fatal(err)
	}
	return b
}

// The fixtures are one transfer (tr_cbdae297cde8) written by an earlier release
// (before revision 6): its whole history, that history after the old writer's compaction (only the objectless
// failed row, whose expires_at is the backend's expiry), and those compacted bytes after an unmodified revision 6
// opened and compacted them, which saved the backend's expiry as planned_expires_at. Only the
// intact history establishes the plan.
func TestRev6PersistedPlanFromAmbiguousRowNotTrusted(t *testing.T) {
	for _, c := range []struct{ name, file string }{
		{"intact", "legacy-objectless-intact.journal"},
		{"direct", "legacy-objectless-compacted.journal"},
		{"through_rev6", "legacy-objectless-through-rev6.journal"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, nil, nil)
			b := loadJournal(t, e, c.file)
			en := e.replayed()
			defer en.Close()
			tr, ok := en.Get("tr_cbdae297cde8")
			if !ok {
				t.Fatal("missing transfer")
			}
			if c.name == "intact" {
				if tr.PlannedExpiresAt.IsZero() || !tr.PlannedExpiresAt.Before(tr.ExpiresAt) {
					t.Fatalf("intact history (%d bytes) lost the shorter plan: planned %v, backend expiry %v", len(b), tr.PlannedExpiresAt, tr.ExpiresAt)
				}
				return
			}
			if !tr.PlannedExpiresAt.IsZero() {
				t.Fatalf("journal of %d bytes: backend expiry %v treated as the planned deadline %v", len(b), tr.ExpiresAt, tr.PlannedExpiresAt)
			}
		})
	}
}

// end to end. A record in the shape revision 6 saved after trusting an objectless legacy row: failed, no
// object ID, Updated after Created, planned_expires_at equal to the backend's expiry, and no provenance
// marker. Resumed with source deletion permitted, the upload completes, the source is kept and the delete
// stays pending, as for a direct legacy row without a creation record.
func TestRev6PersistedPlanKeepsSource(t *testing.T) {
	e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
	src, want := e.file("spool.bin", 300)
	st, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	backendExp := now.Add(12 * time.Hour)
	writeRecords(t, e, Transfer{ID: "tr_rev6", Kind: "upload", Path: src, Name: "spool.bin", State: StateFailed, Error: "listing unavailable",
		Size: 300, ChunkSize: e.cfg.ChunkSize, PartsTotal: 1, Created: now.Add(-time.Minute), Updated: now.Add(-30 * time.Second),
		ExpiresAt: backendExp, PlannedExpiresAt: backendExp, SrcMtimeNs: st.ModTime().UnixNano(), DeleteSource: true})
	en := e.replayed()
	en.Start()
	defer en.Close()
	if err := en.Resume("tr_rev6"); err != nil {
		t.Fatal(err)
	}
	tr := wait(t, en, "tr_rev6")
	if _, err := os.Stat(src); err != nil || fileSum(t, src) != want {
		t.Fatalf("source removed on a plan of unknown provenance: %s (%s)", tr.State, tr.Error)
	}
	if tr.State != StateFailed || !tr.PostPending || !strings.Contains(tr.Error, "planned expiry") {
		t.Fatalf("want a pending delete refused for the unknown plan: %s pending %v (%s)", tr.State, tr.PostPending, tr.Error)
	}
}

// what stays trusted. A record without the marker in the creation record's shape (revision 6 and round
// 7 wrote the plan at creation, equal to expires_at) keeps its plan and gains the marker; a later record of
// the same journal carries it.
func TestUnmarkedCreationRecordPlanTrusted(t *testing.T) {
	planned := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	creation := Transfer{ID: "tr_r7", Kind: "upload", Path: "/nonexistent/source", Name: "source", State: StateQueued, ExpiresAt: planned,
		PlannedExpiresAt: planned, Created: planned.Add(-time.Hour), Updated: planned.Add(-time.Hour), PartsTotal: 1, Size: 1, ChunkSize: 262144}
	later := creation
	later.State, later.ObjectID, later.ExpiresAt, later.Updated = StateFailed, "obj", planned.Add(24*time.Hour), creation.Created.Add(time.Second)
	for _, c := range []struct {
		name string
		rows []Transfer
		want time.Time
	}{
		{"creation", []Transfer{creation}, planned},
		{"creation_then_later", []Transfer{creation, later}, planned},
		{"later_only", []Transfer{later}, time.Time{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, nil, nil)
			writeRecords(t, e, c.rows...)
			en := e.replayed()
			defer en.Close()
			got, _ := en.Get("tr_r7")
			if !got.PlannedExpiresAt.Equal(c.want) || got.PlanKnown != !c.want.IsZero() {
				t.Fatalf("planned %v known %v, want %v", got.PlannedExpiresAt, got.PlanKnown, c.want)
			}
		})
	}
}

// a plan this release recorded keeps its provenance through compaction: after the creation record is
// compacted away, the surviving later record still establishes the plan.
func TestMarkedPlanSurvivesCompaction(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	p, _ := e.file("marked.bin", 300)
	tr, err := en.Upload(UploadReq{Path: p, ExpiresIn: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	got := wait(t, en, tr.ID)
	if got.State != StateCompleted || !got.PlanKnown || got.ObjectID == "" {
		t.Fatalf("setup: %s known %v object %q (%s)", got.State, got.PlanKnown, got.ObjectID, got.Error)
	}
	if err := en.Compact(); err != nil {
		t.Fatal(err)
	}
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	en = e.replayed()
	defer en.Close()
	again, _ := en.Get(tr.ID)
	if !again.PlannedExpiresAt.Equal(tr.PlannedExpiresAt) || !again.PlanKnown {
		t.Fatalf("plan %v known %v after compaction, want %v", again.PlannedExpiresAt, again.PlanKnown, tr.PlannedExpiresAt)
	}
}

// writeRecords writes transfer records exactly as given (planned_expires_at and plan_known included) as the
// whole journal of e.
func writeRecords(t *testing.T, e *env, trs ...Transfer) {
	t.Helper()
	j, _, err := journal.Open(filepath.Join(e.state, "journal.log"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range trs {
		b, err := json.Marshal(rec{T: "tr", Tr: &trs[i]})
		if err != nil {
			t.Fatal(err)
		}
		if err := j.Append(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
}

// confirmRemote itself requires the plan's provenance, not only a nonzero plan: an in-memory plan
// without the marker (which replay never leaves) keeps the source before the deadline.
func TestConfirmRemoteRequiresPlanProvenance(t *testing.T) {
	r := legacyPendingDelete(t, time.Hour, false)
	en := r.e.replayed()
	en.Start()
	defer en.Close()
	en.mu.Lock()
	tr := en.tr[r.id]
	if tr.PlannedExpiresAt.IsZero() || !tr.PlanKnown {
		en.mu.Unlock()
		t.Fatalf("setup: plan %v known %v", tr.PlannedExpiresAt, tr.PlanKnown)
	}
	tr.PlanKnown = false
	en.mu.Unlock()
	if err := en.Resume(r.id); err != nil {
		t.Fatal(err)
	}
	got := wait(t, en, r.id)
	if _, err := os.Stat(r.src); err != nil || got.State != StateFailed || !got.PostPending || !strings.Contains(got.Error, "planned expiry") {
		t.Fatalf("source deleted on an unmarked plan: %s pending %v (%s)", got.State, got.PostPending, got.Error)
	}
}

// nilCreateBackend answers CreateUpload with neither an object nor an error.
type nilCreateBackend struct{ *noIDBackend }

func (b *nilCreateBackend) CreateUpload(context.Context, backend.CreateReq) (*backend.Object, error) {
	return nil, nil
}

// regression test for NilCreation: a creation reply without an object fails the upload like
// one without an object ID, records nothing from it and never lists parts.
func TestCreateUploadNilReplyFails(t *testing.T) {
	nb := &nilCreateBackend{&noIDBackend{}}
	e := newEnv(t, func(b backend.Backend) backend.Backend { nb.Backend = b; return nb }, nil)
	en := e.engine()
	defer en.Close()
	p, _ := e.file("nil", 1)
	tr, err := en.Upload(UploadReq{Path: p, ExpiresIn: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	got := wait(t, en, tr.ID)
	if got.State != StateFailed || !strings.Contains(got.Error, "object ID") || nb.lists.Load() != 0 || !tr.ExpiresAt.Equal(got.ExpiresAt) {
		t.Fatalf("state=%s error=%q list calls=%d expires %v (planned %v)", got.State, got.Error, nb.lists.Load(), got.ExpiresAt, tr.ExpiresAt)
	}
}

// regression test for IncompleteCreationShape: an unmarked queued record with no
// timestamps, or with an object ID, is not in the creation record's shape and supplies no plan.
func TestIncompleteCreationShapeLeavesPlanUnknown(t *testing.T) {
	now := time.Now().UTC()
	for _, c := range []struct {
		name, id string
		ts       time.Time
	}{{"absent_timestamps", "", time.Time{}}, {"identified_queued", "object", now}} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, nil, nil)
			writeLegacyRecords(t, e, Transfer{ID: "sample", Kind: "upload", State: StateQueued, Created: c.ts, Updated: c.ts, ObjectID: c.id, ExpiresAt: now.Add(time.Hour)})
			en := e.replayed()
			defer en.Close()
			tr, _ := en.Get("sample")
			if !tr.PlannedExpiresAt.IsZero() || tr.PlanKnown {
				t.Fatalf("incomplete creation evidence supplied plan %v (known %v)", tr.PlannedExpiresAt, tr.PlanKnown)
			}
		})
	}
}
