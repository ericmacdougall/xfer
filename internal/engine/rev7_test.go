package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xfer/internal/audit"
	"xfer/internal/backend"
	"xfer/internal/journal"
)

// Regression tests from revision 7 of the hardening series (independent review findings).

// writeLegacyRecords writes transfer records in the previous release's form (no planned_expires_at) as the
// whole journal of e.
func writeLegacyRecords(t *testing.T, e *env, trs ...Transfer) {
	t.Helper()
	j, _, err := journal.Open(filepath.Join(e.state, "journal.log"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range trs {
		if !trs[i].PlannedExpiresAt.IsZero() {
			t.Fatal("fixture: a legacy record has no planned_expires_at")
		}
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

// nearLimitLegacy writes a legacy upload whose creation record is followed by a failed record of exactly size
// bytes (a long opaque object ID), and returns the transfer's planned deadline.
func nearLimitLegacy(t *testing.T, e *env, size int) time.Time {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	planned := now.Add(time.Hour)
	created := Transfer{ID: "tr_migration", Kind: "upload", Name: "sample.bin", Path: filepath.Join(e.root, "sample.bin"), State: StateQueued,
		Created: now, Updated: now, ExpiresAt: planned, Size: 200, PartsTotal: 1, ChunkSize: 262144}
	failed := created
	failed.State, failed.Error, failed.Updated, failed.ExpiresAt = StateFailed, "storage unavailable", now.Add(time.Second), now.Add(24*time.Hour)
	failed.ObjectID = "a"
	b, _ := json.Marshal(rec{T: "tr", Tr: &failed})
	failed.ObjectID = strings.Repeat("a", 1+size-len(b))
	if b, _ = json.Marshal(rec{T: "tr", Tr: &failed}); len(b) != size {
		t.Fatalf("fixture: record of %d bytes, want %d", len(b), size)
	}
	writeLegacyRecords(t, e, created, failed)
	return planned
}

// a legacy record near the writer's maximum grows when replay adds planned_expires_at. A compaction
// that would publish it over the maximum fails and leaves the journal as it was, so the daemon still starts and
// still recovers the planned deadline; with headroom the compaction succeeds and the result reopens.
func TestCompactionNeverPublishesUnreopenableLegacyRecord(t *testing.T) {
	for _, c := range []struct {
		name      string
		size      int
		compacted bool
	}{{"headroom", journal.MaxRecord - 512, true}, {"writer_limit", journal.MaxRecord, false}} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, nil, nil)
			planned := nearLimitLegacy(t, e, c.size)
			p := filepath.Join(e.state, "journal.log")
			before, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			en := e.replayed()
			if tr, ok := en.Get("tr_migration"); !ok || !tr.PlannedExpiresAt.Equal(planned) {
				t.Fatalf("replay did not recover the planned deadline %v (found %v)", planned, ok)
			}
			err = en.Compact()
			if (err == nil) != c.compacted {
				t.Errorf("compaction error %v, want success %v", err, c.compacted)
			}
			if err := en.Close(); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !c.compacted && !bytes.Equal(before, after) {
				t.Errorf("a refused compaction changed the journal: %d bytes before, %d after (%s)", len(before), len(after), firstRecordLen(after))
			}
			en, err = New(e.cfg)
			if err != nil {
				t.Fatalf("the journal no longer opens after compaction: %v", err)
			}
			defer en.Close()
			if tr, ok := en.Get("tr_migration"); !ok || !tr.PlannedExpiresAt.Equal(planned) {
				t.Fatalf("planned deadline %v lost after reopening (found %v)", planned, ok)
			}
		})
	}
}

// the automatic maintenance compaction refuses the same snapshot: it records the failure in the audit
// log, the journal is unchanged, and the daemon starts again.
func TestMaintenanceNeverPublishesUnreopenableLegacyRecord(t *testing.T) {
	ap := filepath.Join(t.TempDir(), "audit.log")
	al, err := audit.Open(ap, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	e := newEnv(t, nil, func(c *Config) { c.CompactBytes = 1; c.Audit = al })
	planned := nearLimitLegacy(t, e, journal.MaxRecord)
	p := filepath.Join(e.state, "journal.log")
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	en := e.engine()
	waitFor(t, 15*time.Second, "a maintenance compaction attempt", func() bool {
		b, _ := os.ReadFile(ap)
		cur, _ := os.ReadFile(p)
		return bytes.Contains(b, []byte("journal.compact")) || !bytes.Equal(cur, before)
	})
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("maintenance replaced the journal: now %d bytes, was %d (%s), writer maximum %d", len(after), len(before), firstRecordLen(after), journal.MaxRecord)
	}
	en, err = New(e.cfg)
	if err != nil {
		t.Fatalf("maintenance left a journal the engine cannot reopen: %v", err)
	}
	defer en.Close()
	if tr, ok := en.Get("tr_migration"); !ok || !tr.PlannedExpiresAt.Equal(planned) {
		t.Fatalf("planned deadline %v lost after reopening (found %v)", planned, ok)
	}
}

// a legacy record supplies the planned deadline only in the shape every earlier release gave the
// record that created the transfer: no object ID, queued (or paused by replay), Updated equal to Created.
// Every earlier release changed Updated before it could replace expires_at with the backend's expiry, which
// it did even when the backend returned no object ID. Any other legacy row leaves the plan unknown.
func TestLegacyRowSuppliesPlannedDeadlineOnlyFromCreationShape(t *testing.T) {
	planned := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	backendExp := planned.Add(24 * time.Hour)
	creation := Transfer{ID: "tr_probe", Kind: "upload", Path: "/nonexistent/source", Name: "source", State: StateQueued, ExpiresAt: planned,
		Created: planned.Add(-time.Hour), Updated: planned.Add(-time.Hour), PartsTotal: 1, Size: 1, ChunkSize: 262144, DeleteSource: true}
	failed := creation // as the previous release wrote it after an objectless creation and a listing failure
	failed.State, failed.Error, failed.ExpiresAt, failed.Updated = StateFailed, "list parts unavailable", backendExp, creation.Created.Add(time.Second)
	synthetic := failed // independent review probe shape: the failed row keeps Updated equal to Created
	synthetic.Updated = synthetic.Created
	requeued := failed // the same row after Resume in the previous release
	requeued.State, requeued.Error, requeued.Updated = StateQueued, "", creation.Created.Add(2*time.Second)
	paused := creation // replay without auto-resume pauses a queued record without changing Updated
	paused.State = StatePaused
	for _, c := range []struct {
		name string
		rows []Transfer
		want time.Time
	}{
		{"intact", []Transfer{creation, failed}, planned},
		{"intact_requeued", []Transfer{creation, failed, requeued}, planned},
		{"creation_only", []Transfer{creation}, planned},
		{"paused_creation", []Transfer{paused}, planned},
		{"only_failed_row", []Transfer{failed}, time.Time{}},
		{"only_failed_row_synthetic", []Transfer{synthetic}, time.Time{}},
		{"only_requeued_row", []Transfer{requeued}, time.Time{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, nil, nil)
			writeLegacyRecords(t, e, c.rows...)
			en := e.replayed()
			defer en.Close()
			got, ok := en.Get("tr_probe")
			if !ok {
				t.Fatal("missing transfer")
			}
			if !got.PlannedExpiresAt.Equal(c.want) {
				t.Fatalf("recovered planned deadline %v, want %v (backend expiry %v)", got.PlannedExpiresAt, c.want, backendExp)
			}
		})
	}
}

// end to end: a compacted legacy upload whose only row is objectless and failed, with the backend's
// expiry in expires_at, is resumed with source deletion permitted. The upload completes, but the planned
// deadline is unknown, so the source is kept and the delete stays pending.
func TestCompactedObjectlessLegacyUploadKeepsSource(t *testing.T) {
	e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
	src, want := e.file("spool.bin", 300)
	st, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	writeLegacyRecords(t, e, Transfer{ID: "tr_objectless", Kind: "upload", Path: src, Name: "spool.bin", State: StateFailed, Error: "listing unavailable",
		Size: 300, ChunkSize: e.cfg.ChunkSize, PartsTotal: 1, Created: now.Add(-time.Minute), Updated: now.Add(-30 * time.Second),
		ExpiresAt: now.Add(12 * time.Hour), SrcMtimeNs: st.ModTime().UnixNano(), DeleteSource: true})
	en := e.replayed()
	en.Start()
	defer en.Close()
	if tr, _ := en.Get("tr_objectless"); !tr.PlannedExpiresAt.IsZero() {
		t.Fatalf("the backend's expiry was adopted as the planned deadline: %v", tr.PlannedExpiresAt)
	}
	if err := en.Resume("tr_objectless"); err != nil {
		t.Fatal(err)
	}
	tr := wait(t, en, "tr_objectless")
	if _, err := os.Stat(src); err != nil || fileSum(t, src) != want {
		t.Fatalf("source removed without a known planned deadline: %s (%s)", tr.State, tr.Error)
	}
	if tr.State != StateFailed || !tr.PostPending || !strings.Contains(tr.Error, "planned expiry") {
		t.Fatalf("want a pending delete refused for the unknown plan: %s pending %v (%s)", tr.State, tr.PostPending, tr.Error)
	}
}

// noIDBackend answers CreateUpload without an object ID and counts ListParts calls.
type noIDBackend struct {
	backend.Backend
	lists atomic.Int64
}

func (b *noIDBackend) CreateUpload(ctx context.Context, r backend.CreateReq) (*backend.Object, error) {
	return &backend.Object{ID: "", Parts: 1, ExpiresAt: time.Now().Add(48 * time.Hour)}, nil
}

func (b *noIDBackend) ListParts(ctx context.Context, id string) ([]backend.Part, error) {
	b.lists.Add(1)
	return b.Backend.ListParts(ctx, id)
}

// creation metadata without an object ID is refused before anything is recorded from it, so the
// current release never writes an objectless row carrying a backend expiry.
func TestCreateUploadWithoutObjectIDFails(t *testing.T) {
	var nb *noIDBackend
	e := newEnv(t, func(b backend.Backend) backend.Backend { nb = &noIDBackend{Backend: b}; return nb }, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("noid.bin", 300)
	tr, err := en.Upload(UploadReq{Path: src, ExpiresIn: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	planned := tr.ExpiresAt
	tr = wait(t, en, tr.ID)
	if tr.State != StateFailed || !strings.Contains(tr.Error, "object ID") {
		t.Fatalf("want a failure naming the missing object ID: %s (%s)", tr.State, tr.Error)
	}
	if nb.lists.Load() != 0 || tr.ObjectID != "" || !tr.ExpiresAt.Equal(planned) || !tr.PlannedExpiresAt.Equal(planned) {
		t.Fatalf("metadata without an object ID was used: %d listings, object %q, expiry %v, planned %v (want %v)", nb.lists.Load(), tr.ObjectID, tr.ExpiresAt, tr.PlannedExpiresAt, planned)
	}
}

// firstRecordLen describes the declared length of a journal's first record for a failure message, without
// assuming the file still holds a whole frame header.
func firstRecordLen(b []byte) string {
	if len(b) < 4 {
		return fmt.Sprintf("no complete frame header in %d bytes", len(b))
	}
	return fmt.Sprintf("first record declares %d bytes", binary.BigEndian.Uint32(b))
}
