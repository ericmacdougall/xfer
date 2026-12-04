package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xfer/internal/backend"
	"xfer/internal/journal"
)

// Regression tests from revision 6 of the hardening series (independent review findings).

// dayBackend rounds the requested expiry up to whole days, as xcloud does, and refuses Stat while closed.
type dayBackend struct {
	backend.Backend
	closed  atomic.Bool
	stats   atomic.Int64
	created atomic.Value // time.Time: the expiry the backend reported at creation
	until   atomic.Value // time.Time: Stat answers only after this, when set
}

func (b *dayBackend) CreateUpload(ctx context.Context, r backend.CreateReq) (*backend.Object, error) {
	r.ExpiresIn = (r.ExpiresIn + 24*time.Hour - 1) / (24 * time.Hour) * (24 * time.Hour)
	o, err := b.Backend.CreateUpload(ctx, r)
	if err == nil {
		b.created.Store(o.ExpiresAt)
	}
	return o, err
}

func (b *dayBackend) Stat(ctx context.Context, id string) (*backend.Object, error) {
	b.stats.Add(1)
	if b.closed.Load() {
		return nil, backend.ErrNotFound
	}
	o, err := b.Backend.Stat(ctx, id)
	if u, ok := b.until.Load().(time.Time); ok {
		time.Sleep(time.Until(u))
	}
	return o, err
}

// rewriteJournal replaces the journal in dir with the records fn returns for the current ones.
func rewriteJournal(t *testing.T, dir string, fn func([]map[string]any) []map[string]any) {
	t.Helper()
	p := filepath.Join(dir, "journal.log")
	j, recs, err := journal.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	j.Close()
	var ms []map[string]any
	for _, b := range recs {
		var m map[string]any
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber() // keep nanosecond integers exact
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		ms = append(ms, m)
	}
	ms = fn(ms)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if j, _, err = journal.Open(p); err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	for _, m := range ms {
		b, _ := json.Marshal(m)
		if err := j.Append(b); err != nil {
			t.Fatal(err)
		}
	}
}

// legacyForm turns the transfer records of id into what the previous release wrote: no planned_expires_at
// (and no plan_known, which no release before revision 8 wrote),
// and the backend's creation expiry in every record that has the object ID. With compacted, only the last
// transfer record of id is kept, as a compaction by the previous release would leave it.
func legacyForm(id string, created time.Time, compacted bool) func([]map[string]any) []map[string]any {
	return func(ms []map[string]any) []map[string]any {
		last := -1
		for i, m := range ms {
			if tr, ok := m["tr"].(map[string]any); ok && m["t"] == "tr" && tr["id"] == id {
				delete(tr, "planned_expires_at")
				delete(tr, "plan_known")
				if tr["object_id"] != nil && tr["object_id"] != "" {
					tr["expires_at"] = created.Format(time.RFC3339Nano)
				}
				last = i
			}
		}
		var out []map[string]any
		for i, m := range ms {
			if tr, ok := m["tr"].(map[string]any); compacted && ok && m["t"] == "tr" && tr["id"] == id && i != last {
				continue
			}
			out = append(out, m)
		}
		return out
	}
}

type legacyRun struct {
	e        *env
	b        *dayBackend
	id       string
	src, sum string
	planned  time.Time
}

// legacyPendingDelete uploads with source deletion and a planned expiry of expiresIn, lets the first
// confirmation fail so the delete stays pending, and rewrites the journal into the previous release's form.
func legacyPendingDelete(t *testing.T, expiresIn time.Duration, compacted bool) *legacyRun {
	t.Helper()
	r := &legacyRun{}
	r.e = newEnv(t, func(b backend.Backend) backend.Backend { r.b = &dayBackend{Backend: b}; return r.b }, func(c *Config) { c.AllowSourceDelete = true })
	r.b.closed.Store(true)
	en := r.e.engine()
	r.src, r.sum = r.e.file("spool.bin", 300)
	tr, err := en.Upload(UploadReq{Path: r.src, DeleteSource: true, ExpiresIn: expiresIn})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.State != StateFailed || !tr.PostPending {
		t.Fatalf("setup: %+v", tr)
	}
	r.id, r.planned = tr.ID, tr.ExpiresAt
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	created := r.b.created.Load().(time.Time)
	if !created.After(r.planned.Add(time.Hour)) {
		t.Fatalf("setup: backend expiry %v is not later than the planned %v", created, r.planned)
	}
	rewriteJournal(t, r.e.state, legacyForm(r.id, created, compacted))
	r.b.closed.Store(false)
	return r
}

// resume replays the journal, resumes the pending delete and returns the transfer.
func (r *legacyRun) resume(t *testing.T) (*Transfer, bool) {
	t.Helper()
	en := r.e.replayed()
	en.Start()
	defer en.Close()
	if err := en.Resume(r.id); err != nil {
		t.Fatal(err)
	}
	tr := wait(t, en, r.id)
	_, err := os.Stat(r.src)
	return tr, err == nil
}

// a pending delete from the previous release, resumed after the planned deadline but before the
// backend's later expiry, keeps the source: the planned deadline is carried forward from the transfer's
// creation record.
func TestUpgradedPendingDeleteKeepsPlannedDeadline(t *testing.T) {
	r := legacyPendingDelete(t, 300*time.Millisecond, false)
	time.Sleep(time.Until(r.planned) + 20*time.Millisecond)
	stats := r.b.stats.Load()
	tr, present := r.resume(t)
	if tr.State != StateFailed || !tr.PostPending || !present || fileSum(t, r.src) != r.sum {
		t.Fatalf("source removed after its planned deadline %v: %s pending %v present %v (%s)", r.planned, tr.State, tr.PostPending, present, tr.Error)
	}
	if !strings.Contains(tr.Error, "expired") || r.b.stats.Load() != stats {
		t.Fatalf("refused for another reason (%s) or after asking the backend (%d Stat calls)", tr.Error, r.b.stats.Load()-stats)
	}
}

// the planned deadline is checked again once the backend has answered: a planned deadline that passes
// while Stat is answering keeps the source, although the backend's expiry is a day later.
func TestUpgradedPendingDeletePlannedDeadlineCrossedDuringStat(t *testing.T) {
	r := legacyPendingDelete(t, 400*time.Millisecond, false)
	r.b.until.Store(r.planned.Add(20 * time.Millisecond))
	tr, present := r.resume(t)
	if tr.State != StateFailed || !tr.PostPending || !present || fileSum(t, r.src) != r.sum {
		t.Fatalf("source removed after its planned deadline %v passed during Stat: %s pending %v present %v (%s)", r.planned, tr.State, tr.PostPending, present, tr.Error)
	}
	if !strings.Contains(tr.Error, "expired") || r.b.stats.Load() == 0 {
		t.Fatalf("reason %q, Stat calls %d", tr.Error, r.b.stats.Load())
	}
}

// control: before the planned deadline, the same upgraded record deletes the source; and the carried
// planned deadline survives a compaction by the current release.
func TestUpgradedPendingDeleteBeforePlannedDeadlineCompletes(t *testing.T) {
	r := legacyPendingDelete(t, time.Hour, false)
	en := r.e.replayed()
	if err := en.Compact(); err != nil {
		t.Fatal(err)
	}
	en.mu.Lock()
	planned := en.tr[r.id].PlannedExpiresAt
	en.mu.Unlock()
	if err := en.Close(); err != nil {
		t.Fatal(err)
	}
	if !planned.Equal(r.planned) {
		t.Fatalf("carried planned deadline %v, want %v", planned, r.planned)
	}
	tr, present := r.resume(t)
	if tr.State != StateCompleted || present {
		t.Fatalf("control: %s (%s), source present %v", tr.State, tr.Error, present)
	}
}

// legacy boundary: when the previous release's journal no longer has the creation record (compacted),
// the planned deadline is unknown. The delete stays pending and the source is kept, even before the planned
// deadline, without asking the backend.
func TestUpgradedPendingDeleteWithoutPlannedDeadlineStaysPending(t *testing.T) {
	r := legacyPendingDelete(t, time.Hour, true)
	stats := r.b.stats.Load()
	tr, present := r.resume(t)
	if tr.State != StateFailed || !tr.PostPending || !present || fileSum(t, r.src) != r.sum {
		t.Fatalf("deleted without a known planned deadline: %s pending %v present %v (%s)", tr.State, tr.PostPending, present, tr.Error)
	}
	if !strings.Contains(tr.Error, "planned expiry") || r.b.stats.Load() != stats {
		t.Fatalf("reason %q, %d Stat calls", tr.Error, r.b.stats.Load()-stats)
	}
}
