package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"xfer/internal/audit"
	"xfer/internal/backend"
	"xfer/internal/journal"
	"xfer/internal/limiter"
	"xfer/internal/policy"
	"xfer/internal/retry"
)

type rec struct {
	T    string      `json:"t"` // tr | part | unpart | reset | rm | seen | auto | autorm
	Tr   *Transfer   `json:"tr,omitempty"`
	ID   string      `json:"id,omitempty"`
	N    int         `json:"n,omitempty"`
	SHA  string      `json:"sha,omitempty"`
	Key  string      `json:"key,omitempty"`
	At   time.Time   `json:"at,omitempty"`
	Auto *Automation `json:"auto,omitempty"`
}

// journalLog is the subset of *journal.Journal the engine uses (an interface so tests can inject failures).
type journalLog interface {
	Append([]byte) error
	Size() int64
	Compact([][]byte) error
	Close() error
}

// syncFile makes file data durable; a variable so tests can inject fsync failures.
var syncFile = (*os.File).Sync

type run struct {
	cancel  context.CancelFunc
	reason  string // "", pause, cancel, shutdown
	done    chan struct{}
	saveErr error // the final state record failed (set before done is closed)
}

type Engine struct {
	cfg Config

	// Lock order: jmu before mu (before the journal's internal lock). e.j and e.dead change only while
	// holding jmu (write side) and mu, so holding either one keeps them stable. Compaction holds both, so a
	// record appended under mu (appendLocked) or under jmu's read side (appendRec, which applies its
	// in-memory effect before releasing it) is either entirely in the snapshot or entirely after it.
	jmu sync.RWMutex
	j   journalLog

	// amu serializes automation changes (add, remove, enable/disable) from their existence check through
	// append and in-memory apply, so replay order equals effect order. Lock order: amu, jmu, mu.
	amu sync.Mutex

	mu      sync.Mutex
	tr      map[string]*Transfer
	runs    map[string]*run
	idem    map[string]string
	seen    map[string]time.Time
	autos   map[string]*Automation
	changed chan struct{}
	dead    bool // Crash(): stop touching durable state

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	workers *wsem
	mem     *wsem
	upLim   *limiter.Limiter
	downLim *limiter.Limiter
	nWorker atomic.Int64

	bytesUp, bytesDown, retries atomic.Int64
	started                     atomic.Bool
}

const ioBuf = 256 << 10

func New(cfg Config) (*Engine, error) {
	if cfg.Backend == nil || cfg.Guard == nil {
		return nil, errors.New("backend and guard are required")
	}
	if cfg.Limits.MaxWorkers == 0 {
		cfg.Limits = policy.DefaultLimits()
	}
	if cfg.Workers == 0 {
		cfg.Workers = min(16, 2*runtime.NumCPU())
	}
	if err := cfg.Limits.CheckWorkers(cfg.Workers); err != nil {
		return nil, err
	}
	if cfg.MemoryBudget == 0 {
		cfg.MemoryBudget = cfg.Limits.MaxMemoryBytes
	}
	if cfg.Limits.MaxMemoryBytes > 0 && cfg.MemoryBudget > cfg.Limits.MaxMemoryBytes {
		return nil, fmt.Errorf("memory budget %d exceeds policy limit %d", cfg.MemoryBudget, cfg.Limits.MaxMemoryBytes)
	}
	if int64(cfg.Workers)*ioBuf > cfg.MemoryBudget {
		return nil, fmt.Errorf("memory budget %d too small for %d workers (need at least %d)", cfg.MemoryBudget, cfg.Workers, int64(cfg.Workers)*ioBuf)
	}
	if cfg.ChunkSize == 0 {
		cfg.ChunkSize = 8 << 20
	}
	if err := cfg.Limits.CheckChunk(cfg.ChunkSize); err != nil {
		return nil, err
	}
	if cfg.MaxActive == 0 {
		cfg.MaxActive = 8
	}
	if cfg.MaxQueued == 0 {
		cfg.MaxQueued = 10000
	}
	if cfg.BufferChunkMax == 0 {
		cfg.BufferChunkMax = 16 << 20
	}
	if cfg.Retry.Attempts == 0 {
		cfg.Retry = retry.Default
	}
	if cfg.StallTimeout == 0 {
		cfg.StallTimeout = 60 * time.Second
	}
	if cfg.MaxCrashes == 0 {
		cfg.MaxCrashes = 5
	}
	if cfg.CompactBytes == 0 {
		cfg.CompactBytes = 8 << 20
	}
	if cfg.DefaultExpiry == 0 {
		cfg.DefaultExpiry = 7 * 24 * time.Hour
	}
	if cfg.MaxExpiry == 0 {
		cfg.MaxExpiry = 30 * 24 * time.Hour
	}
	if cfg.CleanupAfter == 0 {
		cfg.CleanupAfter = 7 * 24 * time.Hour
	}
	if cfg.MaxAutomationScan == 0 {
		cfg.MaxAutomationScan = 100000
	}
	// journal.Open creates the state directory itself, so it knows which new directory entries must be
	// synced before the first record is acknowledged.
	j, recs, err := journal.Open(filepath.Join(cfg.StateDir, "journal.log"))
	if err != nil {
		return nil, err
	}
	e := &Engine{cfg: cfg, j: j, tr: map[string]*Transfer{}, runs: map[string]*run{}, idem: map[string]string{}, seen: map[string]time.Time{},
		autos: map[string]*Automation{}, changed: make(chan struct{}),
		workers: newSem(int64(cfg.Workers)), mem: newSem(cfg.MemoryBudget),
		upLim: limiter.New(cfg.UploadBPS, 0), downLim: limiter.New(cfg.DownloadBPS, 0)}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	if err := e.replay(recs); err != nil {
		j.Close()
		return nil, fmt.Errorf("recording recovered state: %w", err)
	}
	return e, nil
}

// replay rebuilds state from the journal. The crash accounting it records (interrupted runs, quarantine)
// must be durable, or a crash loop could never reach quarantine; a failure is returned.
func (e *Engine) replay(recs [][]byte) error {
	for _, b := range recs {
		var r rec
		if json.Unmarshal(b, &r) != nil {
			continue
		}
		switch r.T {
		case "tr":
			if r.Tr == nil {
				continue
			}
			t := r.Tr
			t.durable, t.durState = b, t.State
			old := e.tr[t.ID]
			if old != nil {
				t.parts = old.parts
			} else {
				t.parts = map[int]string{}
			}
			if carryPlannedExpiry(t, old) {
				// The record now holds what earlier durable records established; compaction must keep it.
				t.durable, _ = json.Marshal(rec{T: "tr", Tr: t})
			}
			e.tr[t.ID] = t
			if t.IdemKey != "" {
				e.idem[t.Owner+"|"+t.IdemKey] = t.ID
			}
		case "part":
			if t := e.tr[r.ID]; t != nil {
				t.parts[r.N] = r.SHA
			}
		case "unpart":
			if t := e.tr[r.ID]; t != nil {
				delete(t.parts, r.N)
			}
		case "reset":
			if t := e.tr[r.ID]; t != nil {
				t.parts = map[int]string{}
			}
		case "rm":
			if t := e.tr[r.ID]; t != nil {
				delete(e.idem, t.Owner+"|"+t.IdemKey)
			}
			delete(e.tr, r.ID)
		case "seen":
			e.seen[r.Key] = r.At
		case "auto":
			if r.Auto != nil {
				e.autos[r.Auto.ID] = r.Auto
			}
		case "autorm":
			delete(e.autos, r.ID)
		}
	}
	now := time.Now()
	for _, t := range e.tr {
		t.PartsDone = len(t.parts)
		t.BytesDone = 0
		for n := range t.parts {
			t.BytesDone += partLen(t, n)
		}
		switch t.State {
		case StateRunning: // the previous process died while this was running
			t.Crashes++
			t.Updated = now
			if t.Crashes >= e.cfg.MaxCrashes {
				t.State, t.Error = StateFailed, fmt.Sprintf("quarantined after %d unclean shutdowns while running this transfer (suspected crash trigger); resume it manually after investigating", t.Crashes)
				e.auditEv("transfer.quarantine", "engine", t.ID, "ok", t.Error)
			} else if e.cfg.AutoResume {
				t.State = StateQueued
			} else {
				t.State = StatePaused
			}
			if err := e.saveLocked(t); err != nil {
				return err
			}
		case StateQueued:
			if !e.cfg.AutoResume {
				t.State = StatePaused
				if err := e.saveLocked(t); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// carryPlannedExpiry gives an upload record the earliest trustworthy planned deadline of its transfer, from
// this record or the previous one replayed (old, which carries everything before it), and reports whether t
// changed. A plan is trusted only with known provenance:
//
//   - plan_known: this release wrote the record and set the plan at creation (Upload) or carried it from
//     trusted evidence. Releases before revision 8 never write the marker.
//   - a record without the marker in the creation record's shape (unmarkedCreationRecord). Before revision 6
//     every release wrote the planned deadline as expires_at there; rounds 6 and 7 also wrote it as
//     planned_expires_at, equal to expires_at. A later record replaced expires_at with the backend's creation
//     expiry, which can be later (xcloud rounds up to whole days), even when the backend returned no object ID.
//
// planned_expires_at in any other record without the marker is of unknown provenance and is discarded: round
// 6 derived it from any objectless row, including one holding the backend's expiry, and saved it in
// replayed and compacted records, and such a record cannot be told from one revision 7 wrote correctly. When the
// journal has no trusted evidence (a compaction kept only a later record), the planned deadline stays unknown
// and source deletion is refused (confirmRemote).
func carryPlannedExpiry(t, old *Transfer) bool {
	if t.Kind != "upload" {
		return false
	}
	var planned time.Time
	earliest := func(c time.Time) {
		if !c.IsZero() && (planned.IsZero() || c.Before(planned)) {
			planned = c
		}
	}
	switch {
	case t.PlanKnown:
		earliest(t.PlannedExpiresAt)
	case unmarkedCreationRecord(t):
		earliest(t.PlannedExpiresAt)
		earliest(t.ExpiresAt) // before revision 6: expires_at is the planned deadline
	}
	if old != nil && old.PlanKnown {
		earliest(old.PlannedExpiresAt)
	}
	known := !planned.IsZero()
	if planned.Equal(t.PlannedExpiresAt) && known == t.PlanKnown {
		return false
	}
	t.PlannedExpiresAt, t.PlanKnown = planned, known
	return true
}

// unmarkedCreationRecord reports whether an upload record without plan_known has the shape only the record
// that created the transfer had: no object ID, queued (or paused, which replay without auto-resume did without
// changing Updated), and Updated equal to Created. Every release before revision 8 created an upload queued with
// Created and Updated from the same clock reading, and set Updated to a new reading in every later change it
// recorded, including the one that replaced expires_at with the backend's expiry (mutate), after the start of
// the run had already changed it. Revision 6's replay rewrote a later row's planned_expires_at without changing
// its shape. The residual is a clock that returns exactly the creation reading again.
func unmarkedCreationRecord(t *Transfer) bool {
	return t.ObjectID == "" && (t.State == StateQueued || t.State == StatePaused) && !t.Created.IsZero() && t.Updated.Equal(t.Created)
}

func partLen(t *Transfer, n int) int64 {
	if n < t.PartsTotal {
		return t.ChunkSize
	}
	return t.Size - int64(t.PartsTotal-1)*t.ChunkSize
}

func (e *Engine) auditEv(action, principal, target, result, detail string) {
	if e.cfg.Audit != nil {
		e.cfg.Audit.Log(audit.Event{Action: action, Principal: principal, Target: target, Result: result, Detail: detail})
	}
}

// ---- persistence ----

// appendRec durably records r and then, still excluding compaction, applies its in-memory effect (under
// e.mu). The caller must hold neither lock. The error must be honoured by callers that are about to
// acknowledge progress or act on it: a record that is not in the journal did not happen as far as a restart
// is concerned, and apply is not run.
func (e *Engine) appendRec(r rec, apply func()) error {
	e.jmu.RLock()
	defer e.jmu.RUnlock()
	if !e.dead && e.j != nil {
		b, _ := json.Marshal(r)
		if err := e.j.Append(b); err != nil {
			e.auditEv("journal.error", "engine", r.ID, "error", err.Error())
			return fmt.Errorf("journal: %w", err)
		}
	}
	testHook("after-"+r.T+"-append", r.ID)
	if apply != nil {
		e.mu.Lock()
		apply()
		e.mu.Unlock()
	}
	return nil
}

// saveLocked writes the transfer record. Caller holds e.mu, which serializes "tr" records so a stale snapshot can never follow a newer one.
func (e *Engine) saveLocked(t *Transfer) error {
	b, _ := json.Marshal(rec{T: "tr", Tr: t})
	err := e.appendBytesLocked(b, t.ID)
	if err == nil {
		t.durable, t.durState = b, t.State
	}
	e.notifyLocked()
	return err
}

// appendLocked durably records r while the caller holds e.mu.
func (e *Engine) appendLocked(r rec) error {
	b, _ := json.Marshal(r)
	id := r.ID
	if r.Tr != nil {
		id = r.Tr.ID
	}
	return e.appendBytesLocked(b, id)
}

// appendBytesLocked durably records an encoded record while the caller holds e.mu.
func (e *Engine) appendBytesLocked(b []byte, id string) error {
	if e.dead {
		return nil
	}
	if e.j != nil { // stable: e.j only changes while mu is held too
		if err := e.j.Append(b); err != nil {
			e.auditEv("journal.error", "engine", id, "error", err.Error())
			return fmt.Errorf("journal: %w", err)
		}
	}
	return nil
}

// notifyLocked wakes WaitDone callers. Caller holds e.mu.
func (e *Engine) notifyLocked() {
	old := e.changed
	e.changed = make(chan struct{})
	close(old)
}

func (e *Engine) snapshot() [][]byte {
	var out [][]byte
	add := func(r rec) { b, _ := json.Marshal(r); out = append(out, b) }
	ids := make([]string, 0, len(e.tr))
	for id := range e.tr {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		t := e.tr[id]
		// The snapshot carries the transfer's last durable record, not its in-memory state: a state whose
		// record failed (for example "failed" after the completed record could not be written) was never in
		// the journal, and replay must keep recovering from what was (for example "running").
		if t.durable == nil {
			continue
		}
		out = append(out, t.durable)
		for n, s := range t.parts {
			add(rec{T: "part", ID: id, N: n, SHA: s})
		}
	}
	for _, a := range e.autos {
		add(rec{T: "auto", Auto: a})
	}
	cut := time.Now().Add(-30 * 24 * time.Hour)
	for k, at := range e.seen {
		if at.After(cut) {
			add(rec{T: "seen", Key: k, At: at})
		}
	}
	return out
}

func (e *Engine) maintain() {
	defer e.wg.Done()
	tk := time.NewTicker(5 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-tk.C:
		}
		e.cleanup()
		e.jmu.Lock()
		e.mu.Lock()
		if !e.dead && e.j != nil && e.j.Size() > e.cfg.CompactBytes {
			if err := e.j.Compact(e.snapshot()); err != nil {
				e.auditEv("journal.compact", "engine", "", "error", err.Error())
			}
		}
		e.mu.Unlock()
		e.jmu.Unlock()
	}
}

// Compact forces a journal compaction (used by tests and admin tooling).
func (e *Engine) Compact() error {
	e.jmu.Lock()
	defer e.jmu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.j.Compact(e.snapshot())
}

// retainedLocked reports whether automatic retention must keep t: its post-action is still owed (Resume
// retries it), its durable state is not terminal (a restart would recover it, for example an unrecorded
// completion), it is running, or it changed after cut. Caller holds e.mu.
func (e *Engine) retainedLocked(t *Transfer, cut time.Time) bool {
	return !terminal(t.State) || !terminal(t.durState) || t.PostPending || !t.Updated.Before(cut) || e.runs[t.ID] != nil
}

// cleanup forgets old finished transfers. Candidates are selected first; each one's eligibility is decided
// again under the same lock as its removal record, because a Resume between the two can make it pending.
func (e *Engine) cleanup() {
	cut := time.Now().Add(-e.cfg.CleanupAfter)
	var rm []string
	e.mu.Lock()
	for id, t := range e.tr {
		if !e.retainedLocked(t, cut) {
			rm = append(rm, id)
		}
	}
	e.mu.Unlock()
	for _, id := range rm {
		testHook("before-retention-removal", id)
		e.mu.Lock()
		t := e.tr[id]
		if t == nil || e.retainedLocked(t, cut) {
			e.mu.Unlock()
			continue
		}
		if err := e.appendLocked(rec{T: "rm", ID: id}); err != nil {
			e.mu.Unlock()
			continue // still in the journal; the next pass tries again
		}
		delete(e.tr, id)
		delete(e.idem, t.Owner+"|"+t.IdemKey)
		kind, dir := t.Kind, t.Path
		e.mu.Unlock()
		if kind == "download" && dir != "" {
			e.removePartial(dir, id)
		}
	}
}

// ---- lifecycle ----

func (e *Engine) Start() {
	if !e.started.CompareAndSwap(false, true) {
		return
	}
	e.wg.Add(1)
	go e.maintain()
	e.startAutomations()
	e.kick()
}

// Close stops gracefully: running transfers are returned to the queue (no crash penalty) and state is flushed.
func (e *Engine) Close() error {
	e.mu.Lock()
	if e.dead {
		e.mu.Unlock()
		return nil
	}
	for _, r := range e.runs {
		if r.reason == "" {
			r.reason = "shutdown"
		}
	}
	e.mu.Unlock()
	e.cancel()
	e.wg.Wait()
	e.jmu.Lock()
	defer e.jmu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dead = true
	if e.j != nil {
		err := e.j.Close()
		e.j = nil
		return err
	}
	return nil
}

// Crash simulates an abrupt process death for tests: no state is written after this call.
func (e *Engine) Crash() {
	e.cancel()
	e.jmu.Lock()
	e.mu.Lock()
	e.dead = true
	if e.j != nil {
		e.j.Close()
		e.j = nil
	}
	e.mu.Unlock()
	e.jmu.Unlock()
}

// ---- API surface ----

func newID(prefix string) string {
	b := make([]byte, 6)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func validName(n string) error {
	if n == "" || len(n) > 255 || !utf8.ValidString(n) || n == "." || n == ".." || strings.ContainsAny(n, "/\\\x00") {
		return errors.New("invalid file name")
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return errors.New("invalid file name")
		}
	}
	if strings.HasSuffix(n, ".xfer-part") {
		return errors.New("reserved file suffix")
	}
	return nil
}

func (e *Engine) planUpload(r UploadReq) (*Plan, string, error) {
	if r.DeleteSource && !e.cfg.AllowSourceDelete {
		return nil, "", fmt.Errorf("%w: deleting source files after upload is disabled", ErrForbidden)
	}
	p, err := e.cfg.Guard.Check(r.Path)
	if err != nil {
		return nil, "", err
	}
	st, err := os.Stat(p)
	if err != nil {
		return nil, "", err
	}
	if !st.Mode().IsRegular() {
		return nil, "", errors.New("not a regular file")
	}
	name := r.Name
	if name == "" {
		name = filepath.Base(p)
	}
	if err := validName(name); err != nil {
		return nil, "", err
	}
	want := r.ChunkSize
	if want == 0 {
		want = e.cfg.ChunkSize
	}
	if err := e.cfg.Limits.CheckChunk(max(want, e.cfg.Limits.MinChunk)); err != nil && want != 0 {
		return nil, "", err
	}
	chunk, err := e.cfg.Limits.ChunkFor(st.Size(), want)
	if err != nil {
		return nil, "", err
	}
	exp := r.ExpiresIn
	if exp <= 0 {
		exp = e.cfg.DefaultExpiry
	}
	if exp > e.cfg.MaxExpiry {
		exp = e.cfg.MaxExpiry
	}
	parts := int((st.Size() + chunk - 1) / chunk)
	if parts == 0 {
		parts = 1
	}
	return &Plan{Path: p, Name: name, Size: st.Size(), ChunkSize: chunk, Parts: parts, ExpiresAt: time.Now().Add(exp), DeleteSource: r.DeleteSource}, p, nil
}

// PlanUpload validates a request and reports what would happen. It has no side effects.
func (e *Engine) PlanUpload(r UploadReq) (*Plan, error) { p, _, err := e.planUpload(r); return p, err }

func (e *Engine) Upload(r UploadReq) (*Transfer, error) {
	pl, _, err := e.planUpload(r)
	if err != nil {
		return nil, err
	}
	st, _ := os.Stat(pl.Path)
	e.mu.Lock()
	defer e.mu.Unlock()
	if r.IdemKey != "" {
		if id, ok := e.idem[r.Owner+"|"+r.IdemKey]; ok && e.tr[id] != nil {
			return e.tr[id].clone(), nil
		}
	}
	if err := e.admitLocked(); err != nil {
		return nil, err
	}
	now := time.Now()
	t := &Transfer{ID: newID("tr_"), Kind: "upload", Path: pl.Path, Name: pl.Name, State: StateQueued, Size: pl.Size, ChunkSize: pl.ChunkSize,
		PartsTotal: pl.Parts, Created: now, Updated: now, ExpiresAt: pl.ExpiresAt, PlannedExpiresAt: pl.ExpiresAt, PlanKnown: true, Owner: r.Owner, SrcMtimeNs: st.ModTime().UnixNano(),
		DeleteSource: r.DeleteSource, MoveTo: r.moveTo, IdemKey: r.IdemKey, parts: map[int]string{}}
	return e.addLocked(t, r.Owner, r.IdemKey)
}

// addLocked registers a new transfer and acknowledges it only once its record is durable.
func (e *Engine) addLocked(t *Transfer, owner, idem string) (*Transfer, error) {
	e.tr[t.ID] = t
	if err := e.saveLocked(t); err != nil {
		delete(e.tr, t.ID)
		return nil, err
	}
	if idem != "" {
		e.idem[owner+"|"+idem] = t.ID
	}
	go e.kick()
	return t.clone(), nil
}

func (e *Engine) admitLocked() error {
	n := 0
	for _, t := range e.tr {
		if !terminal(t.State) {
			n++
		}
	}
	if n >= e.cfg.MaxQueued {
		return ErrQueueFull
	}
	return nil
}

func (e *Engine) Download(r DownloadReq) (*Transfer, error) {
	if err := validName(r.Name); err != nil {
		return nil, err
	}
	if len(r.ObjectID) == 0 || len(r.ObjectID) > 128 {
		return nil, errors.New("object id required")
	}
	dir, err := e.cfg.Guard.Check(r.DestDir)
	if err != nil {
		return nil, err
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil, errors.New("destination is not a directory")
	}
	dest, err := e.cfg.Guard.Check(filepath.Join(dir, r.Name))
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(dest); err == nil && !r.Overwrite {
		return nil, errors.New("destination file exists (set overwrite to replace it)")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if r.IdemKey != "" {
		if id, ok := e.idem[r.Owner+"|"+r.IdemKey]; ok && e.tr[id] != nil {
			return e.tr[id].clone(), nil
		}
	}
	if err := e.admitLocked(); err != nil {
		return nil, err
	}
	now := time.Now()
	t := &Transfer{ID: newID("tr_"), Kind: "download", Path: dir, Name: r.Name, ObjectID: r.ObjectID, State: StateQueued, Created: now, Updated: now,
		Owner: r.Owner, Overwrite: r.Overwrite, IdemKey: r.IdemKey, parts: map[int]string{}}
	return e.addLocked(t, r.Owner, r.IdemKey)
}

func (e *Engine) Get(id string) (*Transfer, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.tr[id]
	if t == nil {
		return nil, false
	}
	return t.clone(), true
}

func (e *Engine) List() []*Transfer {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]*Transfer, 0, len(e.tr))
	for _, t := range e.tr {
		out = append(out, t.clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// WaitDone blocks until the transfer is completed, failed or cancelled.
func (e *Engine) WaitDone(ctx context.Context, id string) (*Transfer, error) {
	for {
		e.mu.Lock()
		t := e.tr[id]
		ch := e.changed
		var c *Transfer
		if t != nil {
			c = t.clone()
		}
		e.mu.Unlock()
		if t == nil {
			return nil, ErrNotFound
		}
		if terminal(c.State) {
			return c, nil
		}
		select {
		case <-ctx.Done():
			return c, ctx.Err()
		case <-ch:
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (e *Engine) stop(id, reason, state string) error {
	e.mu.Lock()
	t := e.tr[id]
	if t == nil {
		e.mu.Unlock()
		return ErrNotFound
	}
	if terminal(t.State) {
		e.mu.Unlock()
		return fmt.Errorf("transfer is already %s", t.State)
	}
	if r := e.runs[id]; r != nil {
		// The state change happens when the run stops; report whether it was recorded.
		r.reason = reason
		r.cancel()
		e.mu.Unlock()
		select {
		case <-r.done:
			if r.saveErr != nil {
				return fmt.Errorf("transfer stopped but its %s state was not recorded: %w", state, r.saveErr)
			}
			return nil
		case <-time.After(30 * time.Second):
			return fmt.Errorf("%s requested; the transfer has not stopped yet", reason)
		}
	}
	prev, prevUpd := t.State, t.Updated
	t.State, t.Updated = state, time.Now()
	if err := e.saveLocked(t); err != nil {
		t.State, t.Updated = prev, prevUpd
		e.mu.Unlock()
		return fmt.Errorf("not %s: %w", state, err)
	}
	e.mu.Unlock()
	e.kick()
	return nil
}

func (e *Engine) Pause(id string) error  { return e.stop(id, "pause", StatePaused) }
func (e *Engine) Cancel(id string) error { return e.stop(id, "cancel", StateCancelled) }

func (e *Engine) Resume(id string) error {
	e.mu.Lock()
	t := e.tr[id]
	if t == nil {
		e.mu.Unlock()
		return ErrNotFound
	}
	if t.State != StatePaused && t.State != StateFailed {
		e.mu.Unlock()
		return fmt.Errorf("cannot resume a %s transfer", t.State)
	}
	prev := *t
	t.State, t.Error, t.Updated, t.Crashes = StateQueued, "", time.Now(), 0
	if err := e.saveLocked(t); err != nil {
		t.State, t.Error, t.Updated, t.Crashes = prev.State, prev.Error, prev.Updated, prev.Crashes
		e.mu.Unlock()
		return fmt.Errorf("not resumed: %w", err)
	}
	e.mu.Unlock()
	e.kick()
	return nil
}

// Remove forgets a finished transfer. With remote=true it also deletes the remote object, which policy must allow.
func (e *Engine) Remove(id string, remote bool) error {
	e.mu.Lock()
	t := e.tr[id]
	if t == nil {
		e.mu.Unlock()
		return ErrNotFound
	}
	if !terminal(t.State) && t.State != StatePaused {
		e.mu.Unlock()
		return errors.New("cancel the transfer before removing it")
	}
	if remote && !e.cfg.AllowRemoteDelete {
		e.mu.Unlock()
		return fmt.Errorf("%w: remote deletion is disabled", ErrForbidden)
	}
	obj, kind, dir := t.ObjectID, t.Kind, t.Path
	e.mu.Unlock()
	if remote && obj != "" {
		if err := e.cfg.Backend.Delete(e.ctx, obj); err != nil {
			return err
		}
	}
	// The transfer is forgotten only once its removal is durable; otherwise a restart would resurrect it
	// (and its idempotency key) after Remove had reported success.
	e.mu.Lock()
	if e.tr[id] != t || e.runs[id] != nil || (!terminal(t.State) && t.State != StatePaused) {
		e.mu.Unlock()
		return errors.New("transfer changed while it was being removed; try again")
	}
	if err := e.appendLocked(rec{T: "rm", ID: id}); err != nil {
		e.mu.Unlock()
		return fmt.Errorf("transfer not removed: %w", err)
	}
	delete(e.tr, id)
	delete(e.idem, t.Owner+"|"+t.IdemKey)
	e.mu.Unlock()
	if kind == "download" && dir != "" {
		e.removePartial(dir, id)
	}
	return nil
}

// removePartial deletes a forgotten download's own staging file (named after its transfer id, so never
// another transfer's), reached through the pinned allowed root like the download itself. Best effort: a
// leftover staging file is harmless.
func (e *Engine) removePartial(dir, id string) {
	d, rootPath, err := e.cfg.Guard.Resolve(dir)
	if err != nil {
		return
	}
	pinned, err := pinRoot(rootPath)
	if err != nil {
		return
	}
	defer pinned.Close()
	r, err := openUnder(pinned, rootPath, d)
	if err != nil {
		return
	}
	defer r.Close()
	if li, err := r.Lstat(stagingName(id)); err == nil && li.Mode().IsRegular() {
		_ = r.Remove(stagingName(id))
	}
}

func (e *Engine) SetWorkers(n int) error {
	if err := e.cfg.Limits.CheckWorkers(n); err != nil {
		return err
	}
	if int64(n)*ioBuf > e.cfg.MemoryBudget {
		return fmt.Errorf("memory budget too small for %d workers", n)
	}
	e.workers.resize(int64(n))
	e.nWorker.Store(int64(n))
	return nil
}

func (e *Engine) SetRates(up, down int64) {
	e.upLim.Set(up, 0)
	e.downLim.Set(down, 0)
}

func (e *Engine) Settings() Settings {
	w := int(e.nWorker.Load())
	if w == 0 {
		w = e.cfg.Workers
	}
	return Settings{Workers: w, UploadBPS: e.upLim.Rate(), DownloadBPS: e.downLim.Rate(), MaxActive: e.cfg.MaxActive, ChunkSize: e.cfg.ChunkSize}
}

func (e *Engine) Stats() Stats {
	e.mu.Lock()
	var act, q int
	for _, t := range e.tr {
		switch t.State {
		case StateRunning:
			act++
		case StateQueued:
			q++
		}
	}
	e.mu.Unlock()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	e.jmu.RLock()
	var js int64
	if e.j != nil {
		js = e.j.Size()
	}
	e.jmu.RUnlock()
	return Stats{Active: act, Queued: q, Workers: e.Settings().Workers, WorkersBusy: e.workers.inUse(), MemoryBudget: e.cfg.MemoryBudget, BufferBytes: e.mem.inUse(),
		PeakBufferBytes: e.mem.peakUsed(), BytesUploaded: e.bytesUp.Load(), BytesDownloaded: e.bytesDown.Load(), PartRetries: e.retries.Load(),
		HeapAlloc: ms.HeapAlloc, Goroutines: runtime.NumGoroutine(), JournalBytes: js}
}

// ---- scheduling ----

func (e *Engine) kick() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dead || e.ctx.Err() != nil {
		return
	}
	active := len(e.runs)
	if active >= e.cfg.MaxActive {
		return
	}
	var q []*Transfer
	for _, t := range e.tr {
		if t.State == StateQueued && e.runs[t.ID] == nil {
			q = append(q, t)
		}
	}
	sort.Slice(q, func(i, j int) bool { return q[i].Created.Before(q[j].Created) })
	for _, t := range q {
		if active >= e.cfg.MaxActive {
			break
		}
		ctx, cancel := context.WithCancel(e.ctx)
		r := &run{cancel: cancel, done: make(chan struct{})}
		e.runs[t.ID] = r
		t.State, t.Error, t.Updated = StateRunning, "", time.Now()
		if err := e.saveLocked(t); err != nil {
			// Never dispatch work whose start is not durable: a restart would not know it ran (no crash
			// accounting) and anything it did, including source deletion, would be unexplained.
			delete(e.runs, t.ID)
			cancel()
			t.State, t.Error = StateFailed, errString(fmt.Errorf("not started: could not record the start: %w", err))
			e.notifyLocked()
			e.auditEv("transfer.failed", t.Owner, t.ID, StateFailed, t.Error)
			continue
		}
		active++
		e.wg.Add(1)
		go e.runTransfer(ctx, t, r)
	}
}

func (e *Engine) runTransfer(ctx context.Context, t *Transfer, r *run) {
	defer e.wg.Done()
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil { // a bug in one transfer must never take the daemon down
				err = fmt.Errorf("internal error: %v", p)
				e.auditEv("transfer.panic", "engine", t.ID, "error", fmt.Sprint(p))
			}
		}()
		if t.Kind == "upload" {
			err = e.doUpload(ctx, t)
		} else {
			err = e.doDownload(ctx, t)
		}
	}()
	e.mu.Lock()
	reason := r.reason
	delete(e.runs, t.ID)
	t.Updated = time.Now()
	switch {
	case err == nil:
		t.State, t.Error, t.PostPending = StateCompleted, "", false
	case reason == "pause":
		t.State = StatePaused
	case reason == "cancel":
		t.State = StateCancelled
	case reason == "shutdown" || (ctx.Err() != nil && e.ctx.Err() != nil):
		t.State = StateQueued
	default:
		t.State, t.Error = StateFailed, errString(err)
	}
	if serr := e.saveLocked(t); serr != nil {
		r.saveErr = serr
		if t.State == StateCompleted {
			// Never report a completion that a restart would not know about. The durable state is still
			// "finalized, post-action pending" (uploads), which a restart or Resume finishes without re-uploading.
			t.State, t.Error = StateFailed, errString(fmt.Errorf("finished but could not record completion: %w", serr))
			t.PostPending = t.Kind == "upload" && t.Checksum != "" && (t.DeleteSource || t.MoveTo != "")
		} else {
			// The journal still says running: a restart treats this as an interrupted run.
			t.Error = errString(fmt.Errorf("%s state not recorded (a restart will treat the transfer as interrupted): %w", t.State, serr))
		}
		e.notifyLocked()
	}
	state, msg := t.State, t.Error
	e.mu.Unlock()
	close(r.done)
	if terminalOrFailed(state) {
		e.auditEv("transfer."+state, t.Owner, t.ID, state, msg)
	}
	e.kick()
}

func terminalOrFailed(s string) bool { return s == StateCompleted || s == StateFailed }

func errString(err error) string {
	s := err.Error()
	if len(s) > 500 {
		s = s[:500]
	}
	return s
}

// setProgress journals part n and only then counts it as done; a journal failure is returned and the
// part is not acknowledged.
func (e *Engine) setProgress(t *Transfer, n int, sha string, size int64) error {
	e.mu.Lock()
	_, dup := t.parts[n]
	e.mu.Unlock()
	if dup {
		return nil
	}
	return e.appendRec(rec{T: "part", ID: t.ID, N: n, SHA: sha}, func() {
		if _, dup := t.parts[n]; !dup {
			t.parts[n] = sha
			t.PartsDone = len(t.parts)
			t.BytesDone += size
		}
	})
}

// mutate applies fn and journals the transfer; the error says the change is not durable.
func (e *Engine) mutate(t *Transfer, fn func()) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	fn()
	t.Updated = time.Now()
	return e.saveLocked(t)
}

// Drain waits for every background goroutine to exit. Only meaningful after Close or Crash (used by tests).
func (e *Engine) Drain() { e.wg.Wait() }

// StatObject asks the backend about a remote object (used to default download names).
func (e *Engine) StatObject(ctx context.Context, id string) (*backend.Object, error) {
	return e.cfg.Backend.Stat(ctx, id)
}
