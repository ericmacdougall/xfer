package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Automation is a watch folder. It polls (no privileged kernel-level watcher), uploads files once they are stable,
// and remembers what it has uploaded in the journal so a restart does not repeat work.
type Automation struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Dir       string        `json:"dir"`
	Recursive bool          `json:"recursive"`
	Include   []string      `json:"include,omitempty"` // base-name globs; empty means everything not excluded
	Exclude   []string      `json:"exclude,omitempty"`
	StableFor time.Duration `json:"stable_for"` // size and mtime unchanged for this long
	Interval  time.Duration `json:"interval"`   // poll period
	ExpiresIn time.Duration `json:"expires_in,omitempty"`
	Post      string        `json:"post"` // none | delete | move
	Enabled   bool          `json:"enabled"`
	Owner     string        `json:"owner,omitempty"`
	Created   time.Time     `json:"created"`
}

const doneDir = ".xfer-done"

// scanNow is the watcher's clock; a variable so tests can drive the quiet period deterministically.
var scanNow = time.Now

var defaultExclude = []string{"*.part", "*.tmp", "*.temp", "*.crdownload", "*.xfer-part", "*.swp", "~$*", "Thumbs.db", ".DS_Store"}

type cand struct {
	size  int64
	mtime int64
	since time.Time
	scans int
}

func (e *Engine) AddAutomation(a Automation) (*Automation, error) {
	dir, err := e.cfg.Guard.Check(a.Dir)
	if err != nil {
		return nil, err
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil, errors.New("watch directory does not exist")
	}
	switch a.Post {
	case "", "none":
		a.Post = "none"
	case "delete":
		if !e.cfg.AllowSourceDelete {
			return nil, fmt.Errorf("%w: deleting source files after upload is disabled", ErrForbidden)
		}
	case "move":
	default:
		return nil, errors.New("post must be none, delete or move")
	}
	if a.Interval == 0 {
		a.Interval = 2 * time.Second
	}
	if a.Interval < 10*time.Millisecond || a.Interval > time.Hour {
		return nil, errors.New("interval out of range")
	}
	if a.StableFor == 0 {
		a.StableFor = 5 * time.Second
	}
	if a.StableFor < 0 || a.StableFor > 24*time.Hour {
		return nil, errors.New("stable_for out of range")
	}
	if a.Name == "" || len(a.Name) > 100 {
		return nil, errors.New("name required")
	}
	for _, g := range append(append([]string{}, a.Include...), a.Exclude...) {
		if _, err := filepath.Match(g, "x"); err != nil {
			return nil, fmt.Errorf("bad glob %q", g)
		}
	}
	a.ID, a.Dir, a.Created = newID("au_"), dir, time.Now()
	e.amu.Lock()
	defer e.amu.Unlock()
	e.mu.Lock()
	n := len(e.autos)
	e.mu.Unlock()
	if n >= 256 {
		return nil, errors.New("too many automations")
	}
	rc := a
	if err := e.appendRec(rec{T: "auto", Auto: &rc}, func() { e.autos[a.ID] = &a }); err != nil {
		return nil, fmt.Errorf("automation not created: %w", err)
	}
	if e.started.Load() { // the watcher idles while disabled, so a later enable takes effect
		e.launch(&a)
	}
	c := a
	return &c, nil
}

func (e *Engine) ListAutomations() []Automation {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Automation
	for _, a := range e.autos {
		out = append(out, *a)
	}
	return out
}

func (e *Engine) RemoveAutomation(id string) error {
	e.amu.Lock()
	defer e.amu.Unlock()
	e.mu.Lock()
	_, ok := e.autos[id]
	e.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	if err := e.appendRec(rec{T: "autorm", ID: id}, func() { delete(e.autos, id) }); err != nil {
		return fmt.Errorf("automation not removed: %w", err)
	}
	return nil
}

func (e *Engine) SetAutomationEnabled(id string, on bool) error {
	e.amu.Lock()
	defer e.amu.Unlock()
	e.mu.Lock()
	a, ok := e.autos[id]
	var c Automation
	if ok {
		c = *a
		c.Enabled = on
	}
	e.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	if err := e.appendRec(rec{T: "auto", Auto: &c}, func() {
		if cur := e.autos[id]; cur != nil {
			cur.Enabled = on
		}
	}); err != nil {
		return fmt.Errorf("automation not changed: %w", err)
	}
	return nil
}

func (e *Engine) startAutomations() {
	e.mu.Lock()
	var as []*Automation
	for _, a := range e.autos {
		c := *a
		as = append(as, &c)
	}
	e.mu.Unlock()
	for _, a := range as {
		e.launch(a)
	}
}

func (e *Engine) launch(a *Automation) {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.watch(e.ctx, a.ID)
	}()
}

func matchAny(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := filepath.Match(g, name); ok {
			return true
		}
	}
	return false
}

func (e *Engine) watch(ctx context.Context, id string) {
	cands := map[string]*cand{}
	for {
		e.mu.Lock()
		a := e.autos[id]
		var ac Automation
		if a != nil {
			ac = *a
		}
		e.mu.Unlock()
		if a == nil {
			return
		}
		if ac.Enabled {
			e.scan(ctx, &ac, cands)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(ac.Interval):
		}
	}
}

func (e *Engine) scan(ctx context.Context, a *Automation, cands map[string]*cand) {
	if _, err := e.cfg.Guard.Check(a.Dir); err != nil {
		e.auditEv("automation.error", "engine", a.ID, "error", err.Error())
		return
	}
	now := scanNow()
	seenNow := map[string]bool{}
	count := 0
	_ = filepath.WalkDir(a.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return nil
		}
		if d.IsDir() {
			if p == a.Dir {
				return nil
			}
			if !a.Recursive || strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil // never follow symlinks out of the watch root
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") || matchAny(defaultExclude, name) || matchAny(a.Exclude, name) {
			return nil
		}
		if len(a.Include) > 0 && !matchAny(a.Include, name) {
			return nil
		}
		if count++; count > e.cfg.MaxAutomationScan {
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		seenNow[p] = true
		c := cands[p]
		mt := info.ModTime().UnixNano()
		if c == nil || c.size != info.Size() || c.mtime != mt {
			cands[p] = &cand{size: info.Size(), mtime: mt, since: now, scans: 1}
			return nil
		}
		c.scans++
		if c.scans < 2 || now.Sub(c.since) < a.StableFor || now.Sub(info.ModTime()) < a.StableFor {
			return nil
		}
		key := fmt.Sprintf("%s|%s|%d|%d", a.ID, p, c.size, c.mtime)
		e.mu.Lock()
		_, done := e.seen[key]
		e.mu.Unlock()
		if done {
			return nil
		}
		name = filepath.Base(p)
		if rel, err := filepath.Rel(a.Dir, p); err == nil && a.Recursive {
			name = strings.ReplaceAll(filepath.ToSlash(rel), "/", "__")
		}
		req := UploadReq{Path: p, Name: name, ExpiresIn: a.ExpiresIn, DeleteSource: a.Post == "delete", Owner: "automation:" + a.ID, IdemKey: key}
		if a.Post == "move" {
			req.moveTo = filepath.Join(a.Dir, doneDir)
		}
		if _, err := e.Upload(req); err != nil {
			if errors.Is(err, ErrQueueFull) {
				return fs.SkipAll
			}
			e.auditEv("automation.skip", "automation:"+a.ID, p, "error", err.Error())
			return nil
		}
		at := time.Now()
		// Marked only once durable; otherwise the next scan retries (the upload's durable idempotency key
		// makes the repeated Upload return the same transfer).
		if err := e.appendRec(rec{T: "seen", Key: key, At: at}, func() { e.seen[key] = at }); err != nil {
			e.auditEv("automation.error", "automation:"+a.ID, p, "error", err.Error())
		}
		e.auditEv("automation.enqueue", "automation:"+a.ID, p, "ok", "")
		return nil
	})
	for p := range cands {
		if !seenNow[p] {
			delete(cands, p)
		}
	}
}

// moveAfterUpload relocates a verified source file into destDir, never overwriting.
func (e *Engine) moveAfterUpload(src, destDir string) error {
	if _, err := e.cfg.Guard.Check(destDir); err != nil {
		return err
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	dst := filepath.Join(destDir, filepath.Base(src))
	if _, err := os.Lstat(dst); err == nil {
		dst = fmt.Sprintf("%s.%d", dst, time.Now().UnixNano())
	}
	return os.Rename(src, dst)
}
