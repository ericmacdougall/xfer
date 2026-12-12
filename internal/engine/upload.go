package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xfer/internal/backend"
	"xfer/internal/retry"
)

// Chunk buffers are kept on an explicit free list whose retained size is capped at the memory budget.
// (A sync.Pool would let the GC drop and re-allocate multi-MiB buffers constantly and double the heap.)
type bufStore struct {
	mu       sync.Mutex
	free     map[int64][][]byte
	retained int64
	budget   int64
}

var bufs = &bufStore{free: map[int64][][]byte{}}

func (b *bufStore) get(n int64) []byte {
	b.mu.Lock()
	if l := b.free[n]; len(l) > 0 {
		x := l[len(l)-1]
		l[len(l)-1] = nil // do not pin a checked-out buffer through the spare capacity
		if len(l) == 1 {
			delete(b.free, n)
		} else {
			b.free[n] = l[:len(l)-1]
		}
		b.retained -= n
		b.mu.Unlock()
		return x
	}
	b.mu.Unlock()
	return make([]byte, n)
}

func (b *bufStore) put(x []byte, budget int64) {
	n := int64(len(x))
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.retained+n > budget {
		return // let the GC have it
	}
	b.free[n] = append(b.free[n], x)
	b.retained += n
}

var small = sync.Pool{New: func() any { return make([]byte, ioBuf) }}

// classify turns a backend/transport error into retry semantics.
func classify(err error) error {
	if err == nil {
		return nil
	}
	if !backend.Retryable(err) {
		return retry.Permanent(err)
	}
	var be *backend.Error
	if errors.As(err, &be) && be.RetryAfter > 0 {
		return retry.AfterError{Err: err, After: be.RetryAfter}
	}
	return err
}

// stallReader cancels the attempt if no bytes move for the stall timeout.
type stallReader struct {
	r    io.Reader
	last *atomic.Int64
}

func (s stallReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.last.Store(time.Now().UnixNano())
	}
	return n, err
}

func (e *Engine) watchStall(parent context.Context) (context.Context, *atomic.Int64, func()) {
	ctx, cancel := context.WithCancel(parent)
	last := &atomic.Int64{}
	last.Store(time.Now().UnixNano())
	done := make(chan struct{})
	go func() {
		iv := e.cfg.StallTimeout / 4
		if iv < 10*time.Millisecond {
			iv = 10 * time.Millisecond
		}
		tk := time.NewTicker(iv)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-tk.C:
				if time.Since(time.Unix(0, last.Load())) > e.cfg.StallTimeout {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, last, func() { close(done); cancel() }
}

func (e *Engine) doUpload(ctx context.Context, t *Transfer) error {
	path, err := e.cfg.Guard.Check(t.Path)
	if err != nil {
		return retry.Permanent(err)
	}
	e.mu.Lock()
	finalized := t.Checksum != ""
	e.mu.Unlock()
	if finalized {
		// A previous run finalized and verified this upload (durably) and may have already deleted or moved
		// the source: only the post-action is left. Never upload again.
		return e.postAction(ctx, t, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != t.Size || st.ModTime().UnixNano() != t.SrcMtimeNs {
		return errors.New("source file changed since the transfer was created; start a new transfer")
	}
	if t.ObjectID == "" {
		var obj *backend.Object
		err := retry.Do(ctx, e.cfg.Retry, func(int) error {
			var err error
			obj, err = e.cfg.Backend.CreateUpload(ctx, backend.CreateReq{Name: t.Name, Size: t.Size, ChunkSize: t.ChunkSize,
				ExpiresIn: time.Until(t.ExpiresAt), IdempotencyKey: t.ID})
			return classify(err)
		})
		if err != nil {
			return err
		}
		if obj == nil || obj.ID == "" {
			// Nothing from this answer is recorded: without an object ID it cannot be confirmed or resumed.
			return retry.Permanent(errors.New("the backend created the upload without an object ID; nothing was recorded from it"))
		}
		if obj.Parts != t.PartsTotal || obj.Size != t.Size || obj.ChunkSize != t.ChunkSize {
			return retry.Permanent(errors.New("backend upload layout differs from the local part plan"))
		}
		// The recorded deadline is the planned one, or the backend's if it reports an earlier one; a missing or
		// later reported expiry never extends it. Source deletion is refused once it has passed.
		exp := t.ExpiresAt
		if !obj.ExpiresAt.IsZero() && (exp.IsZero() || obj.ExpiresAt.Before(exp)) {
			exp = obj.ExpiresAt
		}
		if err := e.mutate(t, func() { t.ObjectID, t.ExpiresAt = obj.ID, exp }); err != nil {
			return retry.Permanent(err)
		}
	}
	// A missing response leaves the part uncertain until we can compare receipts.
	var remote []backend.Part
	if err := retry.Do(ctx, e.cfg.Retry, func(int) error {
		var err error
		remote, err = e.cfg.Backend.ListParts(ctx, t.ObjectID)
		return classify(err)
	}); err != nil {
		return err
	}
	if err := e.reconcileUpload(ctx, f, t, remote); err != nil {
		return err
	}
	if err := e.runParts(ctx, t, func(ctx context.Context, n int) error { return e.uploadPart(ctx, f, t, n) }); err != nil {
		return err
	}
	e.mu.Lock()
	shas := make([]string, t.PartsTotal)
	plist := make([]backend.Part, t.PartsTotal)
	for n := 1; n <= t.PartsTotal; n++ {
		s, ok := t.parts[n]
		if !ok {
			e.mu.Unlock()
			return fmt.Errorf("internal: part %d missing at completion", n)
		}
		shas[n-1], plist[n-1] = s, backend.Part{N: n, SHA256: s}
	}
	e.mu.Unlock()
	local, err := backend.TreeHash(shas)
	if err != nil {
		return err
	}
	var done *backend.Object
	if err := retry.Do(ctx, e.cfg.Retry, func(int) error {
		var err error
		done, err = e.cfg.Backend.Complete(ctx, t.ObjectID, plist)
		return classify(err)
	}); err != nil {
		return err
	}
	if done == nil || done.ID != t.ObjectID || done.Size != t.Size || done.State != "complete" {
		return retry.Permanent(errors.New("completion did not confirm the intended object and size"))
	}
	if done.Checksum != local {
		return retry.Permanent(errors.New("backend checksum differs from locally computed checksum"))
	}
	// The verified completion and the pending post-action must be durable before any destructive step, so a
	// restart after the source is gone resumes the post-action instead of uploading a missing file again.
	// The source directory's identity is part of that record, so a retry can tell it from a replacement.
	var dirID string
	if t.DeleteSource || t.MoveTo != "" {
		d, err := os.Open(filepath.Dir(path))
		if err != nil {
			return err
		}
		dirID, _, err = dirIdentityFile(d)
		d.Close()
		if err != nil {
			return err
		}
	}
	if err := e.recordFinalized(t, done.Checksum, dirID); err != nil {
		return retry.Permanent(err)
	}
	f.Close()
	return e.postAction(ctx, t, path)
}

// reconcileUpload runs before workers start. On the common restart path we
// compare durable receipts without rereading the file. Only a remote-only
// receipt needs a new read of its byte range. An ETag alone cannot prove it.
func (e *Engine) reconcileUpload(ctx context.Context, f *os.File, t *Transfer, remote []backend.Part) error {
	if remote == nil {
		return nil
	}
	listed := make(map[int]backend.Part, len(remote))
	for _, p := range remote {
		if _, dup := listed[p.N]; dup || p.N < 1 || p.N > t.PartsTotal || p.Size != partLen(t, p.N) {
			return retry.Permanent(fmt.Errorf("invalid part listing for part %d", p.N))
		}
		if digest, err := hex.DecodeString(p.SHA256); err != nil || len(digest) != sha256.Size {
			return retry.Permanent(fmt.Errorf("invalid SHA-256 for part %d", p.N))
		}
		p.SHA256 = strings.ToLower(p.SHA256)
		listed[p.N] = p
	}
	for n := 1; n <= t.PartsTotal; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		p, exists := listed[n]
		e.mu.Lock()
		digest, known := t.parts[n]
		e.mu.Unlock()
		if known {
			if exists && p.SHA256 == digest {
				continue
			}
			// Persist the hole before scheduling its replacement. A restart or a
			// compaction between these steps must not restore stale progress.
			if err := e.appendRec(rec{T: "unpart", ID: t.ID, N: n}, func() {
				delete(t.parts, n)
				t.PartsDone = len(t.parts)
				t.BytesDone -= partLen(t, n)
			}); err != nil {
				return retry.Permanent(err)
			}
			continue
		}
		if !exists {
			continue
		}
		expected, err := sourceDigest(f, int64(n-1)*t.ChunkSize, p.Size)
		if err != nil {
			return retry.Permanent(err)
		}
		if expected == p.SHA256 {
			if err := e.setProgress(t, n, expected, p.Size); err != nil {
				return retry.Permanent(err)
			}
		}
	}
	return nil
}

func sourceDigest(f *os.File, off, size int64) (string, error) {
	h := sha256.New()
	buf := small.Get().([]byte)
	n, err := io.CopyBuffer(h, io.NewSectionReader(f, off, size), buf)
	small.Put(buf)
	if err != nil || n != size {
		return "", fmt.Errorf("source file changed or unreadable (read %d of %d)", n, size)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// recordFinalized durably records "finalized and verified, post-action pending". On failure the in-memory
// transfer is left as it was, matching the journal.
func (e *Engine) recordFinalized(t *Transfer, sum, dirID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	prevSum, prevPending, prevUpd, prevDir := t.Checksum, t.PostPending, t.Updated, t.SrcDirID
	t.Checksum, t.PostPending, t.Updated, t.SrcDirID = sum, t.DeleteSource || t.MoveTo != "", time.Now(), dirID
	if err := e.saveLocked(t); err != nil {
		t.Checksum, t.PostPending, t.Updated, t.SrcDirID = prevSum, prevPending, prevUpd, prevDir
		return err
	}
	return nil
}

// postAction deletes or moves the source of a finalized upload. It is safe to repeat after a restart: a
// source that is already gone, or no longer matches the size and mtime that were uploaded, is not touched (a
// previous run may have deleted or moved it before its completion record was lost). Source deletion that
// policy no longer allows is skipped and audited. Before the source is deleted, the backend must confirm the
// uploaded object is still available. The source's directory is opened first and must be the directory
// recorded with the pending post-action (device and inode); the unlink goes through that directory and the
// held handle is what is synced, so a directory renamed away and replaced at the same path is never synced
// in its place. After the action, and also when a previous run already performed it, the affected
// directories are synced, so completion is never recorded while the action could still be undone by power
// loss. Any failure, including a replaced or missing source directory, is returned as a permanent error: the
// transfer then ends failed with post_pending still set (durably), and Resume retries only the post-action.
func (e *Engine) postAction(ctx context.Context, t *Transfer, path string) error {
	e.mu.Lock()
	pending := t.PostPending
	e.mu.Unlock()
	if !pending {
		return nil
	}
	action := "delete"
	if !t.DeleteSource {
		action = "move"
	}
	fail := func(action string, err error) error {
		e.auditEv("source."+action, t.Owner, t.ID, "error", err.Error())
		return retry.Permanent(fmt.Errorf("upload verified, but the source %s failed (resume to retry it): %w", action, err))
	}
	// Upload records the resolved path. A later symlink may make the guard
	// resolve it to a different file, but that file is not the cleanup target.
	if path != t.Path {
		return fail(action, errors.New("the recorded source resolves to a different path; the source is kept"))
	}
	sd, err := e.openSourceDir(t, path)
	if err != nil {
		return fail(action, err)
	}
	defer sd.close()
	base := filepath.Base(path)
	// A missing source or one with different metadata is left alone as before.
	candidate := func() (os.FileInfo, error) {
		st, err := sd.root.Lstat(base)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if !st.Mode().IsRegular() || st.Size() != t.Size || st.ModTime().UnixNano() != t.SrcMtimeNs {
			return nil, nil
		}
		return st, nil
	}
	unchanged := func() (bool, error) {
		st, err := candidate()
		return st != nil, err
	}
	if err := e.adoptLegacyDir(t, sd, unchanged); err != nil {
		return fail(action, err)
	}
	if sd.id != "" && !sd.gen {
		// Without a generation the directory may be one created after the original was freed, with the same
		// device and inode. Acting now (the source is there) happens in the held directory; acknowledging what
		// an earlier attempt did (the source is gone or changed) would sync this one in the original's place.
		ok, err := unchanged()
		if err != nil {
			return fail(action, err)
		}
		if !ok {
			return fail(action, fmt.Errorf("the source is no longer there and the directory %s has no generation (birth time) on this filesystem, so it cannot be told from a directory created again with the same inode; the post-action stays pending (remove the transfer once its outcome is checked)", sd.path))
		}
	}
	if t.DeleteSource {
		st, err := candidate()
		switch {
		case err != nil:
			return fail("delete", err)
		case st != nil && !e.cfg.AllowSourceDelete:
			e.auditEv("source.delete", t.Owner, t.ID, "skipped", "source deletion is disabled by policy")
		default:
			if st != nil {
				f, err := sd.openCandidate(base, st)
				if err != nil {
					return fail("delete", err)
				}
				defer f.Close()
				// Keep the source open across confirmation. Verify its bytes after
				// the network call so an in-place rewrite there is also detected.
				if err := e.confirmRemote(ctx, t, func() error {
					return sd.verifyCandidate(ctx, t, base, f, st)
				}); err != nil {
					return fail("delete", err)
				}
				if err := sd.root.Remove(base); err != nil {
					return fail("delete", err)
				}
			}
			if err := sd.sync(); err != nil {
				return fail("delete", err)
			}
			if st != nil {
				e.auditEv("source.delete", t.Owner, t.ID, "ok", path)
			}
		}
	}
	if t.MoveTo != "" {
		st, err := candidate()
		if err != nil {
			return fail("move", err)
		}
		if st != nil {
			f, err := sd.openCandidate(base, st)
			if err != nil {
				return fail("move", err)
			}
			defer f.Close()
			if err := sd.verifyCandidate(ctx, t, base, f, st); err != nil {
				return fail("move", err)
			}
			if err := sd.same(); err != nil {
				return fail("move", err)
			}
			if err := e.moveAfterUpload(path, t.MoveTo); err != nil {
				return fail("move", err)
			}
		}
		if err := syncMoveDirs(path, t.MoveTo, sd.sync); err != nil {
			return fail("move", err)
		}
		if st != nil {
			e.auditEv("source.move", t.Owner, t.ID, "ok", path)
		}
	}
	return nil
}

func (s *sourceDir) openCandidate(name string, expected os.FileInfo) (*os.File, error) {
	f, err := openPostSource(s.root, name)
	if err != nil {
		return nil, err
	}
	if err := s.checkCandidate(name, f, expected); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (s *sourceDir) checkCandidate(name string, f *os.File, expected os.FileInfo) error {
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	named, err := s.root.Lstat(name)
	if err != nil {
		return err
	}
	for _, current := range []os.FileInfo{opened, named} {
		if !current.Mode().IsRegular() || !os.SameFile(current, expected) ||
			current.Size() != expected.Size() || !current.ModTime().Equal(expected.ModTime()) {
			return errors.New("the source changed during post-action; the source is kept")
		}
	}
	return nil
}

func (s *sourceDir) verifyCandidate(ctx context.Context, t *Transfer, name string, f *os.File, expected os.FileInfo) error {
	if err := s.checkCandidate(name, f, expected); err != nil {
		return err
	}
	sum := sha256.New()
	part := sha256.New()
	buf := small.Get().([]byte)
	defer small.Put(buf)
	var digest [sha256.Size]byte
	var offset int64
	for n := 1; n <= t.PartsTotal; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		part.Reset()
		size := partLen(t, n)
		read, err := io.CopyBuffer(part, io.NewSectionReader(f, offset, size), buf)
		if err != nil || read != size {
			return fmt.Errorf("could not verify post-action source part %d (read %d of %d bytes); the source is kept", n, read, size)
		}
		sum.Write(part.Sum(digest[:0]))
		offset += read
	}
	if offset != t.Size || hex.EncodeToString(sum.Sum(digest[:0])) != t.Checksum {
		return errors.New("the source contents differ from the verified upload; the source is kept")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The check and the following name-based operation cannot be made atomic.
	return s.checkCandidate(name, f, expected)
}

// sourceDir is the source's directory, held open for one post-action attempt.
type sourceDir struct {
	path string
	dir  *os.File // synced; its identity was checked against the record
	root *os.Root // the same directory (checked), for operations relative to it
	id   string   // identity of dir; "" where unknown
	// gen is set when the match with the record includes the directory's generation, so dir is not a
	// directory created again with the original's device and inode.
	gen bool
	// upgrade is set when the record (revision 5) has device and inode only and they match: adoptLegacyDir
	// records the full identity while the source is still there.
	upgrade bool
}

func (s *sourceDir) close() { s.root.Close(); s.dir.Close() }

// sync makes the held directory's entries durable. Windows cannot fsync a directory handle; NTFS journals
// the metadata change.
func (s *sourceDir) sync() error {
	if runtime.GOOS == "windows" {
		return nil
	}
	testHook("before-source-dir-sync", s.path)
	if err := syncFile(s.dir); err != nil {
		return fmt.Errorf("sync directory %s: %w", s.path, err)
	}
	return nil
}

// same checks that the directory at the source's path is still the held one, before an operation (rename)
// that can only name the source by path.
func (s *sourceDir) same() error {
	if s.id == "" {
		return nil
	}
	d, err := os.Open(s.path)
	if err != nil {
		return fmt.Errorf("source directory %s: %w", s.path, err)
	}
	id, _, err := dirIdentityFile(d)
	d.Close()
	if err != nil {
		return fmt.Errorf("source directory %s: %w", s.path, err)
	}
	if id != s.id {
		return fmt.Errorf("source directory %s was replaced while the post-action ran; it stays pending", s.path)
	}
	return nil
}

// openSourceDir opens the source's directory and checks it is the directory recorded with the pending
// post-action. A missing directory, or one with another identity, is an error: its entries cannot be made
// durable from here, so completion must not be recorded. A record without an identity (written before round
// 5), or with device and inode but no generation (revision 5), is left to adoptLegacyDir.
func (e *Engine) openSourceDir(t *Transfer, path string) (*sourceDir, error) {
	p := filepath.Dir(path)
	d, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("the source directory %s no longer exists, so the post-action cannot be made durable; it stays pending (remove the transfer once its outcome is checked)", p)
	}
	if err != nil {
		return nil, fmt.Errorf("source directory %s: %w", p, err)
	}
	fi, err := d.Stat()
	if err != nil {
		d.Close()
		return nil, fmt.Errorf("source directory %s: %w", p, err)
	}
	r, err := os.OpenRoot(p)
	if err != nil {
		d.Close()
		return nil, fmt.Errorf("source directory %s: %w", p, err)
	}
	sd := &sourceDir{path: p, dir: d, root: r}
	rfi, err := r.Stat(".")
	if err != nil || !os.SameFile(fi, rfi) {
		sd.close()
		return nil, fmt.Errorf("source directory %s changed while it was being opened; it stays pending", p)
	}
	id, gen, err := dirIdentityFile(d)
	if err != nil {
		sd.close()
		return nil, fmt.Errorf("source directory %s: %w", p, err)
	}
	if id == "" {
		return sd, nil
	}
	sd.id = id
	e.mu.Lock()
	recorded := t.SrcDirID
	e.mu.Unlock()
	switch {
	case recorded == "":
	case recorded == id:
		sd.gen = gen
	case gen && recorded == baseDirID(id):
		sd.upgrade = true
	default:
		sd.close()
		return nil, fmt.Errorf("the source directory %s is not the directory recorded with the post-action (it was replaced); it stays pending (remove the transfer once its outcome is checked)", p)
	}
	return sd, nil
}

// adoptLegacyDir handles a pending post-action recorded without the source directory's identity, or (revision 5)
// with its device and inode but no generation. While the source is still there, unchanged, nothing has been
// done yet: the held directory's full identity is recorded durably first. Once the source is gone, a previous
// run acted in some directory that can no longer be identified, and the post-action stays pending.
func (e *Engine) adoptLegacyDir(t *Transfer, sd *sourceDir, unchanged func() (bool, error)) error {
	e.mu.Lock()
	recorded := t.SrcDirID
	e.mu.Unlock()
	if sd.id == "" || (recorded != "" && !sd.upgrade) {
		return nil
	}
	ok, err := unchanged()
	if err != nil {
		return err
	}
	if !ok {
		if sd.upgrade {
			return fmt.Errorf("the source is gone and its directory was recorded without a generation (a revision 5 record), so the directory %s cannot be told from one created again with the same inode; the post-action stays pending (remove the transfer once its outcome is checked)", sd.path)
		}
		return fmt.Errorf("the source is gone and its directory's identity was not recorded (an older record), so the post-action cannot be confirmed durable; it stays pending (remove the transfer once its outcome is checked)")
	}
	if err := e.mutate(t, func() { t.SrcDirID = sd.id }); err != nil {
		return err
	}
	_, sd.gen = splitDirGen(sd.id)
	sd.upgrade = false
	return nil
}

// baseDirID is the device and inode part of a directory identity.
func baseDirID(id string) string {
	b, _ := splitDirGen(id)
	return b
}

// splitDirGen splits a directory identity ("dev:ino" or "dev:ino:generation") into device and inode, and
// whether it has a generation.
func splitDirGen(id string) (base string, gen bool) {
	if i := strings.Index(id, ":"); i >= 0 {
		if j := strings.Index(id[i+1:], ":"); j >= 0 {
			return id[:i+1+j], true
		}
	}
	return id, false
}

// confirmRemote is checked immediately before the source, possibly the only local copy, is deleted. The
// upload must have a recorded deadline and a planned deadline of known provenance (PlanKnown), neither passed,
// and the backend must report the same object ID, complete, of the uploaded size, with the verified checksum
// where it reports one, and with an expiry. The deadlines are checked again once the backend has answered,
// since the call can outlast any of them. Anything else, including failing to ask or a missing value, refuses
// the deletion and keeps the source.
func (e *Engine) confirmRemote(ctx context.Context, t *Transfer, verifySource func() error) error {
	e.mu.Lock()
	id, size, sum, recorded, planned, known := t.ObjectID, t.Size, t.Checksum, t.ExpiresAt, t.PlannedExpiresAt, t.PlanKnown
	e.mu.Unlock()
	expired := func(at time.Time) error {
		return fmt.Errorf("the uploaded object expired at %s; the source is kept", at.UTC().Format(time.RFC3339))
	}
	if recorded.IsZero() {
		return errors.New("the upload has no recorded expiry; the source is kept")
	}
	if planned.IsZero() || !known {
		return errors.New("the upload's planned expiry is not established by the journal (written before revision 8, and its creation record was compacted away); the source is kept (remove the transfer once its outcome is checked)")
	}
	if !time.Now().Before(planned) {
		return expired(planned)
	}
	if !time.Now().Before(recorded) {
		return expired(recorded)
	}
	var o *backend.Object
	err := retry.Do(ctx, e.cfg.Retry, func(int) error {
		var err error
		o, err = e.cfg.Backend.Stat(ctx, id)
		return classify(err)
	})
	if err != nil {
		return fmt.Errorf("could not confirm the uploaded object is available; the source is kept: %w", err)
	}
	switch {
	case o == nil || o.ID != id:
		return errors.New("the backend confirmed a different object than the one uploaded; the source is kept")
	case o.State != "complete":
		return fmt.Errorf("the uploaded object is %q, not complete; the source is kept", o.State)
	case o.Size != size:
		return fmt.Errorf("the uploaded object has size %d, not %d; the source is kept", o.Size, size)
	case o.Checksum != "" && o.Checksum != sum:
		return errors.New("the uploaded object's checksum differs from the verified upload; the source is kept")
	case o.ExpiresAt.IsZero():
		return errors.New("the backend reported no expiry for the uploaded object; the source is kept")
	}
	checkExpiry := func() error {
		now := time.Now()
		for _, deadline := range []time.Time{o.ExpiresAt, recorded, planned} {
			if !now.Before(deadline) {
				return expired(deadline)
			}
		}
		return nil
	}
	if err := checkExpiry(); err != nil {
		return err
	}
	if err := verifySource(); err != nil {
		return err
	}
	return checkExpiry()
}

// syncMoveDirs makes a post-action move durable: the destination directory, each ancestor of it up to the
// deepest directory that also contains the source (this covers the parent of every directory MkdirAll may
// have created for the move), and the source's directory through syncSrc (the held, identity-checked
// handle). It depends only on the two paths, so a retry after the rename already happened re-establishes the
// same barrier. A destination-side directory is synced by path (see README: failure semantics).
func syncMoveDirs(src, destDir string, syncSrc func() error) error {
	srcDir := filepath.Clean(filepath.Dir(src))
	for d := filepath.Clean(destDir); ; {
		if d == srcDir {
			break // the source's directory: synced through syncSrc below
		}
		if err := syncDirPath(d); err != nil {
			return err
		}
		if within(srcDir, d) {
			break
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return syncSrc()
}

// within reports whether p is dir or inside it.
func within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// syncDirPath makes the entries of dir durable. A directory that no longer exists has nothing to make
// durable. Windows cannot fsync a directory handle; NTFS journals the metadata change.
func syncDirPath(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("sync directory %s: %w", dir, err)
	}
	defer d.Close()
	if err := syncFile(d); err != nil {
		return fmt.Errorf("sync directory %s: %w", dir, err)
	}
	return nil
}

// runParts executes fn for each missing part with bounded concurrency; the first error cancels the rest.
func (e *Engine) runParts(ctx context.Context, t *Transfer, fn func(context.Context, int) error) error {
	var missing []int
	e.mu.Lock()
	for n := 1; n <= t.PartsTotal; n++ {
		if _, ok := t.parts[n]; !ok {
			missing = append(missing, n)
		}
	}
	e.mu.Unlock()
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var once sync.Once
	var first error
	fail := func(err error) { once.Do(func() { first = err; cancel() }) }
	for _, n := range missing {
		if err := e.workers.acquire(cctx, 1); err != nil {
			break
		}
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			defer e.workers.release(1)
			defer func() {
				if p := recover(); p != nil {
					e.auditEv("transfer.panic", "engine", t.ID, "error", fmt.Sprint(p))
					fail(fmt.Errorf("internal error in part %d: %v", n, p))
				}
			}()
			if err := fn(cctx, n); err != nil {
				fail(fmt.Errorf("part %d: %w", n, err))
			}
		}(n)
	}
	wg.Wait()
	if first != nil {
		return first
	}
	return ctx.Err()
}

func (e *Engine) uploadPart(ctx context.Context, f *os.File, t *Transfer, n int) error {
	off := int64(n-1) * t.ChunkSize
	size := partLen(t, n)
	buffered := t.ChunkSize <= e.cfg.BufferChunkMax && t.ChunkSize <= e.cfg.MemoryBudget
	var sha string
	err := retry.Do(ctx, e.cfg.Retry, func(attempt int) error {
		if attempt > 0 {
			e.retries.Add(1)
		}
		actx, last, stop := e.watchStall(ctx)
		defer stop()
		var body io.Reader
		if buffered {
			if err := e.mem.acquire(actx, size); err != nil {
				return err
			}
			defer e.mem.release(size)
			// Allocate exactly the bytes reserved. Only reuse full chunks:
			// partial tails can have arbitrarily many distinct lengths.
			var buf []byte
			if size == t.ChunkSize {
				buf = bufs.get(size)
				defer bufs.put(buf, e.cfg.MemoryBudget)
			} else {
				buf = make([]byte, size)
			}
			if _, err := f.ReadAt(buf, off); err != nil && !(err == io.EOF && size == 0) {
				return retry.Permanent(fmt.Errorf("source file changed or unreadable: %w", err))
			}
			h := sha256.Sum256(buf)
			sha = hex.EncodeToString(h[:])
			body = bytes.NewReader(buf)
		} else {
			var err error
			sha, err = sourceDigest(f, off, size)
			if err != nil {
				return retry.Permanent(err)
			}
			body = io.NewSectionReader(f, off, size)
		}
		body = stallReader{e.upLim.Reader(actx, body), last}
		err := e.cfg.Backend.PutPart(actx, t.ObjectID, n, sha, size, body)
		if err != nil && actx.Err() != nil && ctx.Err() == nil {
			err = fmt.Errorf("transfer stalled for %v: %w", e.cfg.StallTimeout, err) // retryable
		}
		return classify(err)
	})
	if err != nil {
		return err
	}
	if err := e.setProgress(t, n, sha, size); err != nil {
		return retry.Permanent(err)
	}
	e.bytesUp.Add(size)
	return nil
}
