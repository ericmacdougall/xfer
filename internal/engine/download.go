package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"xfer/internal/backend"
	"xfer/internal/retry"
)

// testHook lets tests act at exact points of the download (swaps between observations). Nil in production.
var testHookFn func(point, arg string)

func testHook(point, arg string) {
	if testHookFn != nil {
		testHookFn(point, arg)
	}
}

func (e *Engine) doDownload(ctx context.Context, t *Transfer) error {
	dir, rootPath, err := e.cfg.Guard.Resolve(t.Path)
	if err != nil {
		return retry.Permanent(err)
	}
	// Pin the authorized root now, at policy-check time. Everything below is reached relative to this handle,
	// one component at a time, so a later swap of any directory between the root and the destination cannot
	// redirect the download outside the root.
	pinned, err := pinRoot(rootPath)
	if err != nil {
		return err
	}
	defer pinned.Close()
	name := t.Name
	if _, err := e.cfg.Guard.Check(filepath.Join(dir, name)); err != nil {
		return retry.Permanent(err)
	}
	// The staging name belongs to this transfer alone (derived from its id, never from the destination name),
	// so two transfers to the same destination never write, verify, resume or clean up each other's bytes.
	// User-chosen names cannot end in the staging suffix, so no destination can collide with a staging name.
	partial := stagingName(t.ID)
	var man *backend.Manifest
	if err := retry.Do(ctx, e.cfg.Retry, func(int) error {
		var err error
		man, err = e.cfg.Backend.Manifest(ctx, t.ObjectID)
		return classify(err)
	}); err != nil {
		return err
	}
	if sum, err := backend.TreeHash(man.Parts); err != nil || sum != man.Checksum {
		return errors.New("manifest checksum does not match its parts")
	}
	if t.Checksum != "" && t.Checksum != man.Checksum {
		return errors.New("remote object changed since this download began")
	}
	if err := e.mutate(t, func() {
		t.Size, t.ChunkSize, t.PartsTotal, t.Checksum = man.Size, man.ChunkSize, len(man.Parts), man.Checksum
	}); err != nil {
		return retry.Permanent(err)
	}
	testHook("before-dest-open", t.ID)
	root, err := openUnder(pinned, rootPath, dir)
	if err != nil {
		return err
	}
	defer root.Close()
	e.mu.Lock()
	staged := t.StagedID
	e.mu.Unlock()
	if done, err := finishPublished(root, partial, name, staged, man); err != nil {
		return err
	} else if done {
		return syncDestDir(root)
	}
	f, err := openPartial(root, partial)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	e.mu.Lock()
	reset := len(t.parts) > 0 && st.Size() != man.Size
	journalled := make(map[int]string, len(t.parts))
	for n, sha := range t.parts {
		journalled[n] = sha
	}
	e.mu.Unlock()
	if !reset && len(journalled) > 0 {
		// Resuming: re-read and re-hash every chunk the journal says is done before skipping it. The partial
		// file may have been damaged or edited while the daemon was down.
		reset = !partsStillValid(f, man, journalled)
	}
	if reset { // the partial file is gone or wrong: durable part records no longer describe real data
		if err := e.appendRec(rec{T: "reset", ID: t.ID}, func() {
			t.parts, t.PartsDone, t.BytesDone = map[int]string{}, 0, 0
		}); err != nil {
			return retry.Permanent(err)
		}
	}
	if st.Size() != man.Size {
		if err := f.Truncate(man.Size); err != nil {
			return err
		}
	}
	if err := e.runParts(ctx, t, func(ctx context.Context, n int) error { return e.downloadPart(ctx, f, t, man, n) }); err != nil {
		return err
	}
	if err := syncFile(f); err != nil {
		return err
	}
	// Record which file is about to be published before publishing it, so that a replay after a lost
	// completed record can recognise its own verified output (and nothing else) at the final name.
	if fi, err := f.Stat(); err != nil {
		return err
	} else if id, known := fileIdentity(fi); known {
		if err := e.mutate(t, func() { t.StagedID = id }); err != nil {
			return retry.Permanent(err)
		}
	}
	testHook("before-publish", dir)
	if err := publish(root, f, partial, name, t.Overwrite); err != nil {
		return err
	}
	return syncDestDir(root)
}

// syncDestDir makes the rename durable. Windows cannot fsync a directory handle; NTFS journals the rename.
func syncDestDir(root *os.Root) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	if err := syncFile(d); err != nil {
		return fmt.Errorf("sync destination directory: %w", err)
	}
	return nil
}

// pinRoot opens an allowed root and checks the handle is the directory now named by that (already
// symlink-resolved) path. What remains trusted is the root path itself between the policy check and this
// open: its ancestors must not be writable by anyone the policy is meant to contain.
func pinRoot(rootPath string) (*os.Root, error) {
	r, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, err
	}
	hs, err1 := r.Stat(".")
	ls, err2 := os.Lstat(rootPath)
	if err1 != nil || err2 != nil || !ls.IsDir() || !os.SameFile(hs, ls) {
		r.Close()
		return nil, retry.Permanent(fmt.Errorf("allowed root %q changed while opening it", rootPath))
	}
	return r, nil
}

// openUnder opens dir, a guard-resolved (symlink-free) path inside rootPath, relative to the pinned root one
// component at a time. Every component must be a real directory (never a symlink, not even one inside the
// root), and every opened handle must be the directory its entry named when it was checked.
func openUnder(pinned *os.Root, rootPath, dir string) (*os.Root, error) {
	rel, err := filepath.Rel(rootPath, dir)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, retry.Permanent(fmt.Errorf("destination %q is not inside its allowed root", dir))
	}
	cur, err := pinned.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	if rel == "." {
		return cur, nil
	}
	for _, c := range strings.Split(rel, string(filepath.Separator)) {
		li, err := cur.Lstat(c)
		if err != nil {
			cur.Close()
			return nil, err
		}
		if !li.IsDir() { // a symlink has ModeSymlink, not ModeDir
			cur.Close()
			return nil, retry.Permanent(fmt.Errorf("destination path component %q is not a plain directory (%v)", c, li.Mode().Type()))
		}
		next, err := cur.OpenRoot(c)
		cur.Close()
		if err != nil {
			return nil, err
		}
		if hs, err := next.Stat("."); err != nil || !os.SameFile(hs, li) {
			next.Close()
			return nil, retry.Permanent(fmt.Errorf("destination path component %q changed while opening it", c))
		}
		cur = next
	}
	return cur, nil
}

// openPartial opens (creating exclusively if absent) the partial file inside root and refuses anything
// that is not our own plain regular file: symlinks, devices, FIFOs, directories, and (where the platform
// reports link counts) hard links whose other names could lie outside the root. The open itself does not
// follow a symlink at the name (Unix), and the opened descriptor is checked against the directory entry so
// a swap between lstat and open is detected.
func openPartial(root *os.Root, name string) (*os.File, error) {
	refuse := func(why string) error {
		return retry.Permanent(fmt.Errorf("refusing partial download file %q: %s", name, why))
	}
	var f *os.File
	li, err := root.Lstat(name)
	switch {
	case errors.Is(err, os.ErrNotExist):
		f, err = openEntry(root, name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	case err != nil:
		return nil, err
	case li.Mode()&os.ModeSymlink != 0:
		return nil, refuse("it is a symbolic link")
	case !li.Mode().IsRegular():
		return nil, refuse("it is not a regular file")
	default:
		f, err = openEntry(root, name, os.O_RDWR, 0)
	}
	if err != nil {
		return nil, retry.Permanent(fmt.Errorf("open partial download file %q: %w", name, err))
	}
	testHook("after-partial-open", name)
	fi, err1 := f.Stat()
	li, err2 := root.Lstat(name)
	var why string
	switch {
	case err1 != nil || err2 != nil:
		why = "cannot verify the opened file"
	case !fi.Mode().IsRegular() || !li.Mode().IsRegular():
		why = "it is not a regular file"
	case !os.SameFile(fi, li):
		why = "it was replaced while being opened"
	default:
		if n, known := linkCount(fi); known && n > 1 {
			why = "it has other hard links"
		}
	}
	if why != "" {
		f.Close()
		return nil, refuse(why)
	}
	return f, nil
}

// stagingName is the per-transfer staging file name inside the destination directory.
func stagingName(id string) string { return "." + id + ".xfer-part" }

var errAppeared = errors.New("destination file appeared during download; not overwriting")

// publish gives the verified file (descriptor f, staged as partial) its final name.
//
// Immediately before publishing, the staging entry must still be the inode that was written, synced and
// verified; immediately after, the final name must be that inode, otherwise the transfer is not completed.
// Without overwrite the final name is created with link(2) (atomic: fails if the name exists, never
// replaces anything), then the staging name is removed. Where hard links are not supported, it falls back to
// lstat-then-rename, which can replace a file created in between; with overwrite it is a rename.
func publish(root *os.Root, f *os.File, partial, name string, overwrite bool) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	same := func(entry string) error {
		li, err := root.Lstat(entry)
		if err != nil {
			return retry.Permanent(fmt.Errorf("publish: cannot check %q: %w", entry, err))
		}
		if !li.Mode().IsRegular() || !os.SameFile(fi, li) {
			return retry.Permanent(fmt.Errorf("publish: %q is no longer the file that was written and verified", entry))
		}
		return nil
	}
	if err := same(partial); err != nil {
		return err
	}
	if overwrite {
		if err := root.Rename(partial, name); err != nil {
			return err
		}
		return same(name)
	}
	err = root.Link(partial, name)
	switch {
	case err == nil:
		testHook("after-link", name)
		if err := same(name); err != nil {
			return err
		}
		if err := root.Remove(partial); err != nil {
			return fmt.Errorf("publish: remove staging name: %w", err)
		}
		return nil
	case errors.Is(err, fs.ErrExist):
		return retry.Permanent(errAppeared)
	}
	// No hard links on this filesystem: the strongest remaining stdlib option is check-then-rename.
	if _, err := root.Lstat(name); err == nil {
		return retry.Permanent(errAppeared)
	}
	if err := same(partial); err != nil {
		return err
	}
	if err := root.Rename(partial, name); err != nil {
		return err
	}
	return same(name)
}

// finishPublished recognises a publish this transfer already made: the final name is the staging file whose
// identity was recorded before publishing (staged), and it re-hashes to the object. The staging name is then
// removed if it is still a second name for that file. Anything else at the final name is not ours: the normal
// path runs and, without overwrite, refuses it. With no recorded identity (journals written before it was
// recorded, or platforms without file ids) only the narrower interrupted-link case below is recognised.
func finishPublished(root *os.Root, partial, name, staged string, man *backend.Manifest) (bool, error) {
	if staged == "" {
		return finishInterruptedPublish(root, partial, name, man)
	}
	ni, err := root.Lstat(name)
	if err != nil || !ni.Mode().IsRegular() {
		return false, nil
	}
	if id, known := fileIdentity(ni); !known || id != staged {
		return false, nil
	}
	f, err := openEntry(root, name, os.O_RDONLY, 0)
	if err != nil {
		return false, retry.Permanent(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(fi, ni) {
		return false, retry.Permanent(fmt.Errorf("destination %q changed while checking a previous publish", name))
	}
	if err := verifyFile(f, man); err != nil {
		return false, retry.Permanent(fmt.Errorf("destination %q is this download's published file but no longer matches the object: %w", name, err))
	}
	if li, err := root.Lstat(name); err != nil || !os.SameFile(fi, li) {
		return false, retry.Permanent(fmt.Errorf("destination %q changed while checking a previous publish", name))
	}
	if pi, err := root.Lstat(partial); err == nil && os.SameFile(pi, fi) {
		if err := root.Remove(partial); err != nil {
			return false, err
		}
	}
	return true, nil
}

// finishInterruptedPublish completes a publish that stopped between link(2) and removing the staging name
// (both names are then one inode). It only accepts the file after re-hashing all of it against the manifest.
func finishInterruptedPublish(root *os.Root, partial, name string, man *backend.Manifest) (bool, error) {
	pi, err := root.Lstat(partial)
	if err != nil {
		return false, nil
	}
	ni, err := root.Lstat(name)
	if err != nil || !pi.Mode().IsRegular() || !ni.Mode().IsRegular() || !os.SameFile(pi, ni) {
		return false, nil
	}
	f, err := openEntry(root, name, os.O_RDONLY, 0)
	if err != nil {
		return false, retry.Permanent(err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !os.SameFile(fi, ni) {
		return false, retry.Permanent(fmt.Errorf("destination %q changed while checking an interrupted publish", name))
	}
	if err := verifyFile(f, man); err != nil {
		return false, retry.Permanent(fmt.Errorf("destination %q is linked to the partial download but does not match the object: %w", name, err))
	}
	if li, err := root.Lstat(name); err != nil || !os.SameFile(li, ni) {
		return false, retry.Permanent(fmt.Errorf("destination %q changed while checking an interrupted publish", name))
	}
	if err := root.Remove(partial); err != nil {
		return false, err
	}
	return true, nil
}

// partsStillValid re-hashes the journalled chunks of the partial file against the manifest.
func partsStillValid(f *os.File, man *backend.Manifest, parts map[int]string) bool {
	for n, sha := range parts {
		if n < 1 || n > len(man.Parts) || sha != man.Parts[n-1] {
			return false
		}
		off := int64(n-1) * man.ChunkSize
		got, err := hashRange(f, off, min(man.ChunkSize, man.Size-off))
		if err != nil || got != sha {
			return false
		}
	}
	return true
}

// hashRange returns the SHA-256 (hex) of size bytes of f at off.
func hashRange(f *os.File, off, size int64) (string, error) {
	h := sha256.New()
	buf := small.Get().([]byte)
	defer small.Put(buf)
	n, err := io.CopyBuffer(h, io.NewSectionReader(f, off, size), buf)
	if err != nil {
		return "", err
	}
	if n != size {
		return "", fmt.Errorf("short read: %d of %d bytes", n, size)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verifyFile re-reads all of f and checks it against the manifest's size and every chunk digest.
func verifyFile(f *os.File, man *backend.Manifest) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != man.Size {
		return fmt.Errorf("size %d, want %d", st.Size(), man.Size)
	}
	for i, want := range man.Parts {
		off := int64(i) * man.ChunkSize
		got, err := hashRange(f, off, min(man.ChunkSize, man.Size-off))
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("chunk %d does not match", i+1)
		}
	}
	return nil
}

func (e *Engine) downloadPart(ctx context.Context, f *os.File, t *Transfer, man *backend.Manifest, n int) error {
	off := int64(n-1) * man.ChunkSize
	size := partLen(t, n)
	want := man.Parts[n-1]
	err := retry.Do(ctx, e.cfg.Retry, func(attempt int) error {
		if attempt > 0 {
			e.retries.Add(1)
		}
		if size == 0 {
			return nil
		}
		actx, last, stop := e.watchStall(ctx)
		defer stop()
		rc, err := e.cfg.Backend.GetRange(actx, t.ObjectID, off, size)
		if err != nil {
			return classify(err)
		}
		defer rc.Close()
		h := sha256.New()
		buf := small.Get().([]byte)
		defer small.Put(buf)
		src := stallReader{e.downLim.Reader(actx, rc), last}
		var done int64
		for done < size {
			k, rerr := src.Read(buf[:min(int64(len(buf)), size-done)])
			if k > 0 {
				if _, werr := f.WriteAt(buf[:k], off+done); werr != nil {
					return retry.Permanent(werr)
				}
				h.Write(buf[:k])
				done += int64(k)
			}
			if rerr != nil {
				if rerr == io.EOF && done == size {
					break
				}
				if rerr == io.EOF {
					return fmt.Errorf("short read: %d of %d bytes", done, size)
				}
				return classify(rerr)
			}
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != want {
			return fmt.Errorf("chunk %d checksum mismatch (got %.12s want %.12s)", n, got, want)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := syncFile(f); err != nil { // data must be durable before the part is journalled as done
		return err
	}
	if err := e.setProgress(t, n, want, size); err != nil {
		return retry.Permanent(err)
	}
	e.bytesDown.Add(size)
	return nil
}
