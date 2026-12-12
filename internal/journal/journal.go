// Package journal is a small append-only, CRC-protected, fsync'd record log.
// A torn tail from a crash is detected on open and truncated; any other damage,
// or a read error, fails the open instead of discarding records. It has no dependencies and works on every OS we target.
package journal

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// MaxRecord bounds a single record so a corrupt length cannot cause a huge allocation.
const MaxRecord = 1 << 20

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// fsync makes file contents durable; a variable so tests can inject failures.
var fsync = (*os.File).Sync

// openReader supplies the reader replay uses; a variable so tests can inject read errors.
var openReader = func(f *os.File) io.Reader { return f }

// ErrCorrupt reports a journal whose damage is not a torn tail: it is left untouched for inspection.
var ErrCorrupt = errors.New("journal is corrupt before its end")

// testHookBeforeOpenLock, when set by a test, runs in Open between opening the file and locking it.
var testHookBeforeOpenLock func()

type Journal struct {
	mu   sync.Mutex
	path string
	f    *os.File
	lock func()
	size int64
	// broken is set when a failed append could not be rolled back durably: the file may hold a record that
	// was reported as failed, so no further record is acknowledged until the journal is reopened (Open
	// re-validates and repairs it).
	broken error
	// syncDirs lists directories whose entries must be durable before any append is acknowledged: after every
	// Open, the journal's directory and all of its ancestors (a previous instance may have created any of them,
	// or renamed a compacted journal into place, without a successful directory sync), and the journal's
	// directory again after a compaction whose sync failed. Appends are refused until every one has synced.
	syncDirs []string
}

// Open replays the journal at path (creating it 0600 if absent) and returns the
// valid records. A torn tail (see replay) is discarded and the file truncated to
// the last good offset. A read error, or damage that is not a torn tail, fails
// the open and leaves the file unchanged.
func Open(path string) (*Journal, [][]byte, error) {
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, nil, err
	}
	// Every Open re-establishes the barrier for the journal's directory and for every ancestor up to the root.
	// A previous instance may have created any of these directories (or renamed a compacted journal into
	// place) and exited before its directory sync succeeded; nothing on disk says which, so the obligation is
	// not inferred from what exists now. Appends are refused until each of them has synced.
	syncDirs := []string{dir}
	for d := dir; ; {
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		syncDirs = append(syncDirs, parent)
		d = parent
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	f, unlock, err := openLocked(path)
	if err != nil {
		return nil, nil, err
	}
	recs, good, err := replay(f)
	if err != nil {
		unlock()
		f.Close()
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		unlock()
		f.Close()
		return nil, nil, err
	}
	if st.Size() != good {
		if err := f.Truncate(good); err != nil {
			unlock()
			f.Close()
			return nil, nil, err
		}
		if err := fsync(f); err != nil {
			unlock()
			f.Close()
			return nil, nil, fmt.Errorf("journal: sync after repairing torn tail: %w", err)
		}
	}
	if _, err := f.Seek(good, io.SeekStart); err != nil {
		unlock()
		f.Close()
		return nil, nil, err
	}
	return &Journal{path: path, f: f, lock: unlock, size: good, syncDirs: syncDirs}, recs, nil
}

// openLocked opens and locks the file that path names. The lock is taken on a descriptor, and a compaction
// may rename a replacement over path between the open and the lock, then release the old file's lock: the
// descriptor would then be locked but unlinked, and appends to it would be lost. So after locking, the
// descriptor must still be the file at path; otherwise it is released and the open is retried.
func openLocked(path string) (*os.File, func(), error) {
	// Open relative to the directory so Windows handles permit replacement
	// while the old and new journals are both locked.
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, nil, err
	}
	defer dir.Close()
	const attempts = 8
	for i := 0; i < attempts; i++ {
		f, err := dir.OpenFile(filepath.Base(path), os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, nil, err
		}
		if testHookBeforeOpenLock != nil {
			testHookBeforeOpenLock()
		}
		unlock, err := lockFile(f)
		if err != nil {
			f.Close()
			return nil, nil, fmt.Errorf("journal %s is in use by another process: %w", path, err)
		}
		held, herr := f.Stat()
		named, nerr := os.Stat(path)
		if herr == nil && nerr == nil && os.SameFile(held, named) {
			return f, unlock, nil
		}
		unlock()
		f.Close()
		if herr != nil {
			return nil, nil, herr
		}
		if nerr != nil && !errors.Is(nerr, os.ErrNotExist) {
			return nil, nil, nerr
		}
	}
	return nil, nil, fmt.Errorf("journal %s: replaced while opening it %d times; another process is compacting it", path, attempts)
}

// replay reads the records from the start of f. It stops at a torn tail: the end of the file cuts a record
// header short, or the first invalid record's declared extent reaches the end of the file and no valid record
// starts after it (tornTail). One append writes one record and is synced before the next, so a crash can leave
// only a prefix of the last append (its size possibly extended before its data reached the disk), and that is
// the only damage replay repairs. Any read error fails the replay, so a transient storage error is never
// mistaken for a torn tail. A declared length above MaxRecord, an invalid record followed by more data than it
// declares, and an invalid record followed by a valid one are reported as ErrCorrupt.
func replay(f *os.File) ([][]byte, int64, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := st.Size()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, 0, err
	}
	r := bufio.NewReaderSize(openReader(f), 1<<16)
	var recs [][]byte
	var good int64
	var hdr [8]byte
	for good < size {
		if size-good < int64(len(hdr)) {
			break // torn tail: the header itself is cut off by the end of the file
		}
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, 0, fmt.Errorf("journal: read at offset %d: %w", good, err)
		}
		n := binary.BigEndian.Uint32(hdr[:4])
		sum := binary.BigEndian.Uint32(hdr[4:])
		// A length the writer can never produce is damage, not a torn append, wherever its extent ends.
		if n > MaxRecord {
			return nil, 0, fmt.Errorf("%w: record at offset %d declares %d bytes, more than the writer's maximum %d", ErrCorrupt, good, n, MaxRecord)
		}
		end := good + 8 + int64(n)
		if end > size {
			// Possibly a torn tail: the record extends past the end of the file.
			if err := tornTail(f, good, size); err != nil {
				return nil, 0, err
			}
			break
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, 0, fmt.Errorf("journal: read at offset %d: %w", good+8, err)
		}
		if crc32.Checksum(buf, crcTable) != sum {
			if end == size {
				// Possibly a torn tail: the last record's length is present but its data did not all reach the disk.
				if err := tornTail(f, good, size); err != nil {
					return nil, 0, err
				}
				break
			}
			return nil, 0, fmt.Errorf("%w: checksum mismatch in the record at offset %d, %d bytes before the end", ErrCorrupt, good, size-end)
		}
		recs = append(recs, buf)
		good = end
	}
	return recs, good, nil
}

// tornTail checks that the bytes from good to the end of the file can be what one interrupted append left.
// The record at good failed (its extent passes the end of the file, or reaches it with a bad checksum), which
// a torn append and a damaged length field both explain. A torn append is the last thing in the file, so a
// complete, checksummed, non-empty record starting anywhere after good shows the length was damaged and that
// acknowledged records follow: that is ErrCorrupt, and the file is left alone. (A length damaged in the last
// record, or with every later record damaged too, still cannot be told from a torn append; see README.)
func tornTail(f *os.File, good, size int64) error {
	rest := make([]byte, size-good)
	if _, err := f.ReadAt(rest, good); err != nil {
		return fmt.Errorf("journal: read at offset %d: %w", good, err)
	}
	if off := laterRecord(rest); off > 0 {
		return fmt.Errorf("%w: the record at offset %d is invalid and a valid record follows at offset %d", ErrCorrupt, good, good+int64(off))
	}
	return nil
}

// laterRecord returns the first offset after 0 at which b holds a complete, non-empty record with a matching
// checksum, or 0. Empty records are skipped: zeros (a size extended before the data arrived) read as empty
// records with a matching checksum.
func laterRecord(b []byte) int {
	for i := 1; i+8 < len(b); i++ {
		n := binary.BigEndian.Uint32(b[i:])
		if n == 0 || n > MaxRecord || int64(n) > int64(len(b)-i-8) {
			continue
		}
		if crc32.Checksum(b[i+8:i+8+int(n)], crcTable) == binary.BigEndian.Uint32(b[i+4:]) {
			return i
		}
	}
	return 0
}

func encode(rec []byte) []byte {
	b := make([]byte, 8+len(rec))
	binary.BigEndian.PutUint32(b[:4], uint32(len(rec)))
	binary.BigEndian.PutUint32(b[4:8], crc32.Checksum(rec, crcTable))
	copy(b[8:], rec)
	return b
}

// Append writes one record and fsyncs before returning: once Append returns the record survives power loss.
func (j *Journal) Append(rec []byte) error {
	if len(rec) > MaxRecord {
		return errors.New("journal: record too large")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken != nil {
		return fmt.Errorf("journal append refused until the journal is reopened: %w", j.broken)
	}
	for len(j.syncDirs) > 0 {
		if err := syncDir(j.syncDirs[0]); err != nil {
			return fmt.Errorf("journal append refused: the journal's directory entry is not durable: %w", err)
		}
		j.syncDirs = j.syncDirs[1:]
	}
	b := encode(rec)
	_, err := j.f.Write(b)
	if err == nil {
		err = fsync(j.f)
	}
	if err != nil {
		// Do not leave a record that was reported as failed (or a torn piece of it) to be replayed later,
		// or to sit in front of the next record. The truncation is synced so it also holds after power
		// loss. If any step of the rollback fails, the file is in an unknown state: stop acknowledging.
		if terr := j.f.Truncate(j.size); terr != nil {
			j.broken = fmt.Errorf("rollback truncate: %w", terr)
			return fmt.Errorf("journal append: %w (rollback failed: %v)", err, terr)
		}
		if _, serr := j.f.Seek(j.size, io.SeekStart); serr != nil {
			j.broken = fmt.Errorf("rollback seek: %w", serr)
			return fmt.Errorf("journal append: %w (rollback seek failed: %v)", err, serr)
		}
		if serr := fsync(j.f); serr != nil {
			j.broken = fmt.Errorf("rollback sync: %w", serr)
			return fmt.Errorf("journal append: %w (rollback not durable: %v)", err, serr)
		}
		return fmt.Errorf("journal append: %w", err)
	}
	j.size += int64(len(b))
	return nil
}

// Size is the current byte length (used to decide when to compact).
func (j *Journal) Size() int64 { j.mu.Lock(); defer j.mu.Unlock(); return j.size }

// Compact atomically replaces the journal with the given snapshot records.
//
// The replacement is locked before it is written and published, so a competing opener can never acquire it.
// Once the rename has happened the replacement is the journal: the instance switches to it unconditionally
// and the old (now unlinked) descriptor is closed, so no later failure can leave appends going to the old file.
func (j *Journal) Compact(snapshot [][]byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken != nil {
		return fmt.Errorf("journal compact refused until the journal is reopened: %w", j.broken)
	}
	// Open refuses a record over MaxRecord, so publishing one would leave a journal that no longer opens.
	// Check every entry before anything is written; the current journal stays in place.
	for i, r := range snapshot {
		if len(r) > MaxRecord {
			return fmt.Errorf("journal compact refused: snapshot entry %d is %d bytes, more than the writer's maximum %d; the journal is unchanged", i, len(r), MaxRecord)
		}
	}
	// Keep both filenames in the same open directory. On Windows, Root.Rename
	// uses replacement semantics that support an open destination on NTFS.
	dir, err := os.OpenRoot(filepath.Dir(j.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	base := filepath.Base(j.path)
	tmp := base + ".compact"
	tf, err := dir.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	unlock, err := lockFile(tf)
	if err != nil {
		tf.Close()
		return fmt.Errorf("journal compact: lock replacement: %w", err)
	}
	abandon := func(err error) error {
		unlock()
		tf.Close()
		dir.Remove(tmp)
		return err
	}
	var total int64
	for _, r := range snapshot {
		b := encode(r)
		if _, err := tf.Write(b); err != nil {
			return abandon(err)
		}
		total += int64(len(b))
	}
	if err := fsync(tf); err != nil {
		return abandon(err)
	}
	if err := dir.Rename(tmp, base); err != nil {
		return abandon(err) // the old file is still the journal, still locked by this instance
	}
	// Published: from here nothing may fail before the switch. tf's offset is already at total.
	j.lock()
	j.f.Close()
	j.f, j.lock, j.size = tf, unlock, total
	// Until the directory entry is durable, power loss can bring back the old journal: still a consistent
	// state, but records appended to the new file would be lost, so appends are refused until it syncs.
	if err := syncDir(filepath.Dir(j.path)); err != nil {
		j.syncDirs = append(j.syncDirs, filepath.Dir(j.path))
		return fmt.Errorf("journal compact: sync directory: %w", err)
	}
	return nil
}

func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil {
		return nil
	}
	err := j.f.Close()
	j.lock()
	j.f = nil
	return err
}

// syncDir makes a rename in dir durable. Windows cannot fsync a directory handle; NTFS journals the rename.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return fsync(d)
}
