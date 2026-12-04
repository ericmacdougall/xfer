//go:build unix

package engine

import (
	"fmt"
	"os"
	"syscall"
)

// linkCount reports the number of hard links; known is true on Unix.
func linkCount(fi os.FileInfo) (n uint64, known bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink), true
	}
	return 0, false
}

// fileIdentity names the file behind fi by device, inode number, size and modification time (ns); known is
// true on Unix. Inode numbers are reused as soon as a file is deleted, so size and mtime are included to tell
// a later file on the same inode from the one that was recorded.
func fileIdentity(fi os.FileInfo) (id string, known bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d:%d:%d", uint64(st.Dev), uint64(st.Ino), fi.Size(), fi.ModTime().UnixNano()), true
	}
	return "", false
}

// dirIdentity names the directory behind fi by device and inode number; known is true on Unix. A directory's
// size and mtime change with its entries, so unlike fileIdentity they are not part of it.
func dirIdentity(fi os.FileInfo) (id string, known bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", uint64(st.Dev), uint64(st.Ino)), true
	}
	return "", false
}

// dirGeneration tells apart successive directories that get the same device and inode number: it returns
// the directory's birth time (ns) where the filesystem and platform report one, or false. A variable so tests
// can simulate a filesystem without birth times.
var dirGeneration = birthTime

// dirIdentityFile names the open directory f by device and inode number and, where known, its generation
// (gen). A directory removed and created again at the same name can get the same inode number at once (ext4
// does), so device and inode alone do not identify the original after it may have been freed.
func dirIdentityFile(f *os.File) (id string, gen bool, err error) {
	fi, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	id, known := dirIdentity(fi)
	if !known {
		return "", false, nil
	}
	if g, ok := dirGeneration(f); ok {
		return id + ":" + g, true, nil
	}
	return id, false, nil
}
