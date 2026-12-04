//go:build linux

package engine

import (
	"os"
	"syscall"
)

// oNoFollow makes openEntry refuse a symlink at the final name. os.Root.OpenFile does not honour
// O_NOFOLLOW (it resolves in-root symlinks itself; measured locally on go1.27.3), so openEntry
// calls openat(2) directly on the verified directory handle. The standard library only exposes
// syscall.Openat on Linux.
const oNoFollow = syscall.O_NOFOLLOW

// openEntry opens the single-component name inside dir without following a symlink at that name.
func openEntry(dir *os.Root, name string, flag int, perm os.FileMode) (*os.File, error) {
	d, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer d.Close()
	fd, err := syscall.Openat(int(d.Fd()), name, flag|oNoFollow|syscall.O_CLOEXEC, uint32(perm.Perm()))
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), name), nil
}
