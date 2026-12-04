//go:build !linux

package engine

import "os"

// openEntry opens name inside dir. Without syscall.Openat (Linux only in the standard library) this uses
// os.Root, which follows a symlink at the name as long as it stays inside the root; openPartial's
// lstat-before and identity-after checks refuse such an entry, but the open itself is not no-follow.
func openEntry(dir *os.Root, name string, flag int, perm os.FileMode) (*os.File, error) {
	return dir.OpenFile(name, flag, perm)
}
