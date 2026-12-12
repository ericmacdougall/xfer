package journal

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32     = syscall.NewLazyDLL("kernel32.dll")
	lockFileEx   = kernel32.NewProc("LockFileEx")
	unlockFileEx = kernel32.NewProc("UnlockFileEx")
)

// Lock the first byte as an exclusive writer token, even for an empty file.
// Both the live journal and any compaction replacement take this same lock
// before use. A failed rename keeps the original handle and its lock intact.
func lockFile(f *os.File) (func(), error) {
	const (
		failImmediately = 1
		exclusiveLock   = 2
	)
	conn, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	var lockErr error
	err = conn.Control(func(handle uintptr) {
		var offset syscall.Overlapped
		ok, _, callErr := lockFileEx.Call(handle, failImmediately|exclusiveLock, 0, 1, 0, uintptr(unsafe.Pointer(&offset)))
		if ok == 0 {
			lockErr = callErr
		}
	})
	if err != nil {
		return nil, err
	}
	if lockErr != nil {
		return nil, lockErr
	}
	return func() {
		// Close also releases a Windows lock. Control prevents a late
		// cleanup from operating on a reused handle after Close.
		_ = conn.Control(func(handle uintptr) {
			var offset syscall.Overlapped
			unlockFileEx.Call(handle, 0, 1, 0, uintptr(unsafe.Pointer(&offset)))
		})
	}, nil
}
