//go:build linux

package engine

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// statxTrap is the statx(2) system call number for the architectures where it is known here (the syscall
// package does not define it for most of them); elsewhere birthTime reports no birth time.
var statxTrap = map[string]uintptr{"amd64": 332, "386": 383, "arm": 397, "arm64": 291, "riscv64": 291, "loong64": 291}[runtime.GOARCH]

// statxBuf is struct statx up to the birth time; the kernel writes at most 256 bytes.
type statxBuf struct {
	Mask     uint32
	_        [76]byte
	BtimeSec int64
	BtimeNs  uint32
	_        [164]byte
}

const (
	statxBtime  = 0x800  // STATX_BTIME
	atEmptyPath = 0x1000 // AT_EMPTY_PATH
)

// birthTime reports f's birth time through statx(2), if the filesystem records one (ext4 with 256-byte
// inodes, XFS v5, Btrfs and others do; some report none).
func birthTime(f *os.File) (string, bool) {
	if statxTrap == 0 {
		return "", false
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return "", false
	}
	var st statxBuf
	var errno syscall.Errno
	empty := [1]byte{}
	if err := rc.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(statxTrap, fd, uintptr(unsafe.Pointer(&empty[0])), atEmptyPath, statxBtime, uintptr(unsafe.Pointer(&st)), 0)
	}); err != nil || errno != 0 {
		return "", false
	}
	if st.Mask&statxBtime == 0 || (st.BtimeSec == 0 && st.BtimeNs == 0) {
		return "", false
	}
	return fmt.Sprintf("b%d.%09d", st.BtimeSec, st.BtimeNs), true
}
