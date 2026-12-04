//go:build unix

package policy

import (
	"os"
	"syscall"
)

func ownerOK(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(s.Uid) == 0 || int(s.Uid) == os.Geteuid()
}
