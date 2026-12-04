//go:build darwin || freebsd || netbsd

package engine

import (
	"fmt"
	"os"
	"syscall"
)

// birthTime reports f's birth time from fstat, if the filesystem records one.
func birthTime(f *os.File) (string, bool) {
	fi, err := f.Stat()
	if err != nil {
		return "", false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || (st.Birthtimespec.Sec == 0 && st.Birthtimespec.Nsec == 0) {
		return "", false
	}
	return fmt.Sprintf("b%d.%09d", st.Birthtimespec.Sec, st.Birthtimespec.Nsec), true
}
