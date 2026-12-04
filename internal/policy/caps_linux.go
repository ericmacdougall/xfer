//go:build linux

package policy

import (
	"os"
	"strconv"
	"strings"
)

// HasCapDACReadSearch reports whether CAP_DAC_READ_SEARCH (bit 2) is in this process's effective capability set.
func HasCapDACReadSearch() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "CapEff:") {
			v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(l, "CapEff:")), 16, 64)
			return err == nil && v&(1<<2) != 0
		}
	}
	return false
}
