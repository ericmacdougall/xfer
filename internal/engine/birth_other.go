//go:build unix && !linux && !darwin && !freebsd && !netbsd

package engine

import "os"

// birthTime is not read on this platform, so directory identities here have no generation.
func birthTime(*os.File) (string, bool) { return "", false }
