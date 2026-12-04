//go:build !unix

package journal

import "os"

// On non-unix targets we rely on the OS sharing mode of the open file; a second
// writer is documented as unsupported.
func lockFile(f *os.File) (func(), error) { return func() {}, nil }
