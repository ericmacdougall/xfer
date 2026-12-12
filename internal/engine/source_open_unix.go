//go:build unix

package engine

import (
	"os"
	"syscall"
)

func openPostSource(root *os.Root, name string) (*os.File, error) {
	// A writer can swap in a FIFO after lstat. Its open must not wait for a peer.
	return openEntry(root, name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
