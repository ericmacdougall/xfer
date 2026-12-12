//go:build !unix

package engine

import "os"

func openPostSource(root *os.Root, name string) (*os.File, error) {
	return openEntry(root, name, os.O_RDONLY, 0)
}
