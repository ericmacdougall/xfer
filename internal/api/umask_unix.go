//go:build unix

package api

import (
	"net"
	"syscall"
)

// listenUnixPrivate creates the socket under a restrictive umask so it is never briefly more open than intended.
func listenUnixPrivate(path string) (net.Listener, error) {
	old := syscall.Umask(0o177)
	defer syscall.Umask(old)
	return net.Listen("unix", path)
}
