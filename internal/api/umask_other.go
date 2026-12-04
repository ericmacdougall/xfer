//go:build !unix

package api

import "net"

func listenUnixPrivate(path string) (net.Listener, error) { return net.Listen("unix", path) }
