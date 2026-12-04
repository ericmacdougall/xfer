//go:build !linux

package api

import "net"

// Peer credentials are only implemented for Linux (SO_PEERCRED). Elsewhere the socket permissions and
// bearer tokens are the access control, and an AllowedUIDs list fails closed (no connection is accepted).
const peerCredSupported = false

func peerOf(c net.Conn) (Peer, bool) { return Peer{}, false }
