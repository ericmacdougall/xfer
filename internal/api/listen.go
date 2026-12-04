package api

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type ListenOpts struct {
	SocketMode  os.FileMode // default 0600; 0660 allowed for a shared group; never world-accessible
	AllowedUIDs []int       // if set, peers with other uids are dropped at accept time (where the OS supports it)
	TLS         *tls.Config // required for non-loopback TCP; must demand client certificates
}

// Peer identifies the process on the other end of a unix socket.
type Peer struct {
	UID, GID, PID int
	Valid         bool
}

type peerConn struct {
	net.Conn
	Peer Peer
}

type unixListener struct {
	net.Listener
	allowed []int
}

func (l *unixListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		p, ok := peerOf(c)
		if len(l.allowed) > 0 {
			if !ok { // cannot verify the peer: fail closed
				c.Close()
				continue
			}
			allowed := false
			for _, u := range l.allowed {
				if u == p.UID {
					allowed = true
				}
			}
			if !allowed {
				c.Close()
				continue
			}
		}
		return &peerConn{Conn: c, Peer: p}, nil
	}
}

// Listen opens the control-plane listener. Safe defaults are enforced, not suggested:
// unix sockets are 0600 inside a private directory, TCP must be loopback unless mutual TLS is configured.
func Listen(spec string, o ListenOpts) (net.Listener, error) {
	u, err := url.Parse(spec)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "unix":
		path := u.Path
		if path == "" || !filepath.IsAbs(path) {
			return nil, errors.New("unix listen address must be an absolute path")
		}
		mode := o.SocketMode
		if mode == 0 {
			mode = 0o600
		}
		if mode&0o007 != 0 {
			return nil, fmt.Errorf("refusing socket mode %o: it must not be accessible to others", mode)
		}
		dir := filepath.Dir(path)
		if st, err := os.Stat(dir); err == nil {
			if st.Mode().Perm()&0o002 != 0 {
				return nil, fmt.Errorf("socket directory %s is world-writable", dir)
			}
		} else if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil, fmt.Errorf("another process is already listening on %s", path)
		}
		os.Remove(path) // stale socket
		ln, err := listenUnixPrivate(path)
		if err != nil {
			return nil, err
		}
		if err := os.Chmod(path, mode); err != nil {
			ln.Close()
			return nil, err
		}
		return &unixListener{Listener: ln, allowed: o.AllowedUIDs}, nil
	case "tcp":
		host, _, err := net.SplitHostPort(u.Host)
		if err != nil {
			return nil, err
		}
		ip := net.ParseIP(host)
		loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
		if !loopback {
			if o.TLS == nil || o.TLS.ClientAuth != tls.RequireAndVerifyClientCert {
				return nil, fmt.Errorf("refusing to listen on non-loopback address %q without mutual TLS (tls cert, key and client_ca)", host)
			}
		}
		ln, err := net.Listen("tcp", u.Host)
		if err != nil {
			return nil, err
		}
		if o.TLS != nil {
			return tls.NewListener(ln, o.TLS), nil
		}
		return ln, nil
	}
	return nil, fmt.Errorf("unsupported listen scheme %q (use unix:// or tcp://)", strings.TrimSuffix(u.Scheme, ":"))
}
