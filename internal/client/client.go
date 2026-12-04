// Package client is the small HTTP client the CLI and the MCP bridge use to talk to xferd.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Client struct {
	hc    *http.Client
	base  string
	token string
}

type APIError struct {
	Status  int
	Code    string
	Message string
	Raw     map[string]any
}

func (e *APIError) Error() string { return fmt.Sprintf("%s (%d): %s", e.Code, e.Status, e.Message) }

type Opts struct {
	Server   string // unix:///path or tcp://host:port or https://host:port
	Token    string
	CertFile string
	KeyFile  string
	CAFile   string
}

func New(o Opts) (*Client, error) {
	u, err := url.Parse(o.Server)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{}
	base := ""
	switch u.Scheme {
	case "unix":
		path := u.Path
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", path)
		}
		base = "http://xferd"
	case "tcp", "http":
		base = "http://" + u.Host
	case "https":
		base = "https://" + u.Host
		tc := &tls.Config{MinVersion: tls.VersionTLS13}
		if o.CertFile != "" {
			c, err := tls.LoadX509KeyPair(o.CertFile, o.KeyFile)
			if err != nil {
				return nil, err
			}
			tc.Certificates = []tls.Certificate{c}
		}
		if o.CAFile != "" {
			b, err := os.ReadFile(o.CAFile)
			if err != nil {
				return nil, err
			}
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(b)
			tc.RootCAs = pool
		}
		tr.TLSClientConfig = tc
	default:
		return nil, fmt.Errorf("unsupported server scheme %q", u.Scheme)
	}
	return &Client{hc: &http.Client{Transport: tr, Timeout: 5 * time.Minute}, base: base, token: strings.TrimSpace(o.Token)}, nil
}

// Do sends a JSON request and decodes a JSON response into out (may be nil). Non-2xx responses become *APIError.
func (c *Client) Do(method, path string, in, out any) (int, error) {
	var rd io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return 0, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode >= 400 {
		ae := &APIError{Status: resp.StatusCode, Code: "error", Message: strings.TrimSpace(string(b))}
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			ae.Raw = m
			if s, ok := m["code"].(string); ok {
				ae.Code = s
			}
			if s, ok := m["message"].(string); ok {
				ae.Message = s
			}
		}
		return resp.StatusCode, ae
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}
