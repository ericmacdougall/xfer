// Package httpbackend is the client for the multipart-style HTTP protocol served by mockcloud.
package httpbackend

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"xfer/internal/backend"
)

type Client struct {
	base  string
	token string
	hc    *http.Client
}

func New(base, token string) *Client {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
		WriteBufferSize:       256 << 10,
		ReadBufferSize:        256 << 10,
	}
	return &Client{base: base, token: token, hc: &http.Client{
		Transport: tr,
		// Control-plane writes need the original endpoint's own receipt.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *Client) BaseURL() string { return c.base }

func (c *Client) do(ctx context.Context, method, path string, body io.Reader, hdr map[string]string, size int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	if size >= 0 && body != nil {
		req.ContentLength = size
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		var e struct{ Code, Message string }
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		json.Unmarshal(b, &e)
		be := &backend.Error{Status: resp.StatusCode, Code: e.Code, Message: e.Message}
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			if s, err := strconv.Atoi(ra); err == nil {
				be.RetryAfter = time.Duration(s) * time.Second
			}
		}
		return nil, be
	}
	return resp, nil
}

func (c *Client) json(ctx context.Context, method, path string, in, out any) error {
	var rd io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		rd = bytes.NewReader(b)
	}
	resp, err := c.do(ctx, method, path, rd, map[string]string{"Content-Type": "application/json"}, -1)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out)
}

func oid(id string) string { return url.PathEscape(id) }

func (c *Client) CreateUpload(ctx context.Context, r backend.CreateReq) (*backend.Object, error) {
	r.ExpiresInSec = int64(r.ExpiresIn / time.Second)
	var o backend.Object
	if err := c.json(ctx, "POST", "/v1/objects", r, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

func (c *Client) PutPart(ctx context.Context, id string, n int, sha string, size int64, body io.Reader) error {
	resp, err := c.do(ctx, "PUT", fmt.Sprintf("/v1/objects/%s/parts/%d", oid(id), n), body, map[string]string{"X-Part-SHA256": sha, "Content-Type": "application/octet-stream"}, size)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

func (c *Client) ListParts(ctx context.Context, id string) ([]backend.Part, error) {
	var out struct{ Parts []backend.Part }
	if err := c.json(ctx, "GET", "/v1/objects/"+oid(id)+"/parts", nil, &out); err != nil {
		return nil, err
	}
	if out.Parts == nil {
		return nil, fmt.Errorf("part listing omitted the parts array")
	}
	return out.Parts, nil
}

func (c *Client) Complete(ctx context.Context, id string, parts []backend.Part) (*backend.Object, error) {
	var o backend.Object
	if err := c.json(ctx, "POST", "/v1/objects/"+oid(id)+"/complete", map[string]any{"parts": parts}, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

func (c *Client) Stat(ctx context.Context, id string) (*backend.Object, error) {
	var o backend.Object
	if err := c.json(ctx, "GET", "/v1/objects/"+oid(id), nil, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

func (c *Client) Manifest(ctx context.Context, id string) (*backend.Manifest, error) {
	var m backend.Manifest
	if err := c.json(ctx, "GET", "/v1/objects/"+oid(id)+"/manifest", nil, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (c *Client) GetRange(ctx context.Context, id string, off, n int64) (io.ReadCloser, error) {
	resp, err := c.do(ctx, "GET", "/v1/objects/"+oid(id)+"/data", nil, map[string]string{"Range": fmt.Sprintf("bytes=%d-%d", off, off+n-1)}, -1)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

func (c *Client) Delete(ctx context.Context, id string) error {
	return c.json(ctx, "DELETE", "/v1/objects/"+oid(id), nil, nil)
}
