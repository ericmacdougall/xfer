// Package xcloud adapts the xfer engine to the xcloud control plane (a separate presigned-URL control plane, not included here):
// bytes go straight to S3-compatible storage on presigned part URLs; the control plane only plans,
// presigns, and decides completion by listing the parts in storage itself.
//
// Mapping onto backend.Backend (one xfer object = one xcloud package holding one file):
//
//	CreateUpload -> POST /v1/packages, POST /v1/packages/{p}/files (idempotency keys derived from the transfer id)
//	PutPart      -> POST /v1/files/{f}/presign for part n, PUT the bytes to storage, POST /v1/files/{f}/parts (progress)
//	ListParts    -> empty: xcloud keeps part sizes and ETags, not SHA-256, so nothing can be adopted safely; the
//	                agent's journal is the record and any part it did not journal is sent again
//	Complete     -> POST /v1/files/{f}/complete (server lists storage, checks every planned part and size),
//	                then POST /v1/packages/{p}/finalize strict
//	Stat         -> GET /v1/packages/{p} (package state, expiry and member files; only a finalized package
//	                with the file complete is reported complete, an unknown package state is never complete)
//	Delete       -> DELETE /v1/packages/{p}
//	Manifest, GetRange -> not supported (422, permanent): xcloud stores no per-part SHA-256, so the xfer download
//	                verification cannot be fed; download through a package link instead.
//
// Integrity limit, said plainly: the tree hash returned by Complete is computed here from the agent's own
// part digests. The server verifies part presence and sizes in storage, not content. A content check would
// need storage-side checksums (not built in xcloud).
package xcloud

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
	"strings"
	"time"

	"xfer/internal/backend"
)

type Client struct {
	base  string
	token string
	hc    *http.Client // control plane
	sc    *http.Client // storage (presigned URLs carry their own auth; no bearer is ever sent there)
}

// Options: StorageDial, when set (host:port), makes storage requests connect there while keeping the
// presigned URL's Host header, for test clusters reached through a port-forward. Leave empty in production.
type Options struct {
	StorageDial string
}

func New(base, token string, o Options) *Client {
	dial := (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	mk := func(override string) *http.Client {
		d := dial
		if override != "" {
			d = func(ctx context.Context, network, _ string) (net.Conn, error) { return dial(ctx, network, override) }
		}
		return &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: d, MaxIdleConnsPerHost: 64,
			IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 120 * time.Second,
			WriteBufferSize: 256 << 10, ReadBufferSize: 256 << 10},
			// The control plane answers some calls with redirects to storage; never forward the bearer there.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &Client{base: strings.TrimRight(base, "/"), token: token, hc: mk(""), sc: mk(o.StorageDial)}
}

func (c *Client) BaseURL() string { return c.base }

// ids: object id is "<package uuid>/<file uuid>".
func split(id string) (pkg, file string, err error) {
	p, f, ok := strings.Cut(id, "/")
	if !ok || p == "" || f == "" || strings.Contains(f, "/") {
		return "", "", &backend.Error{Status: 400, Code: "bad_object_id", Message: "xcloud object id must be package/file"}
	}
	return url.PathEscape(p), url.PathEscape(f), nil
}

func toErr(resp *http.Response) error {
	defer resp.Body.Close()
	var e struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	_ = json.Unmarshal(b, &e)
	be := &backend.Error{Status: resp.StatusCode, Code: e.Code, Message: e.Detail}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if s, err := strconv.Atoi(ra); err == nil {
			be.RetryAfter = time.Duration(s) * time.Second
		}
	}
	// Another caller is completing this file, a same-key request is still running, or the account is at its
	// storage cap: all clear on their own, so they are made retryable.
	if be.Status == 409 && (be.Code == "file_completing" || be.RetryAfter > 0) || be.Status == 429 {
		be.Status = 503
		if be.RetryAfter == 0 {
			be.RetryAfter = time.Second
		}
	}
	return be
}

func (c *Client) call(ctx context.Context, method, path string, in, out any, idem string) error {
	var rd io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	// Redirects are deliberately not followed. They cannot acknowledge a control-plane mutation.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return toErr(resp)
	}
	defer resp.Body.Close()
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

type file struct {
	ID        string    `json:"id"`
	PackageID string    `json:"package_id"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	ChunkSize int64     `json:"chunk_size"`
	PartCount int       `json:"part_count"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
}

func state(s string) string {
	switch s {
	case "complete":
		return "complete"
	case "aborted":
		return "deleted"
	default:
		return "uploading" // uploading, completing
	}
}

func (c *Client) CreateUpload(ctx context.Context, r backend.CreateReq) (*backend.Object, error) {
	if r.IdempotencyKey == "" {
		return nil, &backend.Error{Status: 400, Code: "idempotency_key_required", Message: "xcloud adapter needs the transfer id as an idempotency key"}
	}
	days := int((r.ExpiresIn + 24*time.Hour - 1) / (24 * time.Hour))
	if days < 1 {
		days = 1
	}
	var pkg struct {
		ID        string    `json:"id"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := c.call(ctx, "POST", "/v1/packages", map[string]any{"name": r.Name, "expires_in_days": days}, &pkg, "xfer-pkg-"+r.IdempotencyKey); err != nil {
		return nil, err
	}
	var f file
	if err := c.call(ctx, "POST", "/v1/packages/"+url.PathEscape(pkg.ID)+"/files",
		map[string]any{"path": r.Name, "size": r.Size, "chunk_size": r.ChunkSize}, &f, "xfer-file-"+r.IdempotencyKey); err != nil {
		return nil, err
	}
	// The engine slices parts with its own chunk size; refuse a plan it would slice differently.
	if f.ChunkSize != r.ChunkSize && f.PartCount > 1 {
		return nil, &backend.Error{Status: 422, Code: "chunk_plan_mismatch",
			Message: fmt.Sprintf("xcloud planned %d-byte parts, agent uses %d; set chunk_size_mb within the server's limits", f.ChunkSize, r.ChunkSize)}
	}
	return &backend.Object{ID: pkg.ID + "/" + f.ID, Name: r.Name, Size: f.Size, ChunkSize: r.ChunkSize, Parts: f.PartCount, State: "uploading", ExpiresAt: pkg.ExpiresAt}, nil
}

func (c *Client) PutPart(ctx context.Context, id string, n int, sha string, size int64, body io.Reader) error {
	_, fid, err := split(id)
	if err != nil {
		return err
	}
	var pre struct {
		Parts []struct {
			PartNumber int    `json:"part_number"`
			Size       int64  `json:"size"`
			URL        string `json:"url"`
			Method     string `json:"method"`
		} `json:"parts"`
	}
	if err := c.call(ctx, "POST", "/v1/files/"+fid+"/presign", map[string]any{"parts": []int{n}}, &pre, ""); err != nil {
		return err
	}
	if len(pre.Parts) != 1 || pre.Parts[0].PartNumber != n {
		return &backend.Error{Status: 502, Code: "bad_presign", Message: "presign did not return the requested part"}
	}
	p := pre.Parts[0]
	if p.Size != size {
		return &backend.Error{Status: 422, Code: "part_size_mismatch", Message: fmt.Sprintf("part %d: server plan %d bytes, agent %d", n, p.Size, size)}
	}
	method := p.Method
	if method == "" {
		method = http.MethodPut
	}
	req, err := http.NewRequestWithContext(ctx, method, p.URL, body)
	if err != nil {
		return err
	}
	req.ContentLength = size
	resp, err := c.sc.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		st := resp.StatusCode
		if st == 403 { // an expired presigned URL: presign again on retry
			st = 503
		}
		return &backend.Error{Status: st, Code: "storage_put_failed", Message: fmt.Sprintf("part %d: storage %d %.200s", n, resp.StatusCode, b)}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	etag := strings.Trim(resp.Header.Get("ETag"), `"`)
	if etag == "" {
		return &backend.Error{Status: 502, Code: "storage_no_etag", Message: "storage returned no ETag"}
	}
	// Progress report only; completion never trusts it (the server lists storage itself).
	return c.call(ctx, "POST", "/v1/files/"+fid+"/parts", map[string]any{"part_number": n, "etag": etag, "size": size}, nil, "")
}

func (c *Client) ListParts(ctx context.Context, id string) ([]backend.Part, error) {
	if _, _, err := split(id); err != nil {
		return nil, err
	}
	return nil, nil
}

func (c *Client) Complete(ctx context.Context, id string, parts []backend.Part) (*backend.Object, error) {
	pid, fid, err := split(id)
	if err != nil {
		return nil, err
	}
	shas := make([]string, len(parts))
	for i, p := range parts {
		shas[i] = p.SHA256
	}
	sum, err := backend.TreeHash(shas)
	if err != nil {
		return nil, err
	}
	// No idempotency key: completion is convergent on the server (a complete file answers 200 again), and a
	// sealed 409 under a fixed key could never be retried.
	var f file
	if err := c.call(ctx, "POST", "/v1/files/"+fid+"/complete", nil, &f, ""); err != nil {
		return nil, err
	}
	if f.State != "complete" {
		return nil, &backend.Error{Status: 503, Code: "not_complete", Message: "file is " + f.State, RetryAfter: time.Second}
	}
	// xcloud answers 200 for an already-finalized package (already_finalized: true), so a restarted agent
	// that finalized before crashing converges here. Every remaining error is the server refusing delivery
	// (package_not_open, empty_package, incomplete_files) and must propagate; transient conflicts were
	// already turned retryable by toErr.
	var fin struct {
		Package struct {
			State string `json:"state"`
		} `json:"package"`
	}
	if err := c.call(ctx, "POST", "/v1/packages/"+pid+"/finalize", map[string]any{"strict": true}, &fin, "xfer-finalize-"+pid); err != nil {
		return nil, err
	}
	if fin.Package.State != "finalized" {
		return nil, &backend.Error{Status: 422, Code: "not_finalized", Message: "finalize answered without a finalized package (state " + strconv.Quote(fin.Package.State) + ")"}
	}
	return &backend.Object{ID: id, Name: f.Path, Size: f.Size, ChunkSize: f.ChunkSize, Parts: f.PartCount, State: "complete", Checksum: sum}, nil
}

// Stat reads the package resource, which carries the package state and expiry with its member files (the
// file listing alone has neither). The object is complete only while the package is finalized and the file
// complete: a deleted or expired package refuses downloads even though its files stay listed complete, and an
// open package is not delivered. A package state this adapter does not know is reported as "unknown", never
// complete. ExpiresAt is the package's, zero when the response has none. The returned package ID and file ID
// must be the requested ones, and a member's package ID, where present, too; the object's ID is reported only
// from an answer that identified it.
func (c *Client) Stat(ctx context.Context, id string) (*backend.Object, error) {
	pid, fid, err := split(id)
	if err != nil {
		return nil, err
	}
	var out struct {
		ID        string    `json:"id"`
		State     string    `json:"state"`
		ExpiresAt time.Time `json:"expires_at"`
		Files     []file    `json:"files"`
	}
	if err := c.call(ctx, "GET", "/v1/packages/"+pid, nil, &out, ""); err != nil {
		return nil, err
	}
	// The answer must identify the package that was asked for; an answer without an ID cannot. A member that
	// names its package (the owner view does; the uploader view omits it) must name the same one.
	if out.ID == "" || url.PathEscape(out.ID) != pid {
		return nil, &backend.Error{Status: 502, Code: "bad_package", Message: "xcloud did not answer for the requested package"}
	}
	for _, f := range out.Files {
		if f.ID == "" || url.PathEscape(f.ID) != fid {
			continue
		}
		if f.PackageID != "" && url.PathEscape(f.PackageID) != pid {
			return nil, &backend.Error{Status: 502, Code: "bad_package", Message: "xcloud listed the file under another package"}
		}
		st := state(f.State)
		switch out.State {
		case "finalized":
		case "open":
			st = "uploading"
		case "expired", "deleted":
			st = "deleted"
		default:
			st = "unknown"
		}
		return &backend.Object{ID: id, Name: f.Path, Size: f.Size, ChunkSize: f.ChunkSize, Parts: f.PartCount, State: st, ExpiresAt: out.ExpiresAt}, nil
	}
	return nil, backend.ErrNotFound
}

var errNoDownload = &backend.Error{Status: 422, Code: "not_supported", Message: "xcloud adapter is upload-only: xcloud stores no per-part SHA-256 for xfer's download check; download through a package link"}

func (c *Client) Manifest(context.Context, string) (*backend.Manifest, error) {
	return nil, errNoDownload
}
func (c *Client) GetRange(context.Context, string, int64, int64) (io.ReadCloser, error) {
	return nil, errNoDownload
}

func (c *Client) Delete(ctx context.Context, id string) error {
	pid, _, err := split(id)
	if err != nil {
		return err
	}
	return c.call(ctx, "DELETE", "/v1/packages/"+pid, nil, nil, "xfer-delete-"+pid)
}
