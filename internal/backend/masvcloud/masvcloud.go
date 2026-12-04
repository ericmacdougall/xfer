// Package masvcloud is a documented STUB, not an implementation.
//
// MASV's public developer documentation describes the upload lifecycle as: create a package, add a file,
// create a multipart upload in storage, request pre-signed URLs per chunk, PUT chunks and collect ETags,
// finalize the file (size check), finalize the package. That maps onto backend.Backend as:
//
//	CreateUpload -> create package + add file + create multipart upload
//	PutPart      -> request pre-signed URL for part n, PUT the bytes
//	ListParts    -> list parts of the multipart upload (storage side)
//	Complete     -> finalize file, finalize package
//	Manifest/GetRange/Stat/Delete -> package and download endpoints
//
// It is deliberately not implemented here because it needs a MASV account and API key, would send real
// traffic to a third-party service (this project's tests are zero-cost and local), and the exact request and
// response shapes should be taken from the current public API reference at implementation time, not from memory.
// MASV's per-part integrity model (ETags rather than client-supplied SHA-256) also differs from this
// repository's mock protocol, so Part.SHA256 would be filled from locally computed digests and the ETag kept alongside.
package masvcloud

import (
	"context"
	"errors"
	"io"

	"xfer/internal/backend"
)

var ErrNotImplemented = errors.New("masvcloud adapter is a documented stub; see package comment")

type Client struct{}

var _ backend.Backend = (*Client)(nil)

func (*Client) CreateUpload(context.Context, backend.CreateReq) (*backend.Object, error) {
	return nil, ErrNotImplemented
}
func (*Client) PutPart(context.Context, string, int, string, int64, io.Reader) error {
	return ErrNotImplemented
}
func (*Client) ListParts(context.Context, string) ([]backend.Part, error) {
	return nil, ErrNotImplemented
}
func (*Client) Complete(context.Context, string, []backend.Part) (*backend.Object, error) {
	return nil, ErrNotImplemented
}
func (*Client) Stat(context.Context, string) (*backend.Object, error) { return nil, ErrNotImplemented }
func (*Client) Manifest(context.Context, string) (*backend.Manifest, error) {
	return nil, ErrNotImplemented
}
func (*Client) GetRange(context.Context, string, int64, int64) (io.ReadCloser, error) {
	return nil, ErrNotImplemented
}
func (*Client) Delete(context.Context, string) error { return ErrNotImplemented }
