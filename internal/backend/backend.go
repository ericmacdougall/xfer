// Package backend defines the storage/control-plane interface the engine transfers against.
// The HTTP adapter uses the local multipart protocol. The xcloud adapter supports uploads.
package backend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

type CreateReq struct {
	Name           string        `json:"name"`
	Size           int64         `json:"size"`
	ChunkSize      int64         `json:"chunk_size"`
	ExpiresIn      time.Duration `json:"-"`
	ExpiresInSec   int64         `json:"expires_in_s"`
	IdempotencyKey string        `json:"idempotency_key,omitempty"`
}

type Object struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	ChunkSize int64     `json:"chunk_size"`
	Parts     int       `json:"parts"`
	State     string    `json:"state"` // uploading, complete, deleted
	ExpiresAt time.Time `json:"expires_at"`
	Checksum  string    `json:"checksum,omitempty"` // tree hash, set when complete
}

type Part struct {
	N      int    `json:"n"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size,omitempty"`
}

type Manifest struct {
	ID        string   `json:"id"`
	Size      int64    `json:"size"`
	ChunkSize int64    `json:"chunk_size"`
	Parts     []string `json:"parts"`
	Checksum  string   `json:"checksum"`
}

type Backend interface {
	CreateUpload(ctx context.Context, r CreateReq) (*Object, error)
	PutPart(ctx context.Context, id string, n int, sha256hex string, size int64, body io.Reader) error
	// ListParts returns a complete snapshot of accepted parts and their SHA-256s.
	// An empty slice means no parts exist. A nil slice with no error means the
	// backend has no comparable receipts. A failed lookup must return an error.
	ListParts(ctx context.Context, id string) ([]Part, error)
	Complete(ctx context.Context, id string, parts []Part) (*Object, error)
	Stat(ctx context.Context, id string) (*Object, error)
	Manifest(ctx context.Context, id string) (*Manifest, error)
	GetRange(ctx context.Context, id string, off, n int64) (io.ReadCloser, error)
	Delete(ctx context.Context, id string) error
}

// Error is a backend failure with enough information to classify it.
type Error struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *Error) Error() string { return fmt.Sprintf("backend %d %s: %s", e.Status, e.Code, e.Message) }

var (
	ErrNotFound = &Error{Status: http.StatusNotFound, Code: "not_found"}
	ErrExpired  = &Error{Status: http.StatusGone, Code: "expired"}
)

func (e *Error) Is(t error) bool {
	te, ok := t.(*Error)
	return ok && te.Status == e.Status && te.Code == e.Code
}

// Retryable reports whether trying again could help: network errors, 5xx, 408, 429. Checksum
// mismatches (422) are retryable because the chunk is re-read and re-sent; everything else 4xx is not.
func Retryable(err error) bool {
	var be *Error
	if errors.As(err, &be) {
		return be.Status >= 500 || be.Status == 408 || be.Status == 429 || be.Code == "checksum_mismatch"
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	return true // transport errors, timeouts, resets
}

// TreeHash is the whole-object checksum: sha256 over the concatenated raw part digests, in order.
func TreeHash(partHexes []string) (string, error) {
	h := sha256.New()
	for _, p := range partHexes {
		b, err := hex.DecodeString(p)
		if err != nil || len(b) != sha256.Size {
			return "", errors.New("bad part digest")
		}
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
