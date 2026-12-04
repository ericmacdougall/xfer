package httpbackend_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	"xfer/internal/backend"
	"xfer/internal/backend/httpbackend"
	"xfer/internal/backend/mockcloud"
)

func setup(t *testing.T, opt mockcloud.Options) (*httpbackend.Client, *mockcloud.Server) {
	opt.DataDir = t.TempDir()
	opt.Token = "tok"
	s, err := mockcloud.New(opt)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return httpbackend.New(ts.URL, "tok"), s
}

func hx(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestUploadCompleteDownloadRoundtrip(t *testing.T) {
	c, _ := setup(t, mockcloud.Options{})
	ctx := context.Background()
	data := bytes.Repeat([]byte("0123456789abcdef"), 1024*3) // 48 KiB
	obj, err := c.CreateUpload(ctx, backend.CreateReq{Name: "f.bin", Size: int64(len(data)), ChunkSize: 16 << 10, ExpiresIn: time.Hour})
	if err != nil || obj.Parts != 3 {
		t.Fatal(err, obj)
	}
	var parts []backend.Part
	for i := 0; i < 3; i++ {
		ch := data[i*16<<10 : (i+1)*16<<10]
		if err := c.PutPart(ctx, obj.ID, i+1, hx(ch), int64(len(ch)), bytes.NewReader(ch)); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, backend.Part{N: i + 1, SHA256: hx(ch)})
	}
	got, err := c.ListParts(ctx, obj.ID)
	if err != nil || len(got) != 3 {
		t.Fatal(err, got)
	}
	done, err := c.Complete(ctx, obj.ID, parts)
	if err != nil || done.State != "complete" || done.Checksum == "" {
		t.Fatal(err, done)
	}
	man, err := c.Manifest(ctx, obj.ID)
	if err != nil || len(man.Parts) != 3 || man.Parts[1] != hx(data[16<<10:32<<10]) {
		t.Fatal(err, man)
	}
	rc, err := c.GetRange(ctx, obj.ID, 20000, 10000)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	if !bytes.Equal(b, data[20000:30000]) {
		t.Fatal("range mismatch")
	}
}

func TestChecksumMismatchRejectedAndNotStored(t *testing.T) {
	c, _ := setup(t, mockcloud.Options{})
	ctx := context.Background()
	obj, _ := c.CreateUpload(ctx, backend.CreateReq{Name: "f", Size: 100, ChunkSize: 100})
	err := c.PutPart(ctx, obj.ID, 1, hx([]byte("different")), 100, bytes.NewReader(make([]byte, 100)))
	var be *backend.Error
	if !errors.As(err, &be) || be.Code != "checksum_mismatch" {
		t.Fatalf("want checksum_mismatch, got %v", err)
	}
	if ps, _ := c.ListParts(ctx, obj.ID); len(ps) != 0 {
		t.Fatal("corrupt part stored")
	}
	// wrong size is rejected too
	err = c.PutPart(ctx, obj.ID, 1, hx(make([]byte, 50)), 50, bytes.NewReader(make([]byte, 50)))
	if err == nil {
		t.Fatal("wrong size part accepted")
	}
}

func TestCompleteRequiresAllParts(t *testing.T) {
	c, _ := setup(t, mockcloud.Options{})
	ctx := context.Background()
	obj, _ := c.CreateUpload(ctx, backend.CreateReq{Name: "f", Size: 200, ChunkSize: 100})
	ch := make([]byte, 100)
	c.PutPart(ctx, obj.ID, 1, hx(ch), 100, bytes.NewReader(ch))
	if _, err := c.Complete(ctx, obj.ID, []backend.Part{{N: 1, SHA256: hx(ch)}}); err == nil {
		t.Fatal("complete with missing part succeeded")
	}
}

func TestAuthRequired(t *testing.T) {
	c, _ := setup(t, mockcloud.Options{})
	ts := httpbackend.New(c.BaseURL(), "wrong")
	if _, err := ts.Stat(context.Background(), "x"); err == nil {
		t.Fatal("unauthenticated call succeeded")
	} else if backend.Retryable(err) {
		t.Fatal("401 must not be retryable")
	}
}

func TestIdempotentCreate(t *testing.T) {
	c, _ := setup(t, mockcloud.Options{})
	r := backend.CreateReq{Name: "f", Size: 10, ChunkSize: 10, IdempotencyKey: "k1"}
	a, _ := c.CreateUpload(context.Background(), r)
	b, _ := c.CreateUpload(context.Background(), r)
	if a.ID != b.ID {
		t.Fatal("same idempotency key produced two objects")
	}
}

func TestExpiryAndDelete(t *testing.T) {
	c, s := setup(t, mockcloud.Options{})
	ctx := context.Background()
	obj, _ := c.CreateUpload(ctx, backend.CreateReq{Name: "f", Size: 10, ChunkSize: 10, ExpiresIn: time.Minute})
	s.SetNow(func() time.Time { return time.Now().Add(time.Hour) })
	if _, err := c.Stat(ctx, obj.ID); !errors.Is(err, backend.ErrExpired) {
		t.Fatalf("want expired, got %v", err)
	}
	s.SetNow(time.Now)
	o2, _ := c.CreateUpload(ctx, backend.CreateReq{Name: "g", Size: 10, ChunkSize: 10})
	if err := c.Delete(ctx, o2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Stat(ctx, o2.ID); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
}

func TestFaultInjectionIsRetryable(t *testing.T) {
	c, _ := setup(t, mockcloud.Options{FailRate: 1})
	_, err := c.Stat(context.Background(), "x")
	if err == nil || !backend.Retryable(err) {
		t.Fatalf("injected 503 must be retryable: %v", err)
	}
}

func TestPathTraversalInIDs(t *testing.T) {
	c, _ := setup(t, mockcloud.Options{})
	for _, id := range []string{"../../etc/passwd", "a/b", "..", "%2e%2e"} {
		if _, err := c.Stat(context.Background(), id); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

// The receiver must compare the whole claimed digest: one changed final nibble is a mismatch.
func TestChecksumLastNibbleMismatchRejected(t *testing.T) {
	c, _ := setup(t, mockcloud.Options{})
	ctx := context.Background()
	obj, _ := c.CreateUpload(ctx, backend.CreateReq{Name: "f", Size: 100, ChunkSize: 100})
	data := bytes.Repeat([]byte{7}, 100)
	claimed := []byte(hx(data))
	if claimed[63] == '0' {
		claimed[63] = '1'
	} else {
		claimed[63] = '0'
	}
	err := c.PutPart(ctx, obj.ID, 1, string(claimed), 100, bytes.NewReader(data))
	var be *backend.Error
	if !errors.As(err, &be) || be.Code != "checksum_mismatch" {
		t.Fatalf("want checksum_mismatch for a last-nibble change, got %v", err)
	}
	if ps, _ := c.ListParts(ctx, obj.ID); len(ps) != 0 {
		t.Fatal("part with wrong claimed digest stored")
	}
}
