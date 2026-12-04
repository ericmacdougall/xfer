package xcloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"xfer/internal/backend"
)

// fake is a minimal xcloud plus storage: enough protocol to check what the adapter sends.
type fake struct {
	mu          sync.Mutex
	chunk       int64 // plan the server returns (0 = honour the request)
	size        int64
	stored      map[int]int64
	idem        []string
	storageAuth []string
	storageHost []string
	completing  int // answer 409 file_completing this many times first
	finalized   bool
	finalizes   int    // finalize requests seen
	rejectCode  string // if set, finalize answers 409 with this permanent code (package_not_open, empty_package)
	otherOpen   bool   // another file in the package is still uploading: strict finalize answers 409 incomplete_files
	doneState   string // state a 200 complete reports (default complete)
	storage     *httptest.Server
}

func newFake(t *testing.T) (*fake, *httptest.Server) {
	f := &fake{stored: map[int]int64{}}
	f.storage = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.storageAuth = append(f.storageAuth, r.Header.Get("Authorization"))
		f.storageHost = append(f.storageHost, r.Host)
		var n int
		fmt.Sscanf(r.URL.Query().Get("partNumber"), "%d", &n)
		b, _ := io.ReadAll(r.Body)
		f.stored[n] = int64(len(b))
		w.Header().Set("ETag", fmt.Sprintf("\"etag-%d\"", n))
	}))
	t.Cleanup(f.storage.Close)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		if k := r.Header.Get("Idempotency-Key"); k != "" {
			f.idem = append(f.idem, r.Method+" "+r.URL.Path+" "+k)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		js := func(code int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(v)
		}
		parts := func() int { c := f.chunk; return int((f.size + c - 1) / c) }
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/packages":
			js(201, map[string]any{"id": "P1", "state": "open", "expires_at": time.Now().Add(24 * time.Hour)})
		case r.Method == "POST" && r.URL.Path == "/v1/packages/P1/files":
			f.size = int64(body["size"].(float64))
			if f.chunk == 0 {
				f.chunk = int64(body["chunk_size"].(float64))
			}
			js(201, map[string]any{"id": "F1", "package_id": "P1", "path": body["path"], "size": f.size, "chunk_size": f.chunk, "part_count": parts(), "state": "uploading"})
		case r.URL.Path == "/v1/files/F1/presign":
			n := int(body["parts"].([]any)[0].(float64))
			sz := min(f.chunk, f.size-int64(n-1)*f.chunk)
			// The URL names a host that does not resolve, as an in-cluster storage name would from outside.
			u := fmt.Sprintf("http://minio.deps.svc.cluster.local:9000/bucket/key?partNumber=%d&X-Amz-Signature=x", n)
			js(200, map[string]any{"parts": []any{map[string]any{"part_number": n, "offset": int64(n-1) * f.chunk, "size": sz, "url": u, "method": "PUT"}}})
		case r.URL.Path == "/v1/files/F1/parts":
			js(200, map[string]any{"uploaded_bytes": 0})
		case r.URL.Path == "/v1/files/F1/complete":
			if f.completing > 0 {
				f.completing--
				w.Header().Set("Retry-After", "1")
				js(409, map[string]any{"code": "file_completing", "detail": "retry shortly"})
				return
			}
			var missing []int
			for n := 1; n <= parts(); n++ {
				if f.stored[n] != min(f.chunk, f.size-int64(n-1)*f.chunk) {
					missing = append(missing, n)
				}
			}
			if len(missing) > 0 {
				js(409, map[string]any{"code": "size_mismatch", "detail": "parts missing", "missing_parts": missing})
				return
			}
			ds := f.doneState
			if ds == "" {
				ds = "complete"
			}
			js(200, map[string]any{"id": "F1", "path": "a.bin", "size": f.size, "chunk_size": f.chunk, "part_count": parts(), "state": ds})
		case r.URL.Path == "/v1/packages/P1/finalize":
			// Mirrors xcloud/internal/app/packages.go finalizePackage: an already-finalized package answers 200
			// with already_finalized; a closed/expired package, an empty one, or (strict) one with files still
			// uploading answers a permanent 409.
			f.finalizes++
			if f.finalized {
				js(200, map[string]any{"package": map[string]any{"state": "finalized"}, "already_finalized": true})
				return
			}
			if f.rejectCode != "" {
				js(409, map[string]any{"code": f.rejectCode, "detail": "rejected"})
				return
			}
			if f.otherOpen && body["strict"] == true {
				js(409, map[string]any{"code": "incomplete_files", "detail": "strict finalize: some files are not complete"})
				return
			}
			f.finalized = true
			excluded := []string{}
			if f.otherOpen {
				excluded = append(excluded, "b.bin")
			}
			js(200, map[string]any{"package": map[string]any{"state": "finalized"}, "included": []string{"a.bin"}, "excluded": excluded})
		case r.Method == "GET" && r.URL.Path == "/v1/packages/P1":
			// Mirrors xcloud getPackage: the package with its state, expiry and member files.
			st := "open"
			if f.finalized {
				st = "finalized"
			}
			js(200, map[string]any{"id": "P1", "state": st, "expires_at": time.Now().Add(24 * time.Hour), "files": []any{map[string]any{"id": "F1", "path": "a.bin", "size": f.size, "chunk_size": f.chunk, "part_count": parts(), "state": "uploading"}}})
		case r.Method == "GET" && r.URL.Path == "/v1/packages/P1/files":
			js(200, map[string]any{"state": "open", "files": []any{map[string]any{"id": "F1", "path": "a.bin", "size": f.size, "chunk_size": f.chunk, "part_count": parts(), "state": "uploading"}}})
		default:
			js(404, map[string]any{"code": "not_found"})
		}
	}))
	t.Cleanup(api.Close)
	return f, api
}

func upload(t *testing.T, c *Client, size, chunk int64) (*backend.Object, error) {
	ctx := context.Background()
	o, err := c.CreateUpload(ctx, backend.CreateReq{Name: "a.bin", Size: size, ChunkSize: chunk, ExpiresIn: 30 * time.Hour, IdempotencyKey: "T1"})
	if err != nil {
		return nil, err
	}
	var parts []backend.Part
	for n := 1; n <= o.Parts; n++ {
		sz := min(chunk, size-int64(n-1)*chunk)
		sha := strings.Repeat(fmt.Sprintf("%x", n%16), 64)
		if err := c.PutPart(ctx, o.ID, n, sha, sz, bytes.NewReader(make([]byte, sz))); err != nil {
			return nil, err
		}
		parts = append(parts, backend.Part{N: n, SHA256: sha})
	}
	return c.Complete(ctx, o.ID, parts)
}

func TestUploadFlowSendsBytesToStorageWithoutBearer(t *testing.T) {
	f, api := newFake(t)
	c := New(api.URL, "tok", Options{StorageDial: strings.TrimPrefix(f.storage.URL, "http://")})
	done, err := upload(t, c, 2500, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if done.State != "complete" || done.ID != "P1/F1" || len(done.Checksum) != 64 || !f.finalized {
		t.Fatalf("done %+v finalized %v", done, f.finalized)
	}
	if len(f.stored) != 3 || f.stored[3] != 500 {
		t.Fatalf("stored %v", f.stored)
	}
	for i, a := range f.storageAuth {
		if a != "" {
			t.Fatalf("storage request %d carried Authorization %q", i, a)
		}
		if f.storageHost[i] != "minio.deps.svc.cluster.local:9000" {
			t.Fatalf("storage Host %q, want the presigned host kept", f.storageHost[i])
		}
	}
	want := []string{"POST /v1/packages xfer-pkg-T1", "POST /v1/packages/P1/files xfer-file-T1", "POST /v1/packages/P1/finalize xfer-finalize-P1"}
	if strings.Join(f.idem, "|") != strings.Join(want, "|") {
		t.Fatalf("idempotency keys %v", f.idem)
	}
}

func TestCompletingIsRetryableAndMissingPartsIsNot(t *testing.T) {
	f, api := newFake(t)
	c := New(api.URL, "tok", Options{StorageDial: strings.TrimPrefix(f.storage.URL, "http://")})
	ctx := context.Background()
	o, err := c.CreateUpload(ctx, backend.CreateReq{Name: "a.bin", Size: 2000, ChunkSize: 1000, IdempotencyKey: "T1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.PutPart(ctx, o.ID, 1, strings.Repeat("a", 64), 1000, bytes.NewReader(make([]byte, 1000))); err != nil {
		t.Fatal(err)
	}
	f.completing = 1
	_, err = c.Complete(ctx, o.ID, []backend.Part{{N: 1, SHA256: strings.Repeat("a", 64)}, {N: 2, SHA256: strings.Repeat("b", 64)}})
	var be *backend.Error
	if !errors.As(err, &be) || !backend.Retryable(err) || be.RetryAfter != time.Second {
		t.Fatalf("file_completing should be retryable with Retry-After: %v", err)
	}
	_, err = c.Complete(ctx, o.ID, []backend.Part{{N: 1, SHA256: strings.Repeat("a", 64)}, {N: 2, SHA256: strings.Repeat("b", 64)}})
	if !errors.As(err, &be) || be.Code != "size_mismatch" || backend.Retryable(err) {
		t.Fatalf("missing part should be a permanent size_mismatch: %v", err)
	}
	if f.finalized {
		t.Fatal("finalized although a part was missing")
	}
}

func TestPlanMismatchRefused(t *testing.T) {
	f, api := newFake(t)
	f.chunk = 1500 // the server would slice differently from the agent
	c := New(api.URL, "tok", Options{})
	_, err := c.CreateUpload(context.Background(), backend.CreateReq{Name: "a.bin", Size: 4000, ChunkSize: 1000, IdempotencyKey: "T1"})
	var be *backend.Error
	if !errors.As(err, &be) || be.Code != "chunk_plan_mismatch" || backend.Retryable(err) {
		t.Fatalf("want permanent chunk_plan_mismatch, got %v", err)
	}
}

func TestFinalizeAlreadyDoneIsFine(t *testing.T) {
	f, api := newFake(t)
	c := New(api.URL, "tok", Options{StorageDial: strings.TrimPrefix(f.storage.URL, "http://")})
	if _, err := upload(t, c, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	// A crash after finalize: the restarted agent completes again.
	if _, err := c.Complete(context.Background(), "P1/F1", []backend.Part{{N: 1, SHA256: strings.Repeat("1", 64)}}); err != nil {
		t.Fatalf("second complete after finalize: %v", err)
	}
}

func TestFinalizeRejectionsPropagate(t *testing.T) {
	for _, tc := range []struct {
		code      string
		otherOpen bool
	}{{"package_not_open", false}, {"empty_package", false}, {"incomplete_files", true}} {
		t.Run(tc.code, func(t *testing.T) {
			f, api := newFake(t)
			f.rejectCode = map[bool]string{false: tc.code, true: ""}[tc.otherOpen]
			f.otherOpen = tc.otherOpen
			c := New(api.URL, "tok", Options{StorageDial: strings.TrimPrefix(f.storage.URL, "http://")})
			done, err := upload(t, c, 1000, 1000)
			var be *backend.Error
			if err == nil || !errors.As(err, &be) || be.Code != tc.code || backend.Retryable(err) {
				t.Fatalf("finalize rejection %s must be a permanent error, got done=%+v err=%v", tc.code, done, err)
			}
			if f.finalized {
				t.Fatal("fake finalized although it rejected")
			}
		})
	}
}

func TestFinalizeRepeatedGenuineSuccess(t *testing.T) {
	f, api := newFake(t)
	c := New(api.URL, "tok", Options{StorageDial: strings.TrimPrefix(f.storage.URL, "http://")})
	first, err := upload(t, c, 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		again, err := c.Complete(context.Background(), "P1/F1", []backend.Part{{N: 1, SHA256: strings.Repeat("1", 64)}})
		if err != nil || again.Checksum != first.Checksum || again.State != "complete" {
			t.Fatalf("repeat %d: %+v %v", i, again, err)
		}
	}
	if f.finalizes != 3 {
		t.Fatalf("finalize calls %d, want 3", f.finalizes)
	}
}

func TestUnsupportedAndBadIDs(t *testing.T) {
	f, api := newFake(t)
	f.chunk, f.size = 1000, 1000
	c := New(api.URL, "tok", Options{})
	if _, err := c.Manifest(context.Background(), "P1/F1"); err == nil || backend.Retryable(err) {
		t.Fatalf("manifest should be a permanent not_supported: %v", err)
	}
	if _, err := c.ListParts(context.Background(), "nope"); err == nil {
		t.Fatal("bad id accepted")
	}
	if ps, err := c.ListParts(context.Background(), "P1/F1"); err != nil || len(ps) != 0 {
		t.Fatalf("ListParts must adopt nothing: %v %v", ps, err)
	}
	if _, err := c.CreateUpload(context.Background(), backend.CreateReq{Name: "a", Size: 1, ChunkSize: 1}); err == nil {
		t.Fatal("create without idempotency key accepted")
	}
	st, err := c.Stat(context.Background(), "P1/F1")
	if err != nil || st.State != "uploading" {
		t.Fatalf("stat %+v %v", st, err)
	}
}

func TestNonCompleteAnswerIsNotTakenAsDone(t *testing.T) {
	f, api := newFake(t)
	f.doneState = "completing"
	c := New(api.URL, "tok", Options{StorageDial: strings.TrimPrefix(f.storage.URL, "http://")})
	if _, err := upload(t, c, 1000, 1000); err == nil || !backend.Retryable(err) || f.finalized {
		t.Fatalf("a 200 that is not complete must be retried, not finalized: err %v finalized %v", err, f.finalized)
	}
}
