package xcloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"xfer/internal/backend"
)

func TestPartProgressRequiresControlPlaneAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
	}{
		{name: "acknowledged", code: http.StatusNoContent},
		{name: "redirect-without-acknowledgement", code: http.StatusTemporaryRedirect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := []byte("storage accepts these bytes")
			var writes, acknowledgements atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/files/F/presign":
					_ = json.NewEncoder(w).Encode(map[string]any{"parts": []map[string]any{{
						"part_number": 1, "size": len(content), "url": "http://" + r.Host + "/storage/one", "method": http.MethodPut,
					}}})
				case "/storage/one":
					data, err := io.ReadAll(r.Body)
					if err != nil || !bytes.Equal(data, content) || r.Method != http.MethodPut {
						t.Errorf("unexpected storage PUT: method %s, body %q, error %v", r.Method, data, err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if r.Header.Get("Authorization") != "" {
						t.Error("bearer sent to storage")
					}
					writes.Add(1)
					w.Header().Set("ETag", "etag-one")
					w.WriteHeader(http.StatusOK)
				case "/v1/files/F/parts":
					if tc.code == http.StatusTemporaryRedirect {
						w.Header().Set("Location", "/not-an-ack")
					} else {
						acknowledgements.Add(1)
					}
					w.WriteHeader(tc.code)
				default:
					t.Errorf("followed a control-plane redirect to %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer api.Close()

			client := New(api.URL, "fixture", Options{})
			err := client.PutPart(context.Background(), "P/F", 1, strings.Repeat("a", 64), int64(len(content)), bytes.NewReader(content))
			if writes.Load() != 1 {
				t.Fatalf("storage PUT count %d", writes.Load())
			}
			if tc.code == http.StatusNoContent {
				if err != nil || acknowledgements.Load() != 1 {
					t.Fatalf("acknowledged part rejected: calls %d, error %v", acknowledgements.Load(), err)
				}
			} else {
				var status *backend.Error
				if !errors.As(err, &status) || status.Status != tc.code || acknowledgements.Load() != 0 {
					t.Fatalf("unacknowledged redirect not surfaced as a backend error: calls %d, error %v", acknowledgements.Load(), err)
				}
			}
		})
	}
}

func TestPackageCreateRejectsRedirectWithDecodableBody(t *testing.T) {
	var nextCalls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/packages" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", "/unexpected")
			w.WriteHeader(http.StatusFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "P"})
			return
		}
		nextCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "F", "size": 1, "chunk_size": 1, "part_count": 1})
	}))
	defer api.Close()

	client := New(api.URL, "fixture", Options{})
	obj, err := client.CreateUpload(context.Background(), backend.CreateReq{
		Name: "fixture", Size: 1, ChunkSize: 1, IdempotencyKey: "create",
	})
	var status *backend.Error
	if obj != nil || !errors.As(err, &status) || status.Status != http.StatusFound || nextCalls.Load() != 0 {
		t.Fatalf("redirect decoded as a package or caused a follow-up call: object %+v, error %v, calls %d", obj, err, nextCalls.Load())
	}
}
