package httpbackend_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"xfer/internal/backend/httpbackend"
)

func TestPartReceiptRequiresSuccess(t *testing.T) {
	for _, status := range []int{204, 302, 307} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var followed atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/other" {
					followed.Store(true)
					return
				}
				if status == 302 {
					w.Header().Set("Location", "/other")
				}
				w.WriteHeader(status)
			}))
			defer srv.Close()
			c := httpbackend.New(srv.URL, "test")
			v := []byte("part")
			err := c.PutPart(context.Background(), "o", 1, hx(v), int64(len(v)), bytes.NewReader(v))
			if (err == nil) != (status == 204) || followed.Load() {
				t.Fatalf("response %d, followed=%t err=%v", status, followed.Load(), err)
			}
		})
	}
}

func TestPartListMustBeExplicit(t *testing.T) {
	for _, body := range []string{`{}`, `{"parts":null}`, `{"parts":[]}`} {
		t.Run(body, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
			defer srv.Close()
			parts, err := httpbackend.New(srv.URL, "test").ListParts(context.Background(), "o")
			if body == `{"parts":[]}` {
				if err != nil || parts == nil || len(parts) != 0 {
					t.Fatal("empty receipt set must be authoritative", parts, err)
				}
			} else if err == nil {
				t.Fatal("incomplete response was treated as evidence", parts)
			}
		})
	}
}
