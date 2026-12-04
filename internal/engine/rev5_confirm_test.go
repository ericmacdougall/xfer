package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"xfer/internal/backend"
	"xfer/internal/backend/httpbackend"
)

// Regression tests from revision 5 of the hardening series (independent review findings).

// metadataLiar rewrites what the backend reports at creation and at confirmation.
type metadataLiar struct {
	backend.Backend
	mode     string
	mu       sync.Mutex
	deadline time.Time
}

func (b *metadataLiar) CreateUpload(ctx context.Context, r backend.CreateReq) (*backend.Object, error) {
	if b.mode == "later-reported" {
		r.ExpiresIn = time.Hour // the backend keeps the object far longer than the transfer planned
	}
	o, err := b.Backend.CreateUpload(ctx, r)
	if err == nil {
		switch b.mode {
		case "neither-expiry":
			o.ExpiresAt = time.Time{}
		case "slow-confirm":
			b.mu.Lock()
			b.deadline = time.Now().Add(400 * time.Millisecond)
			o.ExpiresAt = b.deadline
			b.mu.Unlock()
		case "later-reported":
			b.mu.Lock()
			b.deadline = time.Now().Add(time.Second) // about when the transfer's own planned expiry passes
			b.mu.Unlock()
		}
	}
	return o, err
}

func (b *metadataLiar) Stat(ctx context.Context, id string) (*backend.Object, error) {
	if b.mode == "slow-confirm" || b.mode == "later-reported" {
		b.mu.Lock()
		d := b.deadline
		b.mu.Unlock()
		time.Sleep(time.Until(d) + 40*time.Millisecond)
	}
	o, err := b.Backend.Stat(ctx, id)
	if err != nil {
		return nil, err
	}
	switch b.mode {
	case "neither-expiry", "no-reported-expiry":
		o.ExpiresAt = time.Time{}
	case "wrong-id":
		o.ID = "unrelated-object"
	case "wrong-size":
		o.Size++
	case "wrong-state":
		o.State = "uploading"
	case "wrong-sum":
		o.Checksum = "different"
	}
	return o, nil
}

// every confirmation field is required. The object must be the one uploaded, complete, of the uploaded
// size and checksum, report an expiry, and neither that expiry nor the recorded one may have passed when the
// confirmation answers ("slow-confirm": the recorded deadline passes while the backend is being asked and the
// backend reports a later one; "later-reported": the backend reported a later expiry than the transfer
// planned at creation, which never extends the recorded deadline).
func TestDeleteRequiresConfirmedMetadata(t *testing.T) {
	for _, mode := range []string{"available", "wrong-state", "wrong-size", "wrong-sum", "neither-expiry", "no-reported-expiry", "wrong-id", "slow-confirm", "later-reported"} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t, func(b backend.Backend) backend.Backend { return &metadataLiar{Backend: b, mode: mode} },
				func(c *Config) { c.AllowSourceDelete = true })
			en := e.engine()
			defer en.Close()
			src, want := e.file("payload", 512)
			req := UploadReq{Path: src, DeleteSource: true}
			if mode == "later-reported" {
				req.ExpiresIn = time.Second
			}
			u, err := en.Upload(req)
			if err != nil {
				t.Fatal(err)
			}
			u = wait(t, en, u.ID)
			_, srcErr := os.Stat(src)
			if mode == "available" {
				if u.State != StateCompleted || !os.IsNotExist(srcErr) {
					t.Fatalf("available control: %s (%s)", u.State, u.Error)
				}
				return
			}
			if u.State != StateFailed || !u.PostPending || srcErr != nil || fileSum(t, src) != want {
				t.Fatalf("%s: unconfirmed metadata allowed deletion: state %s pending %v source %v", mode, u.State, u.PostPending, srcErr)
			}
			// The refusal names its reason: a missing reported expiry is not reported as an expiry in year 1.
			if strings.Contains(mode, "expiry") && !strings.Contains(u.Error, "no expiry") {
				t.Fatalf("%s: refusal does not say the expiry is missing: %s", mode, u.Error)
			}
		})
	}
}

// the same through the real HTTP client, with only the metadata responses rewritten on the wire.
func TestDeleteRequiresConfirmedMetadataOnTheWire(t *testing.T) {
	for _, mode := range []string{"available", "absent-expiries", "other-id", "late-stat"} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t, nil, func(c *Config) { c.AllowSourceDelete = true })
			var mu sync.Mutex
			var deadline time.Time
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				create := r.Method == "POST" && r.URL.Path == "/v1/objects"
				stat := r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/objects/") && strings.Count(r.URL.Path, "/") == 3
				if !create && !stat {
					e.mock.ServeHTTP(w, r)
					return
				}
				if mode == "late-stat" && stat {
					mu.Lock()
					d := deadline
					mu.Unlock()
					time.Sleep(time.Until(d) + 30*time.Millisecond)
				}
				rr := httptest.NewRecorder()
				e.mock.ServeHTTP(rr, r)
				var o map[string]any
				if err := json.Unmarshal(rr.Body.Bytes(), &o); err != nil {
					t.Errorf("fixture response: %v", err)
				}
				switch mode {
				case "absent-expiries":
					delete(o, "expires_at")
				case "other-id":
					if stat {
						o["id"] = "other-object"
					}
				case "late-stat":
					if create {
						mu.Lock()
						deadline = time.Now().Add(400 * time.Millisecond)
						o["expires_at"] = deadline
						mu.Unlock()
					}
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(rr.Code)
				json.NewEncoder(w).Encode(o)
			}))
			defer server.Close()
			e.be = httpbackend.New(server.URL, "SECRET-TOKEN-VALUE")
			en := e.engine()
			defer en.Close()
			src, _ := e.file("src", 300)
			u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
			if err != nil {
				t.Fatal(err)
			}
			u = wait(t, en, u.ID)
			_, srcErr := os.Stat(src)
			if mode == "available" {
				if u.State != StateCompleted || !os.IsNotExist(srcErr) {
					t.Fatalf("available control: %s (%s)", u.State, u.Error)
				}
				return
			}
			if u.State != StateFailed || !u.PostPending || srcErr != nil {
				t.Fatalf("%s: delete accepted unconfirmed metadata: state %s pending %v source %v", mode, u.State, u.PostPending, srcErr)
			}
		})
	}
}
