package xcloud

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xfer/internal/backend"
	"xfer/internal/engine"
	"xfer/internal/policy"
)

// Regression tests from revision 5 of the hardening series (independent review findings).

// metaServer answers the adapter's GETs as xcloud would for one package P1 holding file F1, and passes
// everything else to the fake.
type metaServer struct {
	fake      http.Handler
	pkgState  atomic.Value // string
	fileState atomic.Value // string
	expires   atomic.Value // time.Time; zero omits expires_at
	size      atomic.Int64
	refuse    atomic.Bool  // answer 403 to every GET
	pkgID     atomic.Value // string; the package resource's "id", "" omits it
	memberPkg atomic.Value // string; the member file's "package_id", "" omits it (the uploader view)
}

func (m *metaServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		m.fake.ServeHTTP(w, r)
		return
	}
	if m.refuse.Load() {
		w.WriteHeader(403)
		return
	}
	row := map[string]any{"id": "F1", "path": "a.bin", "size": m.size.Load(), "state": m.fileState.Load()}
	if mp := m.memberPkg.Load().(string); mp != "" {
		row["package_id"] = mp
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/packages/P1/files":
		json.NewEncoder(w).Encode(map[string]any{"files": []any{row}})
	case "/v1/packages/P1":
		p := map[string]any{"state": m.pkgState.Load(), "files": []any{row}}
		if id := m.pkgID.Load().(string); id != "" {
			p["id"] = id
		}
		if exp := m.expires.Load().(time.Time); !exp.IsZero() {
			p["expires_at"] = exp
		}
		json.NewEncoder(w).Encode(p)
	default:
		w.WriteHeader(404)
	}
}

func newMeta(fake http.Handler, pkgState, fileState string, expires time.Time, size int64) *metaServer {
	m := &metaServer{fake: fake}
	m.pkgState.Store(pkgState)
	m.fileState.Store(fileState)
	m.expires.Store(expires)
	m.size.Store(size)
	m.pkgID.Store("P1")
	m.memberPkg.Store("")
	return m
}

// a pending source deletion resumed after the package was deleted must keep the source, although the
// package's file is still listed complete and the recorded expiry is in the future. The finalized control
// deletes the source.
func TestPendingDeleteChecksPackageState(t *testing.T) {
	for _, state := range []string{"finalized", "deleted", "expired", "open"} {
		t.Run(state, func(t *testing.T) {
			f, api := newFake(t)
			const payload = "source bytes for the package-state probe"
			meta := newMeta(api.Config.Handler, state, "complete", time.Now().Add(24*time.Hour), int64(len(payload)))
			meta.refuse.Store(true) // the first attempt cannot confirm, so the deletion stays pending
			server := httptest.NewServer(meta)
			defer server.Close()
			root := t.TempDir()
			src := filepath.Join(root, "a.bin")
			if err := os.WriteFile(src, []byte(payload), 0o600); err != nil {
				t.Fatal(err)
			}
			guard, err := policy.NewGuard([]string{root}, nil)
			if err != nil {
				t.Fatal(err)
			}
			lim := policy.DefaultLimits()
			lim.MinChunk = 64 << 10
			cfg := engine.Config{StateDir: t.TempDir(), Backend: New(server.URL, "tok", Options{StorageDial: strings.TrimPrefix(f.storage.URL, "http://")}),
				Guard: guard, Limits: lim, Workers: 1, MemoryBudget: 16 << 20, ChunkSize: 64 << 10, MaxActive: 1, AutoResume: true,
				DefaultExpiry: time.Hour, MaxExpiry: 24 * time.Hour, AllowSourceDelete: true}
			en, err := engine.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			en.Start()
			tr, err := en.Upload(engine.UploadReq{Path: src, DeleteSource: true})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if tr, err = en.WaitDone(ctx, tr.ID); err != nil || tr.State != engine.StateFailed || !tr.PostPending {
				t.Fatalf("setup: %+v %v", tr, err)
			}
			if err = en.Close(); err != nil {
				t.Fatal(err)
			}
			meta.refuse.Store(false)
			en, err = engine.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer en.Close()
			en.Start()
			if err = en.Resume(tr.ID); err != nil {
				t.Fatal(err)
			}
			if tr, err = en.WaitDone(ctx, tr.ID); err != nil {
				t.Fatal(err)
			}
			b, srcErr := os.ReadFile(src)
			if state == "finalized" {
				if tr.State != engine.StateCompleted || !os.IsNotExist(srcErr) {
					t.Fatalf("finalized control: %s (%s), source %v", tr.State, tr.Error, srcErr)
				}
				return
			}
			if tr.State != engine.StateFailed || !tr.PostPending || string(b) != payload {
				t.Fatalf("package %s: deletion accepted: %s pending %v source %v", state, tr.State, tr.PostPending, srcErr)
			}
		})
	}
}

// Stat reads the package resource and reports the object complete only for a finalized package with
// the file complete; every other package state, an unknown one included, is not complete, and the expiry is
// the package's.
func TestStatReadsPackageState(t *testing.T) {
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	cases := []struct {
		pkg, file, want string
		expires         time.Time
	}{
		{"finalized", "complete", "complete", exp},
		{"finalized", "uploading", "uploading", exp},
		{"open", "complete", "uploading", exp},
		{"deleted", "complete", "deleted", exp},
		{"expired", "complete", "deleted", exp},
		{"archived", "complete", "unknown", exp},
		{"", "complete", "unknown", exp},
		{"finalized", "complete", "complete", time.Time{}},
	}
	for _, c := range cases {
		meta := newMeta(http.NotFoundHandler(), c.pkg, c.file, c.expires, 7)
		srv := httptest.NewServer(meta)
		o, err := New(srv.URL, "tok", Options{}).Stat(context.Background(), "P1/F1")
		srv.Close()
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		if o.State != c.want || o.ID != "P1/F1" || o.Size != 7 || !o.ExpiresAt.Equal(c.expires) {
			t.Fatalf("package %q file %q: got %+v, want state %q expiry %v", c.pkg, c.file, o, c.want, c.expires)
		}
	}
	meta := newMeta(http.NotFoundHandler(), "finalized", "complete", exp, 7)
	srv := httptest.NewServer(meta)
	defer srv.Close()
	if _, err := New(srv.URL, "tok", Options{}).Stat(context.Background(), "P1/F2"); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("file not in the package: %v", err)
	}
}
