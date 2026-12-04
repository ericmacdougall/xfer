package xcloud

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xfer/internal/backend"
	"xfer/internal/engine"
	"xfer/internal/policy"
	"xfer/internal/retry"
)

// Regression tests from revision 6 of the hardening series (independent review findings).

// resumeAfterIdentity creates a pending delete whose first confirmation is refused, restarts the engine,
// lets set shape the package response, and resumes. It returns the transfer and the source's bytes.
func resumeAfterIdentity(t *testing.T, set func(*metaServer)) (*engine.Transfer, []byte, error) {
	t.Helper()
	f, api := newFake(t)
	const payload = "source bytes for the package identity probe"
	meta := newMeta(api.Config.Handler, "finalized", "complete", time.Now().Add(24*time.Hour), int64(len(payload)))
	meta.refuse.Store(true)
	server := httptest.NewServer(meta)
	t.Cleanup(server.Close)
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
	cfg := engine.Config{Retry: retry.Policy{Attempts: 1}, StateDir: t.TempDir(), Backend: New(server.URL, "tok", Options{StorageDial: strings.TrimPrefix(f.storage.URL, "http://")}),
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
	set(meta)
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
	if srcErr == nil && string(b) != payload {
		t.Fatalf("source changed: %q", b)
	}
	return tr, b, srcErr
}

// through the engine, only a response naming P1 (and, where the member names its package, naming P1
// there too) may delete the source.
func TestPendingDeleteRequiresReturnedPackageIdentity(t *testing.T) {
	cases := []struct {
		name, pkgID, memberPkg string
		deletes                bool
	}{
		{"owner-view", "P1", "P1", true},
		{"uploader-view", "P1", "", true},
		{"missing-id", "", "", false},
		{"wrong-id", "P2", "", false},
		{"wrong-member-parent", "", "P2", false},
		{"contradictory-member", "P1", "P2", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr, _, srcErr := resumeAfterIdentity(t, func(m *metaServer) {
				m.pkgID.Store(c.pkgID)
				m.memberPkg.Store(c.memberPkg)
			})
			if c.deletes {
				if tr.State != engine.StateCompleted || !os.IsNotExist(srcErr) {
					t.Fatalf("control: %s (%s), source %v", tr.State, tr.Error, srcErr)
				}
				return
			}
			if tr.State != engine.StateFailed || !tr.PostPending || srcErr != nil {
				t.Fatalf("package id %q, member package id %q: deletion accepted: %s pending %v source %v", c.pkgID, c.memberPkg, tr.State, tr.PostPending, srcErr)
			}
		})
	}
}

// Stat itself refuses a response that does not identify P1, or whose member names another package.
func TestStatRequiresReturnedPackageIdentity(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	for _, c := range []struct{ pkgID, memberPkg, code string }{
		{"P1", "P1", ""}, {"P1", "", ""},
		{"", "", "bad_package"}, {"P2", "", "bad_package"}, {"P2", "P1", "bad_package"},
		{"", "P1", "bad_package"}, {"P1", "P2", "bad_package"},
	} {
		meta := newMeta(http.NotFoundHandler(), "finalized", "complete", exp, 7)
		meta.pkgID.Store(c.pkgID)
		meta.memberPkg.Store(c.memberPkg)
		srv := httptest.NewServer(meta)
		o, err := New(srv.URL, "tok", Options{}).Stat(context.Background(), "P1/F1")
		srv.Close()
		if c.code == "" {
			if err != nil || o == nil || o.ID != "P1/F1" || o.State != "complete" {
				t.Fatalf("id %q member %q: %+v %v", c.pkgID, c.memberPkg, o, err)
			}
			continue
		}
		var be *backend.Error
		if !errors.As(err, &be) || be.Code != c.code || o != nil {
			t.Fatalf("id %q member %q: got %+v, error %v; want %s", c.pkgID, c.memberPkg, o, err, c.code)
		}
	}
}
