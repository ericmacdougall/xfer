package xcloud

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xfer/internal/engine"
	"xfer/internal/policy"
	"xfer/internal/retry"
)

// The engine, driving the real adapter against a cloud that rejects finalize, must fail the transfer and
// keep the source even though DeleteSource was requested and permitted.
func TestEngineKeepsSourceWhenFinalizeRejected(t *testing.T) {
	for _, code := range []string{"package_not_open", "empty_package", "incomplete_files"} {
		t.Run(code, func(t *testing.T) {
			f, api := newFake(t)
			if code == "incomplete_files" {
				f.otherOpen = true
			} else {
				f.rejectCode = code
			}
			root := t.TempDir()
			src := filepath.Join(root, "a.bin")
			b := make([]byte, 100<<10)
			rand.Read(b)
			if err := os.WriteFile(src, b, 0o600); err != nil {
				t.Fatal(err)
			}
			g, err := policy.NewGuard([]string{root}, nil)
			if err != nil {
				t.Fatal(err)
			}
			lim := policy.DefaultLimits()
			lim.MinChunk = 64 << 10
			en, err := engine.New(engine.Config{StateDir: t.TempDir(), Backend: New(api.URL, "tok", Options{StorageDial: strings.TrimPrefix(f.storage.URL, "http://")}),
				Guard: g, Limits: lim, Workers: 2, MemoryBudget: 16 << 20, ChunkSize: 64 << 10, MaxActive: 1,
				Retry:      retry.Policy{Base: time.Millisecond, Max: 5 * time.Millisecond, Attempts: 3},
				AutoResume: true, MaxCrashes: 3, DefaultExpiry: time.Hour, MaxExpiry: 24 * time.Hour, AllowSourceDelete: true})
			if err != nil {
				t.Fatal(err)
			}
			en.Start()
			defer en.Close()
			tr, err := en.Upload(engine.UploadReq{Path: src, DeleteSource: true})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			tr, err = en.WaitDone(ctx, tr.ID)
			// The wait must succeed (a timeout can return a nonterminal snapshot), the transfer must have failed,
			// and with the server's specific rejection, not some other error.
			if err != nil || tr == nil || tr.State != engine.StateFailed || !strings.Contains(tr.Error, code) {
				t.Fatalf("want a failed transfer carrying %s; wait err %v, transfer %+v", code, err, tr)
			}
			got, err := os.ReadFile(src)
			if err != nil || string(got) != string(b) {
				t.Fatalf("source not preserved after %s rejection: %v", code, err)
			}
		})
	}
}
