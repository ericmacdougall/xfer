package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"xfer/internal/backend"
)

// statGate makes the backend's Stat fail while it is closed; everything else passes through.
type statGate struct {
	backend.Backend
	closed atomic.Bool
	stats  atomic.Int64
}

func (g *statGate) Stat(ctx context.Context, id string) (*backend.Object, error) {
	g.stats.Add(1)
	if g.closed.Load() {
		return nil, backend.ErrNotFound
	}
	return g.Backend.Stat(ctx, id)
}

// a pending source deletion that is retried after the package expired, or while the backend cannot
// confirm the object, must keep the source and leave the post-action pending. While the object is available
// the retry deletes the source without uploading again.
func TestRetriedDeleteConsultsBackendBeforeRemovingSource(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix permissions as a non-root user")
	}
	for _, mode := range []string{"available", "expired", "unconfirmed"} {
		t.Run(mode, func(t *testing.T) {
			var c *uploadCounter
			var gate *statGate
			wrap := func(b backend.Backend) backend.Backend {
				gate = &statGate{Backend: b}
				c = &uploadCounter{Backend: gate}
				return c
			}
			e := newEnv(t, wrap, func(cf *Config) { cf.AllowSourceDelete = true })
			if err := os.Mkdir(filepath.Join(e.root, "ro"), 0o700); err != nil {
				t.Fatal(err)
			}
			src, want := e.file("ro/src", 123)
			dir := filepath.Dir(src)
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(dir, 0o700) })
			en := e.engine()
			u, err := en.Upload(UploadReq{Path: src, DeleteSource: true, ExpiresIn: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			u = wait(t, en, u.ID)
			if u.State != StateFailed || !u.PostPending || fileSum(t, src) != want {
				t.Fatalf("setup: state %s pending %v", u.State, u.PostPending)
			}
			if err = en.Close(); err != nil {
				t.Fatal(err)
			}
			en = e.replayed()
			defer en.Close()
			u, _ = en.Get(u.ID)
			if u == nil || u.State != StateFailed || !u.PostPending || u.Checksum == "" {
				t.Fatal(u)
			}
			switch mode {
			case "expired":
				time.Sleep(time.Until(u.ExpiresAt) + 20*time.Millisecond)
				if _, err = gate.Backend.Stat(context.Background(), u.ObjectID); !errors.Is(err, backend.ErrExpired) {
					t.Fatalf("expiry setup: %v", err)
				}
			case "unconfirmed":
				gate.closed.Store(true)
			}
			if err = os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			creates, puts, completes := c.creates.Load(), c.puts.Load(), c.completes.Load()
			en.Start()
			if err = en.Resume(u.ID); err != nil {
				t.Fatal(err)
			}
			u = wait(t, en, u.ID)
			_, local := os.Stat(src)
			if c.creates.Load() != creates || c.puts.Load() != puts || c.completes.Load() != completes {
				t.Fatal("retry uploaded again")
			}
			if mode == "available" {
				if u.State != StateCompleted || u.PostPending || !os.IsNotExist(local) {
					t.Fatalf("available: state %s pending %v local %v", u.State, u.PostPending, local)
				}
				return
			}
			if local != nil || fileSum(t, src) != want {
				t.Fatalf("%s: pending deletion removed the source (state %s, local %v)", mode, u.State, local)
			}
			if u.State != StateFailed || !u.PostPending {
				t.Fatalf("%s: state %s pending %v, want failed with the deletion still pending", mode, u.State, u.PostPending)
			}
			en.Close()
			en = e.replayed()
			if d, _ := en.Get(u.ID); d == nil || d.State != StateFailed || !d.PostPending {
				t.Fatalf("%s: durable state after refused deletion: %+v", mode, d)
			}
			en.Close()
		})
	}
}

// a first-pass deletion also confirms the object with the backend before removing the source.
func TestDeleteRefusedWhenBackendCannotConfirmObject(t *testing.T) {
	var gate *statGate
	e := newEnv(t, func(b backend.Backend) backend.Backend { gate = &statGate{Backend: b}; return gate },
		func(cf *Config) { cf.AllowSourceDelete = true })
	gate.closed.Store(true)
	en := e.engine()
	defer en.Close()
	src, want := e.file("first.bin", 500)
	u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	u = wait(t, en, u.ID)
	if u.State != StateFailed || !u.PostPending || fileSum(t, src) != want || gate.stats.Load() == 0 {
		t.Fatalf("state %s pending %v stats %d", u.State, u.PostPending, gate.stats.Load())
	}
	gate.closed.Store(false)
	if err = en.Resume(u.ID); err != nil {
		t.Fatal(err)
	}
	if u = wait(t, en, u.ID); u.State != StateCompleted {
		t.Fatalf("retry once confirmed: %s (%s)", u.State, u.Error)
	}
	if _, err = os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("source not deleted once the object was confirmed")
	}
}

// expiryLiar reports a complete object but rewrites its expiry, like a backend that does not enforce expiry.
type expiryLiar struct {
	backend.Backend
	on  atomic.Bool
	exp time.Time
}

func (l *expiryLiar) Stat(ctx context.Context, id string) (*backend.Object, error) {
	o, err := l.Backend.Stat(ctx, id)
	if err == nil && l.on.Load() {
		c := *o
		c.ExpiresAt = l.exp
		return &c, nil
	}
	return o, err
}

// each expiry check refuses the deletion on its own: the expiry the backend reports, and the expiry
// recorded for the upload, even while the backend still serves the object.
func TestDeleteRefusedPastEitherExpiry(t *testing.T) {
	for _, mode := range []string{"reported", "recorded"} {
		t.Run(mode, func(t *testing.T) {
			var liar *expiryLiar
			var gate *statGate
			e := newEnv(t, func(b backend.Backend) backend.Backend {
				liar = &expiryLiar{Backend: b}
				gate = &statGate{Backend: liar}
				return gate
			}, func(cf *Config) { cf.AllowSourceDelete = true })
			en := e.engine()
			defer en.Close()
			src, want := e.file("x.bin", 400)
			gate.closed.Store(true) // first attempt: unconfirmed, so the deletion stays pending
			u, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
			if err != nil {
				t.Fatal(err)
			}
			if u = wait(t, en, u.ID); u.State != StateFailed || !u.PostPending {
				t.Fatalf("setup: %s pending %v", u.State, u.PostPending)
			}
			if mode == "reported" {
				liar.exp = time.Now().Add(-time.Minute)
			} else {
				liar.exp = time.Now().Add(time.Hour)
				en.mu.Lock()
				en.tr[u.ID].ExpiresAt = time.Now().Add(-time.Minute)
				en.mu.Unlock()
			}
			liar.on.Store(true)
			gate.closed.Store(false)
			stats := gate.stats.Load()
			if err = en.Resume(u.ID); err != nil {
				t.Fatal(err)
			}
			u = wait(t, en, u.ID)
			if u.State == StateCompleted || !u.PostPending || fileSum(t, src) != want {
				t.Fatalf("%s expiry passed: state %s pending %v (%s)", mode, u.State, u.PostPending, u.Error)
			}
			// once the recorded deadline has passed, the backend is not even asked.
			if mode == "recorded" && gate.stats.Load() != stats {
				t.Fatalf("asked the backend %d times after the recorded deadline had passed", gate.stats.Load()-stats)
			}
		})
	}
}
