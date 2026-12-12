package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xfer/internal/backend"
	"xfer/internal/backend/httpbackend"
	"xfer/internal/backend/mockcloud"
	"xfer/internal/policy"
	"xfer/internal/retry"
)

// ---------- harness ----------

type env struct {
	t     *testing.T
	root  string // allowed root (files live here)
	state string
	mock  *mockcloud.Server
	be    backend.Backend
	cfg   Config
}

func newEnv(t *testing.T, wrap func(backend.Backend) backend.Backend, tweak func(*Config)) *env {
	t.Helper()
	// The guard resolves symlinks. Use its path spelling for recorded syncs,
	// including on macOS where /var points to /private/var.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := mockcloud.New(mockcloud.Options{DataDir: t.TempDir(), Token: "SECRET-TOKEN-VALUE"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(m)
	t.Cleanup(ts.Close)
	var be backend.Backend = httpbackend.New(ts.URL, "SECRET-TOKEN-VALUE")
	if wrap != nil {
		be = wrap(be)
	}
	g, err := policy.NewGuard([]string{root}, nil)
	if err != nil {
		t.Fatal(err)
	}
	lim := policy.DefaultLimits()
	lim.MinChunk = 64 << 10
	e := &env{t: t, root: root, state: t.TempDir(), mock: m, be: be}
	e.cfg = Config{StateDir: e.state, Backend: be, Guard: g, Limits: lim, Workers: 4, MemoryBudget: 64 << 20, ChunkSize: 256 << 10,
		MaxActive: 4, Retry: retry.Policy{Base: time.Millisecond, Max: 5 * time.Millisecond, Attempts: 6}, AutoResume: true, MaxCrashes: 3,
		DefaultExpiry: time.Hour, MaxExpiry: 24 * time.Hour}
	if tweak != nil {
		tweak(&e.cfg)
	}
	return e
}

func (e *env) engine() *Engine {
	e.t.Helper()
	cfg := e.cfg
	cfg.Backend = e.be
	en, err := New(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	en.Start()
	return en
}

func (e *env) file(name string, size int) (string, string) {
	p := filepath.Join(e.root, name)
	b := make([]byte, size)
	rand.Read(b)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		e.t.Fatal(err)
	}
	return p, sum(b)
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func fileSum(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return sum(b)
}

func wait(t *testing.T, e *Engine, id string) *Transfer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tr, err := e.WaitDone(ctx, id)
	if err != nil {
		t.Fatalf("wait: %v (state %+v)", err, tr)
	}
	return tr
}

// counting / faulting backend wrapper
type spy struct {
	backend.Backend
	putCalls   atomic.Int64
	getCalls   atomic.Int64
	cur, max   atomic.Int64
	putHook    func(n int, call int64) error // return error to inject
	getHook    func(call int64, rc io.ReadCloser) (io.ReadCloser, error)
	putPerPart sync.Map
}

func (s *spy) PutPart(ctx context.Context, id string, n int, sha string, size int64, body io.Reader) error {
	c := s.putCalls.Add(1)
	cur := s.cur.Add(1)
	defer s.cur.Add(-1)
	for {
		m := s.max.Load()
		if cur <= m || s.max.CompareAndSwap(m, cur) {
			break
		}
	}
	if s.putHook != nil {
		if err := s.putHook(n, c); err != nil {
			return err
		}
	}
	return s.Backend.PutPart(ctx, id, n, sha, size, body)
}

func (s *spy) GetRange(ctx context.Context, id string, off, n int64) (io.ReadCloser, error) {
	c := s.getCalls.Add(1)
	rc, err := s.Backend.GetRange(ctx, id, off, n)
	if err != nil || s.getHook == nil {
		return rc, err
	}
	return s.getHook(c, rc)
}

func withSpy(s **spy) func(backend.Backend) backend.Backend {
	return func(b backend.Backend) backend.Backend { *s = &spy{Backend: b}; return *s }
}

// ---------- tests ----------

func TestUploadDownloadRoundtrip(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, want := e.file("a.bin", 3<<20+12345)
	tr, err := en.Upload(UploadReq{Path: src})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.State != StateCompleted || tr.Checksum == "" || tr.PartsDone != tr.PartsTotal {
		t.Fatalf("%+v", tr)
	}
	dst := filepath.Join(e.root, "dl")
	os.MkdirAll(dst, 0o700)
	dl, err := en.Download(DownloadReq{ObjectID: tr.ObjectID, DestDir: dst, Name: "out.bin"})
	if err != nil {
		t.Fatal(err)
	}
	dl = wait(t, en, dl.ID)
	if dl.State != StateCompleted {
		t.Fatalf("%+v", dl)
	}
	if got := fileSum(t, filepath.Join(dst, "out.bin")); got != want {
		t.Fatal("downloaded bytes differ from source")
	}
	if ents, _ := os.ReadDir(dst); len(ents) != 1 {
		t.Fatalf("partial files left behind: %v", ents)
	}
}

func TestEmptyAndExactMultipleSizes(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	for _, sz := range []int{0, 1, 256 << 10, 512 << 10, 512<<10 + 1} {
		src, _ := e.file("f.bin", sz)
		tr, err := en.Upload(UploadReq{Path: src})
		if err != nil {
			t.Fatalf("size %d: %v", sz, err)
		}
		if tr = wait(t, en, tr.ID); tr.State != StateCompleted {
			t.Fatalf("size %d: %+v", sz, tr)
		}
		dl, _ := en.Download(DownloadReq{ObjectID: tr.ObjectID, DestDir: e.root, Name: "dl.bin", Overwrite: true})
		if dl = wait(t, en, dl.ID); dl.State != StateCompleted || fileSum(t, src) != fileSum(t, filepath.Join(e.root, "dl.bin")) {
			t.Fatalf("size %d download: %+v", sz, dl)
		}
	}
}

// Crash with some parts durably recorded; the next engine must upload only the missing parts.
func TestCrashResumeUploadsOnlyMissingParts(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), func(c *Config) { c.Workers = 1 })
	src, want := e.file("big.bin", 10*256<<10) // 10 parts
	block := make(chan struct{})
	s.putHook = func(n int, call int64) error {
		if call > 4 { // let 4 parts finish, then hang as if the machine died
			<-block
		}
		return nil
	}
	en := e.engine()
	tr, _ := en.Upload(UploadReq{Path: src})
	deadline := time.Now().Add(10 * time.Second)
	for s.putCalls.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	en.Crash()
	close(block)
	en.Drain()
	// "restart"
	s.putHook = nil
	before := s.putCalls.Load()
	en2 := e.engine()
	defer en2.Close()
	tr2 := wait(t, en2, tr.ID)
	if tr2.State != StateCompleted {
		t.Fatalf("%+v", tr2)
	}
	resent := s.putCalls.Load() - before
	if resent > 6 { // 10 parts - 4 durable = 6 (the hung 5th may or may not have landed)
		t.Fatalf("resume re-sent %d parts, want <= 6", resent)
	}
	dl, _ := en2.Download(DownloadReq{ObjectID: tr2.ObjectID, DestDir: e.root, Name: "back.bin"})
	wait(t, en2, dl.ID)
	if fileSum(t, filepath.Join(e.root, "back.bin")) != want {
		t.Fatal("resumed upload is not byte identical")
	}
}

func TestTransientErrorsRetriedWithBackoff(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), nil)
	var fails sync.Map
	s.putHook = func(n int, call int64) error {
		v, _ := fails.LoadOrStore(n, new(atomic.Int64))
		if v.(*atomic.Int64).Add(1) <= 2 { // first two attempts of every part fail
			return &backend.Error{Status: 503, Code: "unavailable"}
		}
		return nil
	}
	en := e.engine()
	defer en.Close()
	src, _ := e.file("r.bin", 1<<20)
	tr, _ := en.Upload(UploadReq{Path: src})
	if tr = wait(t, en, tr.ID); tr.State != StateCompleted {
		t.Fatalf("%+v", tr)
	}
	if s.putCalls.Load() < 12 {
		t.Fatalf("expected retries, only %d put calls", s.putCalls.Load())
	}
}

func TestPermanentErrorDoesNotRetryForever(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), nil)
	s.putHook = func(n int, call int64) error { return &backend.Error{Status: 403, Code: "forbidden", Message: "nope"} }
	en := e.engine()
	defer en.Close()
	src, _ := e.file("p.bin", 1<<20)
	tr, _ := en.Upload(UploadReq{Path: src})
	tr = wait(t, en, tr.ID)
	if tr.State != StateFailed || !strings.Contains(tr.Error, "forbidden") {
		t.Fatalf("%+v", tr)
	}
	if s.putCalls.Load() > int64(e.cfg.Workers) {
		t.Fatalf("permanent error retried: %d calls", s.putCalls.Load())
	}
}

func TestRetriesExhaustedFails(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), nil)
	s.putHook = func(n int, call int64) error { return &backend.Error{Status: 503, Code: "unavailable"} }
	en := e.engine()
	defer en.Close()
	src, _ := e.file("p.bin", 300<<10)
	tr, _ := en.Upload(UploadReq{Path: src})
	if tr = wait(t, en, tr.ID); tr.State != StateFailed {
		t.Fatalf("%+v", tr)
	}
}

func TestPathGuardOnUploadAndDownload(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("x"), 0o600)
	if _, err := en.Upload(UploadReq{Path: outside}); err == nil {
		t.Fatal("upload from outside root accepted")
	}
	link := filepath.Join(e.root, "lnk")
	os.Symlink(outside, link)
	if _, err := en.Upload(UploadReq{Path: link}); err == nil {
		t.Fatal("symlink escape accepted")
	}
	if _, err := en.Download(DownloadReq{ObjectID: "0123456789abcdef", DestDir: filepath.Dir(outside), Name: "x"}); err == nil {
		t.Fatal("download outside root accepted")
	}
	for _, name := range []string{"../evil", "a/b", "", ".", ".."} {
		if _, err := en.Download(DownloadReq{ObjectID: "0123456789abcdef", DestDir: e.root, Name: name}); err == nil {
			t.Errorf("download name %q accepted", name)
		}
	}
}

func TestSourceChangedBetweenRunsFails(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), func(c *Config) { c.Workers = 1 })
	src, _ := e.file("c.bin", 6*256<<10)
	block := make(chan struct{})
	s.putHook = func(n int, call int64) error {
		if call > 2 {
			<-block
		}
		return nil
	}
	en := e.engine()
	tr, _ := en.Upload(UploadReq{Path: src})
	for s.putCalls.Load() < 3 {
		time.Sleep(5 * time.Millisecond)
	}
	en.Crash()
	close(block)
	en.Drain()
	os.WriteFile(src, bytes.Repeat([]byte("changed"), 100000), 0o600)
	s.putHook = nil
	en2 := e.engine()
	defer en2.Close()
	tr2 := wait(t, en2, tr.ID)
	if tr2.State != StateFailed || !strings.Contains(tr2.Error, "changed") {
		t.Fatalf("%+v", tr2)
	}
}

func TestPoisonTransferQuarantined(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), nil)
	block := make(chan struct{})
	defer close(block)
	s.putHook = func(n int, call int64) error { <-block; return nil }
	src, _ := e.file("poison.bin", 1<<20)
	var id string
	for i := 0; i < e.cfg.MaxCrashes+1; i++ {
		en := e.engine()
		if i == 0 {
			tr, _ := en.Upload(UploadReq{Path: src})
			id = tr.ID
		}
		time.Sleep(150 * time.Millisecond)
		tr, _ := en.Get(id)
		if i == e.cfg.MaxCrashes {
			if tr.State != StateFailed || !strings.Contains(tr.Error, "crash") {
				t.Fatalf("poison transfer not quarantined after %d crashes: %+v", i, tr)
			}
			en.Close()
			return
		}
		if tr.State != StateRunning {
			t.Fatalf("run %d: %+v", i, tr)
		}
		en.Crash()
	}
}

func TestWorkersBounded(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), func(c *Config) { c.Workers = 3; c.MaxActive = 8 })
	s.putHook = func(n int, call int64) error { time.Sleep(20 * time.Millisecond); return nil }
	en := e.engine()
	defer en.Close()
	var ids []string
	for i := 0; i < 4; i++ {
		src, _ := e.file("w"+string(rune('a'+i)), 2<<20)
		tr, _ := en.Upload(UploadReq{Path: src})
		ids = append(ids, tr.ID)
	}
	for _, id := range ids {
		wait(t, en, id)
	}
	if m := s.max.Load(); m > 3 || m < 3 {
		t.Fatalf("max concurrent part uploads = %d, want exactly 3 (bounded and saturated)", m)
	}
}

func TestAbsurdWorkerCountRejected(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	for _, n := range []int{0, -5, 99999, 1 << 40} {
		if err := en.SetWorkers(n); err == nil {
			t.Errorf("SetWorkers(%d) accepted", n)
		}
	}
	if err := en.SetWorkers(8); err != nil {
		t.Fatal(err)
	}
	cfg := e.cfg
	cfg.Workers = 99999
	if _, err := New(cfg); err == nil {
		t.Fatal("config with 99999 workers accepted")
	}
	cfg = e.cfg
	cfg.Workers, cfg.MemoryBudget = 64, 1<<20
	if _, err := New(cfg); err == nil {
		t.Fatal("memory budget smaller than workers x min buffer accepted")
	}
}

func TestBufferMemoryStaysWithinBudget(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), func(c *Config) {
		c.Workers = 8
		c.ChunkSize = 1 << 20
		c.MemoryBudget = 3 << 20 // only 3 chunks may be buffered at once
		c.BufferChunkMax = 4 << 20
		c.Limits.MinChunk = 64 << 10
	})
	s.putHook = func(n int, call int64) error { time.Sleep(10 * time.Millisecond); return nil }
	en := e.engine()
	defer en.Close()
	src, _ := e.file("m.bin", 24<<20)
	tr, _ := en.Upload(UploadReq{Path: src})
	if tr = wait(t, en, tr.ID); tr.State != StateCompleted {
		t.Fatalf("%+v", tr)
	}
	st := en.Stats()
	if st.PeakBufferBytes > 3<<20 || st.PeakBufferBytes == 0 {
		t.Fatalf("peak buffer bytes %d, budget %d", st.PeakBufferBytes, 3<<20)
	}
}

func TestStreamingModeForHugeChunks(t *testing.T) {
	e := newEnv(t, nil, func(c *Config) {
		c.ChunkSize = 2 << 20
		c.BufferChunkMax = 256 << 10 // chunks bigger than this are streamed, not buffered
	})
	en := e.engine()
	defer en.Close()
	src, want := e.file("s.bin", 5<<20)
	tr, _ := en.Upload(UploadReq{Path: src})
	if tr = wait(t, en, tr.ID); tr.State != StateCompleted {
		t.Fatalf("%+v", tr)
	}
	if en.Stats().PeakBufferBytes > 1<<20 {
		t.Fatalf("streaming mode buffered %d bytes", en.Stats().PeakBufferBytes)
	}
	dl, _ := en.Download(DownloadReq{ObjectID: tr.ObjectID, DestDir: e.root, Name: "s.out"})
	wait(t, en, dl.ID)
	if fileSum(t, filepath.Join(e.root, "s.out")) != want {
		t.Fatal("mismatch")
	}
}

func TestBandwidthLimitHonoured(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	en.SetRates(1_000_000, 0)
	src, _ := e.file("bw.bin", 1_800_000)
	start := time.Now()
	tr, _ := en.Upload(UploadReq{Path: src})
	wait(t, en, tr.ID)
	if el := time.Since(start); el < 1200*time.Millisecond {
		t.Fatalf("1.8MB at 1MB/s finished in %v: limit not applied", el)
	}
}

func TestDownloadChunkCorruptionRetriedThenFatal(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), nil)
	en := e.engine()
	defer en.Close()
	src, want := e.file("d.bin", 1<<20)
	tr, _ := en.Upload(UploadReq{Path: src})
	tr = wait(t, en, tr.ID)
	flip := func(rc io.ReadCloser) io.ReadCloser {
		b, _ := io.ReadAll(rc)
		rc.Close()
		b[len(b)/2] ^= 1
		return io.NopCloser(bytes.NewReader(b))
	}
	// one corrupted response: retried and succeeds
	s.getHook = func(call int64, rc io.ReadCloser) (io.ReadCloser, error) {
		if call == 1 {
			return flip(rc), nil
		}
		return rc, nil
	}
	dl, _ := en.Download(DownloadReq{ObjectID: tr.ObjectID, DestDir: e.root, Name: "ok.bin"})
	if dl = wait(t, en, dl.ID); dl.State != StateCompleted || fileSum(t, filepath.Join(e.root, "ok.bin")) != want {
		t.Fatalf("%+v", dl)
	}
	// always corrupted: must fail and must not leave a file at the destination
	s.getHook = func(call int64, rc io.ReadCloser) (io.ReadCloser, error) { return flip(rc), nil }
	dl, _ = en.Download(DownloadReq{ObjectID: tr.ObjectID, DestDir: e.root, Name: "bad.bin"})
	if dl = wait(t, en, dl.ID); dl.State != StateFailed {
		t.Fatalf("%+v", dl)
	}
	if _, err := os.Stat(filepath.Join(e.root, "bad.bin")); err == nil {
		t.Fatal("corrupt download was published at destination")
	}
}

func TestDownloadDoesNotOverwriteByDefault(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("o.bin", 1000)
	tr, _ := en.Upload(UploadReq{Path: src})
	tr = wait(t, en, tr.ID)
	if _, err := en.Download(DownloadReq{ObjectID: tr.ObjectID, DestDir: e.root, Name: "o.bin"}); err == nil {
		t.Fatal("overwrote existing file without Overwrite")
	}
}

func TestDownloadResumeAfterCrash(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), func(c *Config) { c.Workers = 1 })
	en := e.engine()
	src, want := e.file("dr.bin", 10*256<<10)
	tr, _ := en.Upload(UploadReq{Path: src})
	tr = wait(t, en, tr.ID)
	block := make(chan struct{})
	s.getHook = func(call int64, rc io.ReadCloser) (io.ReadCloser, error) {
		if call > 4 {
			<-block
		}
		return rc, nil
	}
	dl, _ := en.Download(DownloadReq{ObjectID: tr.ObjectID, DestDir: e.root, Name: "dr.out"})
	for s.getCalls.Load() < 5 {
		time.Sleep(5 * time.Millisecond)
	}
	en.Crash()
	close(block)
	en.Drain()
	s.getHook = nil
	before := s.getCalls.Load()
	en2 := e.engine()
	defer en2.Close()
	dl2 := wait(t, en2, dl.ID)
	if dl2.State != StateCompleted || fileSum(t, filepath.Join(e.root, "dr.out")) != want {
		t.Fatalf("%+v", dl2)
	}
	if got := s.getCalls.Load() - before; got > 6 {
		t.Fatalf("re-fetched %d chunks, want <= 6", got)
	}
}

func TestDeleteGating(t *testing.T) {
	e := newEnv(t, nil, nil) // AllowSourceDelete and AllowRemoteDelete default to false
	en := e.engine()
	src, _ := e.file("g.bin", 1000)
	if _, err := en.Upload(UploadReq{Path: src, DeleteSource: true}); err == nil {
		t.Fatal("DeleteSource accepted while policy forbids it")
	}
	tr, _ := en.Upload(UploadReq{Path: src})
	tr = wait(t, en, tr.ID)
	if err := en.Remove(tr.ID, true); err == nil {
		t.Fatal("remote delete accepted while policy forbids it")
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatal("source vanished")
	}
	en.Close()

	e.cfg.AllowSourceDelete, e.cfg.AllowRemoteDelete = true, true
	en = e.engine()
	defer en.Close()
	tr2, err := en.Upload(UploadReq{Path: src, DeleteSource: true})
	if err != nil {
		t.Fatal(err)
	}
	tr2 = wait(t, en, tr2.ID)
	if tr2.State != StateCompleted {
		t.Fatalf("%+v", tr2)
	}
	if _, err := os.Stat(src); err == nil {
		t.Fatal("source not deleted after verified upload")
	}
	if err := en.Remove(tr2.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.be.Stat(context.Background(), tr2.ObjectID); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("remote object still there: %v", err)
	}
}

func TestSourceNotDeletedWhenUploadFails(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), func(c *Config) { c.AllowSourceDelete = true })
	s.putHook = func(n int, call int64) error { return &backend.Error{Status: 403, Code: "forbidden"} }
	en := e.engine()
	defer en.Close()
	src, _ := e.file("keep.bin", 1000)
	tr, _ := en.Upload(UploadReq{Path: src, DeleteSource: true})
	wait(t, en, tr.ID)
	if _, err := os.Stat(src); err != nil {
		t.Fatal("source deleted although upload failed")
	}
}

func TestExpiryClampedAndIdempotency(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("x.bin", 1000)
	tr, err := en.Upload(UploadReq{Path: src, ExpiresIn: 1000 * time.Hour, IdemKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	tr = wait(t, en, tr.ID)
	if tr.ExpiresAt.After(time.Now().Add(e.cfg.MaxExpiry + time.Minute)) {
		t.Fatalf("expiry %v exceeds policy max", tr.ExpiresAt)
	}
	tr2, err := en.Upload(UploadReq{Path: src, IdemKey: "k"})
	if err != nil || tr2.ID != tr.ID {
		t.Fatalf("idempotency key not honoured: %v %v", err, tr2)
	}
}

func TestPauseResumeCancel(t *testing.T) {
	var s *spy
	e := newEnv(t, withSpy(&s), func(c *Config) { c.Workers = 1 })
	s.putHook = func(n int, call int64) error { time.Sleep(30 * time.Millisecond); return nil }
	en := e.engine()
	defer en.Close()
	src, _ := e.file("pr.bin", 8*256<<10)
	tr, _ := en.Upload(UploadReq{Path: src})
	time.Sleep(80 * time.Millisecond)
	if err := en.Pause(tr.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	paused, _ := en.Get(tr.ID)
	calls := s.putCalls.Load()
	time.Sleep(150 * time.Millisecond)
	if paused.State != StatePaused || s.putCalls.Load() != calls {
		t.Fatalf("not paused: %+v (calls %d -> %d)", paused, calls, s.putCalls.Load())
	}
	if err := en.Resume(tr.ID); err != nil {
		t.Fatal(err)
	}
	if tr = wait(t, en, tr.ID); tr.State != StateCompleted {
		t.Fatalf("%+v", tr)
	}
	tr2, _ := en.Upload(UploadReq{Path: src})
	en.Cancel(tr2.ID)
	if tr2 = wait(t, en, tr2.ID); tr2.State != StateCancelled {
		t.Fatalf("%+v", tr2)
	}
}

func TestPlanUploadHasNoSideEffects(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	defer en.Close()
	src, _ := e.file("dry.bin", 1<<20)
	p, err := en.PlanUpload(UploadReq{Path: src})
	if err != nil || p.Parts != 4 || p.Size != 1<<20 {
		t.Fatalf("%+v %v", p, err)
	}
	if len(en.List()) != 0 || e.mock.Requests.Load() != 0 {
		t.Fatal("dry run created state or called the backend")
	}
}

func TestJournalHoldsNoSecrets(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	src, _ := e.file("sec.bin", 1<<20)
	tr, _ := en.Upload(UploadReq{Path: src})
	wait(t, en, tr.ID)
	en.Close()
	filepath.Walk(e.state, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			b, _ := os.ReadFile(p)
			if bytes.Contains(b, []byte("SECRET-TOKEN-VALUE")) {
				t.Errorf("secret found in %s", p)
			}
			if info.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s has mode %v", p, info.Mode().Perm())
			}
		}
		return nil
	})
}

func TestGracefulRestartKeepsCompletedHistory(t *testing.T) {
	e := newEnv(t, nil, nil)
	en := e.engine()
	src, _ := e.file("h.bin", 1<<20)
	tr, _ := en.Upload(UploadReq{Path: src})
	tr = wait(t, en, tr.ID)
	en.Close()
	en2 := e.engine()
	defer en2.Close()
	got, ok := en2.Get(tr.ID)
	if !ok || got.State != StateCompleted || got.Checksum != tr.Checksum {
		t.Fatalf("%+v", got)
	}
}
