package test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"xfer/internal/backend"
)

func heavy(t *testing.T) {
	if os.Getenv("XFER_HEAVY") == "" {
		t.Skip("set XFER_HEAVY=1 to run the enterprise-scale tests (multi-GB sparse files, hundreds of transfers)")
	}
}

func sparse(t testing.TB, p string, size int64) {
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// expected tree hash of a sparse (all-zero) file split into chunk-sized parts
func zeroTree(size, chunk int64) string {
	var hs []string
	full := sha256.Sum256(make([]byte, chunk))
	fh := hex.EncodeToString(full[:])
	n := (size + chunk - 1) / chunk
	for i := int64(0); i < n; i++ {
		if i < n-1 || size%chunk == 0 {
			hs = append(hs, fh)
			continue
		}
		last := sha256.Sum256(make([]byte, size%chunk))
		hs = append(hs, hex.EncodeToString(last[:]))
	}
	s, _ := backend.TreeHash(hs)
	return s
}

func gib() int64 {
	if v, err := strconv.Atoi(os.Getenv("XFER_GIB")); err == nil && v > 0 {
		return int64(v)
	}
	return 8
}

// Very large files through the real daemon with a tiny memory footprint, in both buffered and streaming modes.
func TestHeavyHugeSparseFiles(t *testing.T) {
	heavy(t)
	for _, chunkMB := range []int{8, 64} { // 8 MiB: buffered mode. 64 MiB: streaming (hash pass + send pass)
		chunkMB := chunkMB
		t.Run(fmt.Sprintf("chunk%dMiB", chunkMB), func(t *testing.T) {
			r := newRig(t, rigOpts{discard: true, tweakCfg: func(c map[string]any) {
				c["chunk_size_mb"] = chunkMB
				c["workers"] = 16
				c["memory_budget_mb"] = 256
			}})
			r.start()
			size := gib() << 30
			p := filepath.Join(r.root, "huge.bin")
			sparse(t, p, size)
			start := time.Now()
			tr := r.cliJSON("upload", p)
			final := r.waitState(tr["id"].(string), 20*time.Minute, "completed", "failed")
			el := time.Since(start)
			if final["state"] != "completed" {
				t.Fatalf("%v", final)
			}
			want := zeroTree(size, int64(chunkMB)<<20)
			if final["checksum"] != want {
				t.Fatalf("tree hash mismatch: got %v want %s", final["checksum"], want)
			}
			hwm := vmHWM(r.daemon.Process.Pid)
			t.Logf("RESULT chunk=%dMiB size=%dGiB time=%.1fs throughput=%.0f MB/s daemon_peak_rss=%d MiB parts=%v", chunkMB, size>>30, el.Seconds(), float64(size)/1e6/el.Seconds(), hwm>>20, final["parts_total"])
			if hwm > 400<<20 {
				t.Fatalf("peak RSS %d MiB is not bounded (budget 256 MiB)", hwm>>20)
			}
		})
	}
}

func TestHeavyManyConcurrentTransfers(t *testing.T) {
	heavy(t)
	r := newRig(t, rigOpts{discard: true, tweakCfg: func(c map[string]any) {
		c["workers"] = 16
		c["max_active"] = 64
		c["rate_limit_per_sec"] = 20000
		c["chunk_size_mb"] = 5
		c["memory_budget_mb"] = 256
	}})
	r.start()
	const N = 500
	const each = 6 << 20 // 2 parts each
	var ids []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := time.Now()
	sem := make(chan struct{}, 16)
	for i := 0; i < N; i++ {
		p := filepath.Join(r.root, fmt.Sprintf("f%04d", i))
		sparse(t, p, each)
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			m := r.cliJSON("upload", p)
			mu.Lock()
			ids = append(ids, m["id"].(string))
			mu.Unlock()
		}()
	}
	wg.Wait()
	peakActive := int64(0)
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		st := r.cliJSON("stats")
		if a := num(st, "active"); a > peakActive {
			peakActive = a
		}
		done := 0
		l := r.cliJSON("ls", "--state", "completed")["transfers"].([]any)
		done = len(l)
		if done == N {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	el := time.Since(start)
	l := r.cliJSON("ls", "--state", "completed")["transfers"].([]any)
	if len(l) != N {
		t.Fatalf("only %d of %d completed", len(l), N)
	}
	hwm := vmHWM(r.daemon.Process.Pid)
	t.Logf("RESULT %d transfers x %d MiB in %.1fs (%.0f transfers/s) peak_active=%d daemon_peak_rss=%d MiB", N, each>>20, el.Seconds(), float64(N)/el.Seconds(), peakActive, hwm>>20)
	if hwm > 400<<20 {
		t.Fatalf("peak RSS %d MiB", hwm>>20)
	}
}

// Sustained throughput: several large files back to back; reports a steady-state rate and RSS drift.
func TestHeavySustained(t *testing.T) {
	heavy(t)
	r := newRig(t, rigOpts{discard: true, tweakCfg: func(c map[string]any) {
		c["chunk_size_mb"] = 16
		c["workers"] = 16
		c["memory_budget_mb"] = 256
		c["max_active"] = 2
	}})
	r.start()
	const files = 4
	size := gib() << 30
	var ids []string
	start := time.Now()
	for i := 0; i < files; i++ {
		p := filepath.Join(r.root, fmt.Sprintf("s%d.bin", i))
		sparse(t, p, size)
		ids = append(ids, r.cliJSON("upload", p)["id"].(string))
	}
	var samples []int64
	for _, id := range ids {
		for {
			m := r.transfer(id)
			if m["state"] == "completed" {
				break
			}
			if m["state"] == "failed" {
				t.Fatal(m)
			}
			samples = append(samples, r.daemonRSS())
			time.Sleep(500 * time.Millisecond)
		}
	}
	el := time.Since(start)
	total := int64(files) * size
	var peak int64
	for _, s := range samples {
		peak = max(peak, s)
	}
	t.Logf("RESULT sustained %d x %d GiB = %d GiB in %.1fs = %.0f MB/s, RSS samples=%d max=%d MiB", files, size>>30, total>>30, el.Seconds(), float64(total)/1e6/el.Seconds(), len(samples), peak>>20)
	if peak > 400<<20 {
		t.Fatalf("RSS grew to %d MiB", peak>>20)
	}
}

func (r *rig) daemonRSS() int64 {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/statm", r.daemon.Process.Pid))
	var a, rss int64
	fmt.Sscanf(string(b), "%d %d", &a, &rss)
	return rss * int64(os.Getpagesize())
}

var _ = io.Discard
