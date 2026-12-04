package test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"xfer/internal/backend/httpbackend"
	"xfer/internal/backend/mockcloud"
	"xfer/internal/engine"
	"xfer/internal/policy"
	"xfer/internal/retry"
)

const (
	benchChunk   = 16 << 20
	benchWorkers = 16
)

func benchClient() *http.Client {
	return &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64, WriteBufferSize: 256 << 10, ReadBufferSize: 256 << 10}}
}

// raw: parallel PUTs of file sections, no integrity checks at all (the theoretical floor for this machine).
func rawPut(f *os.File, size int64, url string, hashed bool) {
	cl := benchClient()
	n := int((size + benchChunk - 1) / benchChunk)
	idx := make(chan int, n)
	for i := 0; i < n; i++ {
		idx <- i
	}
	close(idx)
	var wg sync.WaitGroup
	for w := 0; w < benchWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 256<<10)
			for i := range idx {
				off := int64(i) * benchChunk
				l := min(benchChunk, size-off)
				req, _ := http.NewRequest("PUT", url, io.NewSectionReader(f, off, l))
				req.ContentLength = l
				if hashed {
					h := sha256.New()
					io.CopyBuffer(h, io.NewSectionReader(f, off, l), buf)
					req.Header.Set("X-Sum", hex.EncodeToString(h.Sum(nil)))
				}
				resp, err := cl.Do(req)
				if err != nil {
					panic(err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
}

func median(v []float64) float64 { sort.Float64s(v); return v[len(v)/2] }

func TestBenchmarkVsRaw(t *testing.T) {
	if os.Getenv("XFER_BENCH") == "" {
		t.Skip("set XFER_BENCH=1")
	}
	dir, _ := os.MkdirTemp(mkBase(), "bench-")
	defer os.RemoveAll(dir)
	size := int64(4) << 30
	p := filepath.Join(dir, "b.bin")
	sparse(t, p, size)
	f, _ := os.Open(p)
	defer f.Close()
	const trials = 5

	// 1) raw, no checksum
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }))
	defer plain.Close()
	// 2) raw with sha256 on both sides (what any checksummed protocol must pay)
	hashed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		io.Copy(h, r.Body)
		if hex.EncodeToString(h.Sum(nil)) != r.Header.Get("X-Sum") {
			w.WriteHeader(422)
		}
	}))
	defer hashed.Close()
	var raw, rawH, eng []float64
	for i := 0; i < trials; i++ {
		s := time.Now()
		rawPut(f, size, plain.URL, false)
		raw = append(raw, float64(size)/1e6/time.Since(s).Seconds())
		s = time.Now()
		rawPut(f, size, hashed.URL, true)
		rawH = append(rawH, float64(size)/1e6/time.Since(s).Seconds())
	}
	// 3) engine
	m, _ := mockcloud.New(mockcloud.Options{Discard: true, Token: "t"})
	ms := httptest.NewServer(m)
	defer ms.Close()
	g, _ := policy.NewGuard([]string{dir}, nil)
	lim := policy.DefaultLimits()
	lim.MaxWorkers = 64
	for i := 0; i < trials; i++ {
		en, err := engine.New(engine.Config{StateDir: filepath.Join(dir, fmt.Sprintf("st%d", i)), Backend: httpbackend.New(ms.URL, "t"), Guard: g, Limits: lim, Workers: benchWorkers,
			MemoryBudget: 512 << 20, ChunkSize: benchChunk, BufferChunkMax: benchChunk, Retry: retry.Default, AutoResume: true})
		if err != nil {
			t.Fatal(err)
		}
		en.Start()
		s := time.Now()
		tr, err := en.Upload(engine.UploadReq{Path: p, IdemKey: fmt.Sprint(i)})
		if err != nil {
			t.Fatal(err)
		}
		ctx, c := context.WithTimeout(context.Background(), 5*time.Minute)
		done, err := en.WaitDone(ctx, tr.ID)
		c()
		if err != nil || done.State != "completed" {
			t.Fatal(err, done)
		}
		eng = append(eng, float64(size)/1e6/time.Since(s).Seconds())
		en.Close()
	}
	t.Logf("BENCH 4 GiB sparse file, 16 MiB chunks, 16 workers, localhost, %d trials (MB/s, median / best):", trials)
	best := func(v []float64) float64 { c := append([]float64{}, v...); sort.Float64s(c); return c[len(c)-1] }
	t.Logf("BENCH raw PUT, no checksums              : %7.0f / %7.0f", median(raw), best(raw))
	t.Logf("BENCH raw PUT, sha256 both sides         : %7.0f / %7.0f", median(rawH), best(rawH))
	t.Logf("BENCH xfer engine (journal+verify+hash)  : %7.0f / %7.0f", median(eng), best(eng))
	t.Logf("BENCH engine vs raw-no-checksum: %.0f%%   engine vs raw-with-sha256: %.0f%%", 100*median(eng)/median(raw), 100*median(eng)/median(rawH))
}

func mkBase() string { d := workBase(); os.MkdirAll(d, 0o755); return d }
