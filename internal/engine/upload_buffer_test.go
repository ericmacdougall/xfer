package engine

import (
	"fmt"
	"testing"
)

// A small final part must not borrow a full chunk while accounting only
// for the shorter payload. Inspect the pool during the PUT, before release.
func TestUploadTailBufferAccounting(t *testing.T) {
	const chunk = 1 << 20
	for _, size := range []int{0, 1, chunk, chunk + 73} {
		t.Run(fmt.Sprintf("bytes-%d", size), func(t *testing.T) {
			var backend *spy
			env := newEnv(t, withSpy(&backend), func(c *Config) {
				c.ChunkSize = chunk
				c.MemoryBudget = chunk
				c.Workers = 1 // inspect each allocation in isolation
			})

			// Seed one reusable full chunk independently of earlier tests.
			bufs.mu.Lock()
			oldFree, oldRetained := bufs.free, bufs.retained
			bufs.free = map[int64][][]byte{chunk: {make([]byte, chunk)}}
			bufs.retained = chunk
			bufs.mu.Unlock()
			defer func() {
				bufs.mu.Lock()
				bufs.free, bufs.retained = oldFree, oldRetained
				bufs.mu.Unlock()
			}()

			en := env.engine()
			defer en.Close()
			backend.putHook = func(n int, _ int64) error {
				want := min(chunk, size-(n-1)*chunk)
				if used := en.Stats().BufferBytes; used != int64(want) {
					t.Errorf("part %d: charged %d bytes, want %d", n, used, want)
				}
				bufs.mu.Lock()
				full := len(bufs.free[chunk])
				bufs.mu.Unlock()
				if (full == 1) != (want < chunk) {
					t.Errorf("part %d: %d bytes, full buffers still in pool = %d", n, want, full)
				}
				return nil
			}
			path, _ := env.file("sample.bin", size)
			job, err := en.Upload(UploadReq{Path: path})
			if err != nil {
				t.Fatal(err)
			}
			got := wait(t, en, job.ID)
			if got.State != StateCompleted || got.BytesDone != int64(size) || backend.putCalls.Load() != int64(got.PartsTotal) {
				t.Fatalf("upload state %s, bytes %d, PUTs %d: %s", got.State, got.BytesDone, backend.putCalls.Load(), got.Error)
			}
			if used := en.Stats().BufferBytes; used != 0 {
				t.Errorf("%d bytes still charged after completion", used)
			}
			bufs.mu.Lock()
			defer bufs.mu.Unlock()
			if len(bufs.free) != 1 || len(bufs.free[chunk]) != 1 || bufs.retained != chunk {
				t.Errorf("tail polluted the pool: %d sizes, %d bytes", len(bufs.free), bufs.retained)
			}
		})
	}
}

// Reusing a buffer must also release the pool's reference to its backing bytes.
func TestUploadPoolDropsBorrowedReferences(t *testing.T) {
	pool := bufStore{free: make(map[int64][][]byte)}
	pool.put(make([]byte, 16), 32)
	pool.put(make([]byte, 16), 32)
	before := pool.free[16]
	_ = pool.get(16)
	if pool.retained != 16 || before[1] != nil {
		t.Error("pool still references a borrowed buffer")
	}
	_ = pool.get(16)
	if pool.retained != 0 || len(pool.free) != 0 {
		t.Error("empty buffer size bucket was retained")
	}
}
