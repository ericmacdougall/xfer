package retry

import (
	"math/rand/v2"
	"testing"
	"time"
)

func withRand(t *testing.T, f func(int64) int64) {
	old := randN
	randN = f
	t.Cleanup(func() { randN = old })
}

// With the random source pinned to its maximum, Delay is exactly the ceiling, which must double per retry
// until it reaches Max.
func TestBackoffCeilingDoublesEachRetry(t *testing.T) {
	withRand(t, func(n int64) int64 { return n - 1 })
	p := Policy{Base: 10 * time.Millisecond, Max: 1 * time.Second}
	want := []time.Duration{10, 20, 40, 80, 160, 320, 640, 1000, 1000}
	for r, w := range want {
		if d := p.Delay(r); d != w*time.Millisecond {
			t.Fatalf("Delay(%d) at max jitter = %v, want %v", r, d, w*time.Millisecond)
		}
	}
}

// Full jitter: a seeded source must produce delays across the whole [0, ceiling] range, well above half.
func TestJitterSpansFullCeiling(t *testing.T) {
	src := rand.New(rand.NewPCG(1, 2))
	withRand(t, src.Int64N)
	p := Policy{Base: time.Second, Max: time.Second}
	above := 0
	for i := 0; i < 200; i++ {
		d := p.Delay(3)
		if d < 0 || d > time.Second {
			t.Fatalf("delay %v outside [0, 1s]", d)
		}
		if d > 3*time.Second/4 {
			above++
		}
	}
	if above < 20 { // expected ~50 of 200 for a uniform draw
		t.Fatalf("only %d of 200 delays above 3/4 of the ceiling: jitter range truncated", above)
	}
}
