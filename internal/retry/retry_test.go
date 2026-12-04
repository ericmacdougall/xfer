package retry

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBackoffBoundsAndJitter(t *testing.T) {
	p := Policy{Base: 100 * time.Millisecond, Max: 5 * time.Second, Attempts: 20}
	seen := map[time.Duration]bool{}
	for a := 0; a < 12; a++ {
		for i := 0; i < 50; i++ {
			d := p.Delay(a)
			cap := p.Base << uint(a)
			if cap > p.Max || cap <= 0 {
				cap = p.Max
			}
			if d < 0 || d > cap {
				t.Fatalf("attempt %d delay %v exceeds cap %v", a, d, cap)
			}
			seen[d] = true
		}
	}
	if len(seen) < 100 {
		t.Fatalf("no jitter: only %d distinct delays", len(seen))
	}
}

func TestDoRetriesThenSucceeds(t *testing.T) {
	n := 0
	err := Do(context.Background(), Policy{Base: time.Millisecond, Max: 5 * time.Millisecond, Attempts: 5}, func(int) error {
		n++
		if n < 3 {
			return errors.New("transient")
		}
		return nil
	})
	if err != nil || n != 3 {
		t.Fatal(err, n)
	}
}

func TestPermanentStopsImmediately(t *testing.T) {
	n := 0
	err := Do(context.Background(), Policy{Base: time.Millisecond, Max: time.Millisecond, Attempts: 5}, func(int) error {
		n++
		return Permanent(errors.New("bad request"))
	})
	if n != 1 || err == nil {
		t.Fatal(n, err)
	}
}

func TestGivesUpAfterAttempts(t *testing.T) {
	n := 0
	err := Do(context.Background(), Policy{Base: time.Millisecond, Max: time.Millisecond, Attempts: 4}, func(int) error { n++; return errors.New("x") })
	if n != 4 || err == nil {
		t.Fatal(n, err)
	}
}

func TestContextCancelStopsSleep(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := Do(ctx, Policy{Base: 10 * time.Second, Max: 10 * time.Second, Attempts: 5}, func(int) error { return errors.New("x") })
	if err == nil || time.Since(start) > time.Second {
		t.Fatal("did not stop on cancel", err, time.Since(start))
	}
}

func TestRetryAfterHonoured(t *testing.T) {
	n := 0
	start := time.Now()
	Do(context.Background(), Policy{Base: time.Millisecond, Max: time.Second, Attempts: 2}, func(int) error {
		n++
		if n == 1 {
			return AfterError{Err: errors.New("429"), After: 150 * time.Millisecond}
		}
		return nil
	})
	if time.Since(start) < 140*time.Millisecond {
		t.Fatal("Retry-After ignored")
	}
}
