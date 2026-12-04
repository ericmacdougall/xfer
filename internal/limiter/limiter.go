// Package limiter is a shared token-bucket bandwidth limiter that can be changed live.
package limiter

import (
	"context"
	"io"
	"sync"
	"time"
)

type Limiter struct {
	mu     sync.Mutex
	rate   float64 // bytes per second; 0 means unlimited
	burst  float64
	tokens float64
	last   time.Time
}

func New(bytesPerSec, burst int64) *Limiter {
	l := &Limiter{}
	l.Set(bytesPerSec, burst)
	return l
}

// Set changes the rate live. rate 0 disables limiting.
func (l *Limiter) Set(bytesPerSec, burst int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rate = float64(bytesPerSec)
	if burst <= 0 {
		burst = bytesPerSec / 10
	}
	if burst < 1 {
		burst = 1
	}
	l.burst = float64(burst)
	l.tokens = l.burst
	l.last = time.Now()
}

func (l *Limiter) Rate() int64 { l.mu.Lock(); defer l.mu.Unlock(); return int64(l.rate) }

// take reserves up to want bytes (at most burst) and returns how many were granted and how long to wait first.
func (l *Limiter) take(want int) (int, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rate <= 0 {
		return want, 0
	}
	now := time.Now()
	l.tokens += now.Sub(l.last).Seconds() * l.rate
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
	l.last = now
	n := float64(want)
	if n > l.burst {
		n = l.burst
	}
	l.tokens -= n // may go negative: that is the debt we wait out
	var wait time.Duration
	if l.tokens < 0 {
		wait = time.Duration(-l.tokens / l.rate * float64(time.Second))
	}
	return int(n), wait
}

// WaitN blocks until n bytes may be sent.
func (l *Limiter) WaitN(ctx context.Context, n int) error {
	for n > 0 {
		g, wait := l.take(n)
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
		n -= g
	}
	return ctx.Err()
}

type reader struct {
	ctx context.Context
	l   *Limiter
	r   io.Reader
}

func (l *Limiter) Reader(ctx context.Context, r io.Reader) io.Reader {
	return &reader{ctx, l, r}
}

func (r *reader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if lim := r.l.Rate(); lim > 0 && int64(len(p)) > lim/10+1 {
		p = p[:lim/10+1] // keep sleeps short so cancel and rate changes take effect quickly
	}
	n, err := r.r.Read(p)
	if n > 0 {
		if werr := r.l.WaitN(r.ctx, n); werr != nil {
			return n, werr
		}
	}
	return n, err
}
