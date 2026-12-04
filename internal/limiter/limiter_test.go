package limiter

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"
)

func TestRateIsHonoured(t *testing.T) {
	l := New(1_000_000, 100_000) // 1 MB/s, 100 kB burst
	r := l.Reader(context.Background(), bytes.NewReader(make([]byte, 1_500_000)))
	start := time.Now()
	n, err := io.Copy(io.Discard, r)
	el := time.Since(start).Seconds()
	if err != nil || n != 1_500_000 {
		t.Fatal(err, n)
	}
	// 1.5MB at 1MB/s with 0.1MB burst is about 1.4s; allow generous window both ways
	if el < 1.2 || el > 2.2 {
		t.Fatalf("elapsed %.2fs, rate not honoured", el)
	}
}

func TestUnlimitedIsFast(t *testing.T) {
	l := New(0, 0)
	start := time.Now()
	io.Copy(io.Discard, l.Reader(context.Background(), bytes.NewReader(make([]byte, 50<<20))))
	if time.Since(start) > time.Second {
		t.Fatal("unlimited limiter throttled")
	}
}

func TestCancelUnblocks(t *testing.T) {
	l := New(10, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := io.Copy(io.Discard, l.Reader(ctx, bytes.NewReader(make([]byte, 10000))))
	if err == nil {
		t.Fatal("expected ctx error")
	}
}

func TestSetRateLive(t *testing.T) {
	l := New(10, 10)
	l.Set(0, 0)
	start := time.Now()
	io.Copy(io.Discard, l.Reader(context.Background(), bytes.NewReader(make([]byte, 1<<20))))
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("Set(0) did not lift limit")
	}
}
