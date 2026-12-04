// Package retry implements capped exponential backoff with full jitter.
package retry

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"
)

type Policy struct {
	Base     time.Duration
	Max      time.Duration
	Attempts int // total tries, including the first
}

var Default = Policy{Base: 500 * time.Millisecond, Max: 30 * time.Second, Attempts: 8}

// Delay returns a full-jitter delay for the given zero-based retry number: uniform in [0, min(Max, Base*2^n)].
func (p Policy) Delay(retry int) time.Duration {
	c := p.Max
	if retry < 40 {
		if v := p.Base << uint(retry); v > 0 && v < c {
			c = v
		}
	}
	if c <= 0 {
		return 0
	}
	return time.Duration(randN(int64(c) + 1))
}

// randN returns a uniform value in [0, n); a variable so tests can use a seeded or extreme source.
var randN = rand.Int64N

type permanent struct{ error }

func (p permanent) Unwrap() error { return p.error }

// Permanent marks an error as not worth retrying.
func Permanent(err error) error { return permanent{err} }

// AfterError carries a server-requested minimum wait (Retry-After).
type AfterError struct {
	Err   error
	After time.Duration
}

func (a AfterError) Error() string { return a.Err.Error() }
func (a AfterError) Unwrap() error { return a.Err }

func IsPermanent(err error) bool { var p permanent; return errors.As(err, &p) }

// Do runs fn until it succeeds, returns a Permanent error, ctx ends, or attempts run out.
func Do(ctx context.Context, p Policy, fn func(attempt int) error) error {
	if p.Attempts < 1 {
		p.Attempts = 1
	}
	var err error
	for a := 0; a < p.Attempts; a++ {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err = fn(a); err == nil {
			return nil
		}
		if IsPermanent(err) || a == p.Attempts-1 {
			break
		}
		d := p.Delay(a)
		var ae AfterError
		if errors.As(err, &ae) && ae.After > d {
			d = ae.After
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return errors.Join(ctx.Err(), err)
		case <-t.C:
		}
	}
	var p2 permanent
	if errors.As(err, &p2) {
		return p2.error
	}
	return err
}
