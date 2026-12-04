package engine

import (
	"context"
	"sync"
)

// wsem is a resizable weighted semaphore. It backs both the worker pool (weight 1) and the buffer-memory budget (weight = bytes).
type wsem struct {
	mu    sync.Mutex
	limit int64
	used  int64
	peak  int64
	ch    chan struct{} // closed and replaced on every release/resize
}

func newSem(limit int64) *wsem { return &wsem{limit: limit, ch: make(chan struct{})} }

func (s *wsem) acquire(ctx context.Context, n int64) error {
	for {
		s.mu.Lock()
		if n > s.limit && s.used == 0 { // never deadlock on an oversized request when idle
			s.used += n
			if s.used > s.peak {
				s.peak = s.used
			}
			s.mu.Unlock()
			return nil
		}
		if s.used+n <= s.limit {
			s.used += n
			if s.used > s.peak {
				s.peak = s.used
			}
			s.mu.Unlock()
			return nil
		}
		ch := s.ch
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

func (s *wsem) release(n int64) {
	s.mu.Lock()
	s.used -= n
	old := s.ch
	s.ch = make(chan struct{})
	s.mu.Unlock()
	close(old)
}

func (s *wsem) resize(limit int64) {
	s.mu.Lock()
	s.limit = limit
	old := s.ch
	s.ch = make(chan struct{})
	s.mu.Unlock()
	close(old)
}

func (s *wsem) peakUsed() int64 { s.mu.Lock(); defer s.mu.Unlock(); return s.peak }
func (s *wsem) inUse() int64    { s.mu.Lock(); defer s.mu.Unlock(); return s.used }
