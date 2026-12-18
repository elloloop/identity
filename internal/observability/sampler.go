package observability

import (
	"sync"
	"time"
)

// WindowSampler thins a flood of log lines per key: in each window it admits a
// key's first initial lines, then every thereafter-th. Each key counts on its
// own, so a flood of one cannot spend another's budget.
type WindowSampler[K comparable] struct {
	now    func() time.Time
	window time.Duration
	mu     sync.Mutex
	counts map[K]*windowCount
}

type windowCount struct {
	start time.Time
	n     int
}

// NewWindowSampler returns a sampler counting in windows of window, timed by
// now.
func NewWindowSampler[K comparable](now func() time.Time, window time.Duration) *WindowSampler[K] {
	return &WindowSampler[K]{now: now, window: window, counts: map[K]*windowCount{}}
}

// Admit reports whether the next line of key is to be written.
func (s *WindowSampler[K]) Admit(key K, initial, thereafter int) bool {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.counts[key]
	if w == nil || now.Sub(w.start) >= s.window {
		w = &windowCount{start: now}
		s.counts[key] = w
	}
	w.n++
	return w.n <= initial || (w.n-initial)%thereafter == 0
}
