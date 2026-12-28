package app

import (
	"context"
	"sync"
	"time"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
)

// windows counts tries under a key within a window of time. Each length of window that is asked for has its own count,
// as the length is a project's to choose. The counts are of one server.
type windows struct {
	now func() int64

	mu       sync.Mutex
	byLength map[int64]service.Tally
}

func newWindows(now func() int64) *windows {
	return &windows{now: now, byLength: map[int64]service.Tally{}}
}

// Allow takes one try of the most a key has in a window of that length.
func (w *windows) Allow(ctx context.Context, key string, most int, windowMs int64) (bool, error) {
	return w.take(ctx, key, 1, most, windowMs), nil
}

// take takes n tries at once, all or none, and says whether they were left. A most or a windowMs of 0 is no limit, as
// in the settings.
func (w *windows) take(ctx context.Context, key string, n, most int, windowMs int64) bool {
	if most == 0 || windowMs == 0 {
		return true
	}
	return w.tally(windowMs).Take(counted(ctx, key), n, most, w.now())
}

// tally is the count of one length of window. There are few lengths, as a project chooses whole seconds within the
// host's range.
func (w *windows) tally(windowMs int64) service.Tally {
	w.mu.Lock()
	defer w.mu.Unlock()
	t, ok := w.byLength[windowMs]
	if !ok {
		t = service.NewTally(windowMs)
		w.byLength[windowMs] = t
	}
	return t
}

// giveBack returns one try that take gave.
func (w *windows) giveBack(ctx context.Context, key string, windowMs int64) {
	w.mu.Lock()
	t, ok := w.byLength[windowMs]
	w.mu.Unlock()
	if ok {
		t.GiveBack(counted(ctx, key), w.now())
	}
}

// counted is a key within the project of the context, so that one project's tries never hold back another's.
func counted(ctx context.Context, key string) string {
	return identity.ProjectOf(ctx).ID + "\x00" + key
}

// keyed is one limit: its name, and how many fit in how long.
type keyed struct {
	windows *windows
	name    string
	size    func(ctx context.Context) (most int, windowMs int64)
}

// Allow takes n of what a key has left under this limit, all or none.
func (k keyed) Allow(ctx context.Context, key string, n int) (bool, error) {
	most, windowMs := k.size(ctx)
	return k.windows.take(ctx, k.name+"\x00"+key, n, most, windowMs), nil
}

// fixed is the size of a limit that the host sets and no project changes.
func fixed(most int, window time.Duration) func(context.Context) (int, int64) {
	return func(context.Context) (int, int64) { return most, window.Milliseconds() }
}
