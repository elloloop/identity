//go:build e2e || load

package ways

import (
	"sync"
	"time"
)

// Span is a length of time in a journey.
type Span = time.Duration

// Day is a day of a journey.
const Day = 24 * time.Hour

// Clock is the time everything in a World reads: the service, the certificates of the servers outside, the signatures
// of the people's devices and the codes of their authenticators. It stands still until Pass, unless it Runs.
type Clock struct {
	mu   sync.Mutex
	now  time.Time
	runs time.Time // Since when it runs, by the machine's clock. None while it stands still.
}

// newClock starts at a fixed noon on a Tuesday, so a journey that fails does so on every day.
func newClock() *Clock {
	return &Clock{now: time.Date(2031, time.March, 4, 12, 0, 0, 0, time.UTC)}
}

// Now is the time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.runs.IsZero() {
		return c.now
	}
	return c.now.Add(time.Since(c.runs))
}

// Runs has the clock move on by itself from now on, as a server's does. A journey that measures how long an answer takes
// needs it: on a clock that stands still every answer took no time, so the service has none to make up for.
func (c *Clock) Runs() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.runs.IsZero() {
		c.runs = time.Now()
	}
}

// Pass moves the clock on.
func (c *Clock) Pass(d Span) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}
