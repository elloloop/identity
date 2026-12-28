package observability

import "time"

// Stopwatch tells how long something took. It runs on the machine's own clock
// and not on the server's, which a host may set: a duration that is measured
// is real time.
type Stopwatch struct {
	began time.Time
}

// StartStopwatch starts a stopwatch.
func StartStopwatch() Stopwatch { return Stopwatch{began: time.Now()} }

// Elapsed is the time since the stopwatch started.
func (w Stopwatch) Elapsed() time.Duration { return time.Since(w.began) }
