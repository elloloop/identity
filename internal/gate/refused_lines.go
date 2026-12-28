package gate

import "sync"

// Whoever is signed in can be refused as often as they send a request, and each refusal is a line in a list that people
// read and the database keeps. So one caller has linesAMinute of them in one list within a minute, from one server. That
// is more than the calls there are about one tenant, so whoever tries each of them once is in the list with all. The
// refusals after those are counted, and are in the log, like every other.
const (
	linesAMinute = 200
	minuteMs     = 60_000
)

// lineOf is whose lines are counted together: one caller's in the list of a project or, of that, of one tenant. Each
// tenant has its own, so nobody hides from its admins what they try there by being refused often somewhere else.
type lineOf struct{ projectID, tenantID, actor string }

// refusedLines counts the lines of the minute that runs.
type refusedLines struct {
	mu      sync.Mutex
	sinceMs int64
	written map[lineOf]int
}

// take says whether one more line is written, and counts it. A minute that is over takes everybody's count with it, so
// that nothing is kept of whoever called once. So does a clock that was set back, or no line would be written until it
// has caught up.
func (r *refusedLines) take(of lineOf, nowMs int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.written == nil || nowMs-r.sinceMs >= minuteMs || nowMs < r.sinceMs {
		r.sinceMs, r.written = nowMs, map[lineOf]int{}
	}
	if r.written[of] >= linesAMinute {
		return false
	}
	r.written[of]++
	return true
}
