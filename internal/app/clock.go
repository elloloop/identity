package app

import (
	"time"

	"github.com/elloloop/identity/internal/identity"
)

// clocked is a clock for the packages that take a time and not milliseconds.
func clocked(now func() int64) func() time.Time {
	return func() time.Time { return time.UnixMilli(now()).UTC() }
}

// clock is the clock of the host, or the server's own where the host gave
// none.
func (d Deps) clock() func() time.Time {
	if d.Clock != nil {
		return d.Clock
	}
	return clocked(identity.NowMs)
}
