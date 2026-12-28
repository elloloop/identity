package observability

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestStopwatchTellsTheTimeSinceItStarted(t *testing.T) {
	t.Parallel()
	watch := StartStopwatch()
	first := watch.Elapsed()
	assert.GreaterOrEqual(t, first, time.Duration(0))
	assert.GreaterOrEqual(t, watch.Elapsed(), first, "it goes on running")

	hourAgo := Stopwatch{began: time.Now().Add(-time.Hour)}
	assert.InDelta(t, time.Hour.Seconds(), hourAgo.Elapsed().Seconds(), 60)
}
