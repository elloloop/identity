package app

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// servedAtOnce makes this many tries under one key in each project, all let go at one moment, and returns how many of
// each project passed.
func servedAtOnce(w *windows, tries, most int, projects ...context.Context) []int64 {
	passed := make([]atomic.Int64, len(projects))
	start := make(chan struct{})
	var group sync.WaitGroup
	for i, ctx := range projects {
		for range tries {
			group.Go(func() {
				<-start
				if w.take(ctx, "alice", 1, most, servedMinuteMs) {
					passed[i].Add(1)
				}
			})
		}
	}
	close(start)
	group.Wait()
	counts := make([]int64, len(projects))
	for i := range passed {
		counts[i] = passed[i].Load()
	}
	return counts
}

func TestServedLimitsHoldUnderManyAtOnce(t *testing.T) {
	t.Parallel()

	t.Run("no more than the limit pass", func(t *testing.T) {
		t.Parallel()
		w, _ := servedWindows()
		acme := servedIn(t, "acme")
		assert.Equal(t, []int64{10}, servedAtOnce(w, 200, 10, acme))
		assert.Equal(t, []int64{0}, servedAtOnce(w, 200, 10, acme))

		w.giveBack(acme, "alice", servedMinuteMs)
		assert.Equal(t, []int64{1}, servedAtOnce(w, 200, 10, acme), "one that is given back lets one in")
	})

	t.Run("two projects never meet", func(t *testing.T) {
		t.Parallel()
		w, _ := servedWindows()
		assert.Equal(t, []int64{10, 10}, servedAtOnce(w, 200, 10, servedIn(t, "acme"), servedIn(t, "beta")))
	})

	// Whoever makes up a new key for each try does not fill the memory of the server. A key that is forgotten is let in
	// again, and nothing but a try of its own makes it known again. So at least as many are let in again as came beyond
	// the most that are remembered.
	t.Run("no more keys are remembered than the size that was said", func(t *testing.T) {
		t.Parallel()
		const mostKeys, beyond = 100_000, 20
		w, _ := servedWindows()
		acme := servedIn(t, "acme")
		for i := range mostKeys + beyond {
			require.True(t, w.take(acme, strconv.Itoa(i), 1, 1, servedMinuteMs))
		}
		again := 0
		for i := range mostKeys + beyond {
			if w.take(acme, strconv.Itoa(i), 1, 1, servedMinuteMs) {
				again++
			}
		}
		assert.GreaterOrEqual(t, again, beyond)
		assert.Less(t, again, mostKeys/2, "and those that fit are")
	})
}
