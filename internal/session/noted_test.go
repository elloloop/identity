package session

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNotedFirst(t *testing.T) {
	t.Parallel()
	const now = openingStart

	t.Run("once in ten minutes for each key", func(t *testing.T) {
		t.Parallel()
		n := &noted{seen: map[string]int64{}}
		assert.True(t, n.first("alice", now))
		assert.False(t, n.first("alice", now))
		assert.True(t, n.first("bob", now), "another key")
		assert.False(t, n.first("alice", now+noteAgainMs-1))
		assert.True(t, n.first("alice", now+noteAgainMs))
		assert.False(t, n.first("alice", now+noteAgainMs+1), "it counts from the last time it was written")
	})

	t.Run("a refusal that is asked for again and again does not put off the next line", func(t *testing.T) {
		t.Parallel()
		n := &noted{seen: map[string]int64{}}
		written := 0
		for at := now; at < now+3*noteAgainMs; at += 1000 {
			if n.first("alice", at) {
				written++
			}
		}
		assert.Equal(t, 3, written)
	})

	t.Run("it holds no more than the most, and forgets the oldest", func(t *testing.T) {
		t.Parallel()
		n := &noted{seen: map[string]int64{}}
		for i := range 3 * notedMost {
			assert.True(t, n.first(strconv.Itoa(i), now+int64(i/100)))
			assert.LessOrEqual(t, len(n.seen), notedMost)
		}
		last := 3*notedMost - 1
		assert.False(t, n.first(strconv.Itoa(last), now+int64(last/100)), "the newest is remembered")
		assert.True(t, n.first("0", now+int64(last/100)), "the oldest is not")
	})

	t.Run("those past their time go before any that still counts", func(t *testing.T) {
		t.Parallel()
		n := &noted{seen: map[string]int64{}}
		for i := range notedMost {
			at := now
			if i%2 == 0 {
				at += noteAgainMs
			}
			assert.True(t, n.first(strconv.Itoa(i), at))
		}
		later := now + noteAgainMs + 1
		assert.True(t, n.first("one more", later))
		assert.False(t, n.first("0", later))
		assert.True(t, n.first("1", later))
	})

	t.Run("one of many at once is the first", func(t *testing.T) {
		t.Parallel()
		n := &noted{seen: map[string]int64{}}
		var first atomic.Int64
		var all sync.WaitGroup
		start := make(chan struct{})
		for range 50 {
			all.Add(1)
			go func() {
				defer all.Done()
				<-start
				if n.first("alice", now) {
					first.Add(1)
				}
			}()
		}
		close(start)
		all.Wait()
		assert.EqualValues(t, 1, first.Load())
	})
}
