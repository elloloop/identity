package service

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func storeKeys(s *boundedStore[int]) map[string]bool {
	keys := map[string]bool{}
	for k := range s.items {
		keys[k] = true
	}
	return keys
}

// Updating a key moves its expiry and counts as a use, and neither the heap
// nor the recency list is left holding a stale entry.
func TestBoundedStore_UpdatesAKeyInPlace(t *testing.T) {
	s := newBoundedStore[int](2)
	s.put("a", 1, 100, 0)
	s.put("b", 2, 200, 0)
	s.put("a", 3, 300, 0)
	assert.Equal(t, 2, s.len())
	v, exp, ok := s.peek("a")
	assert.True(t, ok)
	assert.Equal(t, 3, v)
	assert.EqualValues(t, 300, exp)

	s.put("c", 4, 400, 0)
	assert.Equal(t, map[string]bool{"a": true, "c": true}, storeKeys(s), "b was the least recently used")
}

// Entries past their expiry go first, soonest first, before any live entry.
func TestBoundedStore_ExpiredGoBeforeLive(t *testing.T) {
	s := newBoundedStore[int](3)
	s.put("late", 1, 1000, 0)
	s.put("soon", 2, 10, 0)
	s.put("sooner", 3, 5, 0)
	s.put("new", 4, 2000, 100)
	assert.Equal(t, map[string]bool{"late": true, "soon": true, "new": true}, storeKeys(s),
		"only one entry is dropped to make room, the one that expired soonest")
	s.put("newer", 5, 2000, 100)
	assert.Equal(t, map[string]bool{"late": true, "new": true, "newer": true}, storeKeys(s))
}

// Many keys at a bound never exceed it, and the structures stay in step.
func TestBoundedStore_NeverExceedsItsSize(t *testing.T) {
	s := newBoundedStore[int](50)
	for i := range 1000 {
		s.put(fmt.Sprint("k", i), i, int64(10_000+i), int64(i))
		assert.LessOrEqual(t, s.len(), 50)
		assert.Equal(t, s.len(), s.recency.Len())
		assert.Equal(t, s.len(), len(s.byExpiry))
	}
	_, _, ok := s.peek("k999")
	assert.True(t, ok)
}
