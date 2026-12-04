package service

import (
	"container/heap"
	"container/list"
)

// boundedStore is a map of at most maxSize keys whose entries each expire at a
// time of their own. It is for in-memory trackers (a cooldown per recipient, a
// guess budget per address) that must not grow without bound and must not
// forget a live entry while an expired one is still held.
//
// When a new key arrives and the store is full it makes room in this order:
// entries past their expiry first, soonest expiring first, then the least
// recently used live entry. Both steps are O(log n), so no caller scans the
// map while holding its lock.
//
// A boundedStore is not safe for concurrent use; the tracker that owns it holds
// its own lock.
type boundedStore[V any] struct {
	maxSize int
	items   map[string]*storeEntry[V]
	// recency is every entry, the most recently used at the front.
	recency *list.List
	// byExpiry is every entry, the soonest to expire at the top.
	byExpiry expiryHeap[V]
}

type storeEntry[V any] struct {
	key         string
	value       V
	expiresAtMs int64
	element     *list.Element
	heapIndex   int
}

func newBoundedStore[V any](maxSize int) *boundedStore[V] {
	return &boundedStore[V]{maxSize: maxSize, items: make(map[string]*storeEntry[V]), recency: list.New()}
}

func (s *boundedStore[V]) len() int { return len(s.items) }

// peek returns the entry for key without counting as a use of it.
func (s *boundedStore[V]) peek(key string) (value V, expiresAtMs int64, ok bool) {
	e, ok := s.items[key]
	if !ok {
		return value, 0, false
	}
	return e.value, e.expiresAtMs, true
}

// put stores value under key until expiresAtMs and counts it as a use. A key
// the store does not hold yet first makes room, as the type describes.
func (s *boundedStore[V]) put(key string, value V, expiresAtMs, nowMs int64) {
	if e, ok := s.items[key]; ok {
		e.value = value
		e.expiresAtMs = expiresAtMs
		heap.Fix(&s.byExpiry, e.heapIndex)
		s.recency.MoveToFront(e.element)
		return
	}
	for len(s.items) >= s.maxSize && len(s.items) > 0 {
		if soonest := s.byExpiry.top(); soonest != nil && soonest.expiresAtMs <= nowMs {
			s.remove(soonest)
			continue
		}
		s.remove(s.recency.Back().Value.(*storeEntry[V]))
	}
	e := &storeEntry[V]{key: key, value: value, expiresAtMs: expiresAtMs}
	e.element = s.recency.PushFront(e)
	heap.Push(&s.byExpiry, e)
	s.items[key] = e
}

// delete forgets key, if the store holds it.
func (s *boundedStore[V]) delete(key string) {
	if e, ok := s.items[key]; ok {
		s.remove(e)
	}
}

func (s *boundedStore[V]) remove(e *storeEntry[V]) {
	heap.Remove(&s.byExpiry, e.heapIndex)
	s.recency.Remove(e.element)
	delete(s.items, e.key)
}

// expiryHeap orders entries by expiry, soonest first, and keeps each entry's
// position in it so an update or a removal costs O(log n).
type expiryHeap[V any] []*storeEntry[V]

func (h expiryHeap[V]) Len() int           { return len(h) }
func (h expiryHeap[V]) Less(i, j int) bool { return h[i].expiresAtMs < h[j].expiresAtMs }
func (h expiryHeap[V]) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}

func (h *expiryHeap[V]) Push(x any) {
	e := x.(*storeEntry[V])
	e.heapIndex = len(*h)
	*h = append(*h, e)
}

func (h *expiryHeap[V]) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return e
}

func (h expiryHeap[V]) top() *storeEntry[V] {
	if len(h) == 0 {
		return nil
	}
	return h[0]
}
