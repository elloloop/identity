package service

import (
	"container/list"
	"sync"
	"time"
)

// expiringCache holds at most bound values by string key, each dropped ttl after
// it was stored. It is for values that hold a project's decrypted secret: how
// long and how many of them stay in memory is bounded whether or not anything
// asks for them again, which is all a deleted project's entry has to go on.
//
// Entries are kept in the order they were stored, so the oldest, which expires
// first, is always the one at the back. A value is not refreshed by being read:
// a project in use is rebuilt once per ttl, which costs one decryption.
// A ttl of zero or less stores nothing, so every lookup misses.
type expiringCache[V any] struct {
	ttl   time.Duration
	bound int
	now   func() time.Time

	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List // front = newest
}

type expiringEntry[V any] struct {
	key      string
	value    V
	expireAt time.Time
}

// newExpiringCache returns a cache of at most bound entries living ttl. A bound
// of zero or less falls back to defaultProjectResolutionCacheMaxEntries, the
// bound of the project-resolution cache, so a misconfigured bound can never
// make the cache unbounded.
func newExpiringCache[V any](ttl time.Duration, bound int) *expiringCache[V] {
	if bound <= 0 {
		bound = defaultProjectResolutionCacheMaxEntries
	}
	return &expiringCache[V]{
		ttl:     ttl,
		bound:   bound,
		now:     time.Now,
		entries: make(map[string]*list.Element),
		order:   list.New(),
	}
}

// get returns the unexpired value stored under key.
func (c *expiringCache[V]) get(key string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropExpired()
	el, ok := c.entries[key]
	if !ok {
		var zero V
		return zero, false
	}
	return el.Value.(*expiringEntry[V]).value, true
}

// put stores value under key, replacing what was there, and drops the oldest
// entries beyond the bound.
func (c *expiringCache[V]) put(key string, value V) {
	if c.ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.removeKey(key)
	c.dropExpired()
	c.entries[key] = c.order.PushFront(&expiringEntry[V]{key: key, value: value, expireAt: now.Add(c.ttl)})
	for c.order.Len() > c.bound {
		c.remove(c.order.Back())
	}
}

// drop drops key's entry, if it has one.
func (c *expiringCache[V]) drop(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removeKey(key)
}

// size is the number of entries held, expired ones not yet dropped included.
func (c *expiringCache[V]) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// dropExpired removes every expired entry. The caller holds c.mu.
func (c *expiringCache[V]) dropExpired() {
	now := c.now()
	for back := c.order.Back(); back != nil && !back.Value.(*expiringEntry[V]).expireAt.After(now); back = c.order.Back() {
		c.remove(back)
	}
}

// removeKey drops key's entry. The caller holds c.mu.
func (c *expiringCache[V]) removeKey(key string) {
	if el, ok := c.entries[key]; ok {
		c.remove(el)
	}
}

// remove drops el from both the list and the index. The caller holds c.mu.
func (c *expiringCache[V]) remove(el *list.Element) {
	c.order.Remove(el)
	delete(c.entries, el.Value.(*expiringEntry[V]).key)
}
