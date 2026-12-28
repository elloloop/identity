package session

import (
	"cmp"
	"maps"
	"slices"
	"sync"
)

// noteAgainMs is how long the same refusal of the same session is written once.
const noteAgainMs = 10 * 60 * 1000

// notedMost is how many are remembered. Past it the oldest half is forgotten, so a flood costs lines and no memory.
const notedMost = 10_000

// noted remembers which refusals were written lately, on this replica.
type noted struct {
	mu   sync.Mutex
	seen map[string]int64
}

// first says whether key was not written within noteAgainMs before nowMs, and remembers it.
func (n *noted) first(key string, nowMs int64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if at, there := n.seen[key]; there && nowMs-at < noteAgainMs {
		return false
	}
	if len(n.seen) >= notedMost {
		n.shrink(nowMs)
	}
	n.seen[key] = nowMs
	return true
}

// shrink forgets what is too old to matter, and at least half of all: where that is not enough, the oldest go. Whoever
// calls it holds the lock.
func (n *noted) shrink(nowMs int64) {
	most := len(n.seen) / 2
	maps.DeleteFunc(n.seen, func(_ string, at int64) bool { return nowMs-at >= noteAgainMs })
	if len(n.seen) <= most {
		return
	}
	oldest := slices.SortedFunc(maps.Keys(n.seen), func(a, b string) int { return cmp.Compare(n.seen[a], n.seen[b]) })
	for _, key := range oldest[:len(oldest)-most] {
		delete(n.seen, key)
	}
}
