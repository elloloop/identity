package service

import (
	"sync"
	"time"
)

// keyCooldown admits one event per key per cooldown window: a transactional
// email or a phone code per recipient, so an unauthenticated caller cannot
// bomb an inbox or burn the delivery budget. The cooldown is the caller's, so
// each project holds its own, and so does the memory: every project's keys are
// held in a store of its own (projectStores), so a project that fills its store
// forgets only its own keys.
//
// The tracker is in-memory and per-replica. At N replicas this allows up to
// N events per cooldown window per key — orders of magnitude better than
// unbounded. A shared store (Redis) is the natural upgrade once
// rate-limiting infrastructure lands.
//
// Each key is stored with the window it was admitted under, so when a store is
// full it forgets keys whose window has passed (they hold nothing back) before
// any other, then the least recently used, and never a live key while an
// expired one is held (boundedStore).
type keyCooldown struct {
	mu sync.Mutex
	// lastMs is, for each project, the time each key was last admitted; a key
	// expires when its window does.
	lastMs *projectStores[int64]
}

// newKeyCooldown returns a tracker holding at most keysPerProject keys for each
// project; zero selects the default.
func newKeyCooldown(keysPerProject int) *keyCooldown {
	return newKeyCooldownWithLimits(keysPerProject, 0)
}

// newKeyCooldownWithLimits also bounds the projects tracked at once; zero
// selects the default for either.
func newKeyCooldownWithLimits(keysPerProject, projects int) *keyCooldown {
	return &keyCooldown{lastMs: newProjectStores[int64](keysPerProject, projects)}
}

// allow returns true and records the event. Returns false if key was
// admitted within the cooldown window. A zero or negative cooldown disables
// the cooldown entirely.
func (t *keyCooldown) allow(projectID, key string, cooldown time.Duration, nowMs int64) bool {
	return t.allowAll(projectID, nowMs, cooldown, key)
}

// cooldownWindow is one key an event counts against, and how long the key
// holds back the next.
type cooldownWindow struct {
	key      string
	cooldown time.Duration
}

// allowAll admits one event that counts against every key: it returns true
// and records the event under each only when none was admitted within the
// cooldown window, so a refusal spends none of them. An empty key is not
// counted.
func (t *keyCooldown) allowAll(projectID string, nowMs int64, cooldown time.Duration, keys ...string) bool {
	windows := make([]cooldownWindow, len(keys))
	for i, key := range keys {
		windows[i] = cooldownWindow{key: key, cooldown: cooldown}
	}
	return t.allowWindows(projectID, nowMs, windows...)
}

// allowWindows admits one event that counts against every window, each with
// its own cooldown: it returns true and records the event under each key only
// when none holds it back, so a refusal spends none of them. An empty key, and
// a window whose cooldown is zero or negative, are not counted. The keys are
// the project's: the same key in another project is another key.
func (t *keyCooldown) allowWindows(projectID string, nowMs int64, windows ...cooldownWindow) bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if keys := t.lastMs.existing(projectID); keys != nil {
		for _, w := range windows {
			if w.key == "" || w.cooldown <= 0 {
				continue
			}
			if last, _, ok := keys.peek(w.key); ok && nowMs-last < w.cooldown.Milliseconds() {
				return false
			}
		}
	}
	var keys *boundedStore[int64]
	for _, w := range windows {
		if w.key == "" || w.cooldown <= 0 {
			continue
		}
		if keys == nil {
			keys = t.lastMs.forProject(projectID)
		}
		keys.put(w.key, nowMs, nowMs+w.cooldown.Milliseconds(), nowMs)
	}
	return true
}
