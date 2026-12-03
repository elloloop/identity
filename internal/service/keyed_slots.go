package service

import "sync"

// keyedSlots bounds how many things hold a slot at once per key, so one key
// that stalls can take no more than its own share of what the keys draw on
// together. It never blocks: a key with every slot held is refused at once,
// since a caller that waited would hold the larger pool's slot while it did.
type keyedSlots struct {
	mu   sync.Mutex
	max  int
	held map[string]int
}

func newKeyedSlots(maxPerKey int) *keyedSlots {
	return &keyedSlots{max: maxPerKey, held: map[string]int{}}
}

// acquire takes a slot for key and returns the function that gives it back,
// or false when key already holds its share. The key is forgotten once its
// last slot is back, so the map holds only the keys in flight.
func (s *keyedSlots) acquire(key string) (release func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held[key] >= s.max {
		return nil, false
	}
	s.held[key]++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.held[key]--; s.held[key] <= 0 {
				delete(s.held, key)
			}
		})
	}, true
}
