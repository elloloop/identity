//go:build e2e || load

package ways

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/refusal"
)

func TestAtOnceReleasesTogether(t *testing.T) {
	t.Parallel()
	t.Run("a hundred", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			const n = 100
			var here sync.WaitGroup
			here.Add(n)
			squares := AtOnce(&World{T: t}, n, func(i int) int {
				here.Done()
				here.Wait() // Each goes on only once all are under way.
				return i * i
			})
			assert.Len(t, squares, n)
			for i, square := range squares {
				assert.Equal(t, i*i, square, "number %d", i)
			}
		})
	})
	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, AtOnce(&World{T: t}, 0, func(i int) int { return i }))
	})

	tests := map[string]struct {
		// third is what number 2 of 4 does, and held is closed when the others are judged.
		third func(held <-chan struct{})
		wrong string
		// ends says whether AtOnce comes back.
		ends bool
	}{
		"one that panics":      {func(<-chan struct{}) { panic("too much") }, "number 2 of 4 panicked: too much", true},
		"one that ends early":  {func(<-chan struct{}) { runtime.Goexit() }, "number 2 of 4 ended before it was done", true},
		"one that never ends":  {func(held <-chan struct{}) { <-held }, "1 of 4 still run after 30s: numbers [2]", false},
		"one that takes a bit": {func(<-chan struct{}) { time.Sleep(atOnceWithin - time.Second) }, "", true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				held := make(chan struct{})
				defer close(held)
				var out []string
				own := failing(t, func(own *worldT) {
					out = AtOnce(&World{T: own}, 4, func(i int) string {
						if i == 2 {
							test.third(held)
						}
						return "done"
					})
				})
				if test.wrong == "" {
					assert.Empty(t, own.told())
				} else {
					assert.Contains(t, own.told(), test.wrong)
				}
				if !test.ends {
					assert.Nil(t, out, "a journey ends there")
					return
				}
				assert.Len(t, out, 4)
				assert.Equal(t, []string{"done", "done"}, out[:2], "the others are not kept from what they do")
				assert.Equal(t, "done", out[3])
			})
		})
	}
}

func TestACrowdKeepsItsRate(t *testing.T) {
	t.Parallel()
	takes := func(d time.Duration) func(int) *Refusal {
		return func(int) *Refusal {
			time.Sleep(d)
			return nil
		}
	}
	tests := map[string]struct {
		atMost int
		work   func(i int) *Refusal
		want   Numbers
		// lasts is from the start to the end of the last.
		lasts time.Duration
	}{
		"fast work": {100, takes(0), Numbers{Calls: 10}, 900 * time.Millisecond},
		"slow work": {100, takes(3 * time.Second), Numbers{
			Calls: 10, P50: 3 * time.Second, P95: 3 * time.Second, P99: 3 * time.Second, Max: 3 * time.Second, Longest: 3 * time.Second,
		}, 3900 * time.Millisecond},
		"work of different lengths": {100, func(i int) *Refusal {
			time.Sleep(time.Duration(i) * time.Millisecond)
			return nil
		}, Numbers{
			Calls: 10, P50: 4 * time.Millisecond, P95: 9 * time.Millisecond, P99: 9 * time.Millisecond, Max: 9 * time.Millisecond, Longest: 9 * time.Millisecond,
		}, 909 * time.Millisecond},
		// Two places, each taken for a quarter of a second: those due at 0.2, 0.5 and 0.8 find none.
		"more than may be under way": {2, takes(250 * time.Millisecond), Numbers{
			Calls: 10, Failed: 3, Each: map[string]int{tooMany: 3},
			P50: 250 * time.Millisecond, P95: 250 * time.Millisecond, P99: 250 * time.Millisecond, Max: 250 * time.Millisecond, Longest: 250 * time.Millisecond,
		}, 1150 * time.Millisecond},
		"refusals and failures": {100, func(i int) *Refusal {
			switch i {
			case 0, 1:
				return &Refusal{Code: connect.CodeUnauthenticated, Reason: refusal.TokenExpired}
			case 2:
				return &Refusal{Code: connect.CodeUnavailable, Says: "connection refused"}
			case 3:
				return &Refusal{Says: "it did something else"}
			case 4:
				runtime.Goexit()
			}
			return nil
		}, Numbers{
			Calls: 10, Refused: 2, Failed: 3,
			Each: map[string]int{string(refusal.TokenExpired): 2, "unavailable": 1, "it did something else": 1, "ended before it was done": 1},
		}, 900 * time.Millisecond},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				began := make([]time.Duration, 10)
				crowd := Crowd{w: &World{T: t}, Rate: 10, For: time.Second, AtMost: test.atMost}
				got := crowd.Do(func(_ context.Context, i int) *Refusal {
					began[i] = time.Since(start)
					return test.work(i)
				})
				assert.Equal(t, test.want, got)
				assert.Equal(t, test.lasts, time.Since(start))
				for i, at := range began {
					if at != 0 {
						assert.Equal(t, time.Duration(i)*100*time.Millisecond, at, "number %d begins when it is due, however long the others take", i)
					}
				}
			})
		})
	}
}

func TestACrowdOfNobodyIsRefused(t *testing.T) {
	t.Parallel()
	for name, crowd := range map[string]Crowd{
		"nobody begins":           {Rate: 0, For: time.Second, AtMost: 1},
		"nobody has a place":      {Rate: 1, For: time.Second, AtMost: 0},
		"fewer than nobody":       {Rate: -1, For: time.Second, AtMost: 1},
		"places to be given back": {Rate: 1, For: time.Second, AtMost: -1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			own := failing(t, func(own *worldT) {
				crowd.w = &World{T: own}
				crowd.Do(func(context.Context, int) *Refusal {
					assert.Fail(t, "somebody began")
					return nil
				})
			})
			assert.Contains(t, own.told(), "never begins")
		})
	}
}

func TestTimesCountFromWhenACallWasDue(t *testing.T) {
	t.Parallel()
	var y tally
	y.add(nil, 5*time.Second, time.Second)
	y.add(nil, 2*time.Second, 2*time.Second)
	got := y.numbers()
	assert.Equal(t, 5*time.Second, got.Max, "waiting for a slow service counts")
	assert.Equal(t, 2*time.Second, got.P50)
	assert.Equal(t, 2*time.Second, got.Longest, "and is told apart from a call that is slow by itself")
}

func TestPercentiles(t *testing.T) {
	t.Parallel()
	upTo := func(n int) []time.Duration {
		took := make([]time.Duration, n)
		for i := range took {
			took[i] = time.Duration(i + 1)
		}
		return took
	}
	tests := map[string]struct {
		took               []time.Duration
		p50, p95, p99, all time.Duration
	}{
		"none":           {nil, 0, 0, 0, 0},
		"one":            {upTo(1), 1, 1, 1, 1},
		"two":            {upTo(2), 1, 2, 2, 2},
		"three":          {upTo(3), 2, 3, 3, 3},
		"ten":            {upTo(10), 5, 10, 10, 10},
		"a hundred":      {upTo(100), 50, 95, 99, 100},
		"a hundred more": {upTo(200), 100, 190, 198, 200},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.p50, percentile(test.took, 50))
			assert.Equal(t, test.p95, percentile(test.took, 95))
			assert.Equal(t, test.p99, percentile(test.took, 99))
			assert.Equal(t, test.all, percentile(test.took, 100))
		})
	}
}

func TestWithinWantsNoFailure(t *testing.T) {
	t.Parallel()
	const p95, p99 = 100 * time.Millisecond, 200 * time.Millisecond
	good := func(change func(*Numbers)) Numbers {
		n := Numbers{Calls: 1000, P50: time.Millisecond, P95: p95, P99: p99, Max: time.Second, Longest: time.Second}
		change(&n)
		return n
	}
	tests := map[string]struct {
		numbers Numbers
		wrong   string
	}{
		"as they may be at most": {good(func(*Numbers) {}), ""},
		"one failure":            {good(func(n *Numbers) { n.Failed, n.Each = 1, map[string]int{"unavailable": 1} }), "1 of 1000 calls failed and 0 were refused"},
		"one refusal":            {good(func(n *Numbers) { n.Refused, n.Each = 1, map[string]int{"token_expired": 1} }), "0 of 1000 calls failed and 1 were refused"},
		"95 of 100 too slow":     {good(func(n *Numbers) { n.P95 = p95 + 1 }), "95 of 100 calls took up to"},
		"99 of 100 too slow":     {good(func(n *Numbers) { n.P99 = p99 + 1 }), "99 of 100 calls took up to"},
		"no call":                {Numbers{}, "no call was made"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			own := failing(t, func(own *worldT) { test.numbers.Within(&World{T: own}, p95, p99) })
			assert.Contains(t, own.logged(), test.numbers.String(), "the numbers are printed whether or not they pass")
			if test.wrong == "" {
				assert.Empty(t, own.told())
				return
			}
			assert.Contains(t, own.told(), test.wrong)
			assert.Len(t, own.wrong, 1, "only what is wrong is told")
		})
	}
}

func TestNumbersSayWhatWentWrong(t *testing.T) {
	t.Parallel()
	n := Numbers{
		Calls: 10, Refused: 2, Failed: 1, P50: time.Millisecond, P95: 2 * time.Millisecond, P99: 3 * time.Millisecond,
		Max: 5 * time.Second, Longest: 4 * time.Second, Each: map[string]int{"unavailable": 1, "token_expired": 2},
	}
	assert.Equal(t, "10 calls, 2 refused, 1 failed; half within 1ms, 95 of 100 within 2ms, 99 within 3ms, all within 5s; the longest took 4s by itself"+
		"\n2 times token_expired\n1 times unavailable", n.String())
}
