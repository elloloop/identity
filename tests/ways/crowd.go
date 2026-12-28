//go:build e2e || load

package ways

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"runtime/debug"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"time"
)

// atOnceWithin is how long each of those who start at once may take.
const atOnceWithin = 30 * time.Second

// AtOnce runs do n times at the same moment, each on a goroutine of its own, and waits for all of them. It returns
// what each came back with, in the order of their numbers. One that panics or takes longer than atOnceWithin fails the
// test.
func AtOnce[Out any](w *World, n int, do func(i int) Out) []Out {
	w.T.Helper()
	type back struct {
		i     int
		out   Out
		wrong string
	}
	var ready sync.WaitGroup
	ready.Add(n)
	begin := make(chan struct{})
	backs := make(chan back, n)
	for i := range n {
		go func() {
			b := back{i: i, wrong: "ended before it was done"}
			defer func() {
				if broken := recover(); broken != nil {
					b.wrong = fmt.Sprintf("panicked: %v\n%s", broken, debug.Stack())
				}
				backs <- b
			}()
			ready.Done()
			<-begin
			b.out = do(i)
			b.wrong = ""
		}()
	}
	ready.Wait()
	close(begin)

	late := time.After(atOnceWithin)
	out := make([]Out, n)
	came := make(map[int]bool, n)
	for range n {
		select {
		case b := <-backs:
			out[b.i], came[b.i] = b.out, true
			if b.wrong != "" {
				w.T.Errorf("number %d of %d %s", b.i, n, b.wrong)
			}
		case <-late:
			w.T.Log("where the service stands, and how many times:\n" + whereItStands())
			w.T.Fatalf("%d of %d still run after %s: numbers %v", n-len(came), n, atOnceWithin, others(n, came))
		}
	}
	return out
}

// whereItStands is what the goroutines that are inside the service wait at, the most alike first.
func whereItStands() string {
	var all bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&all, 1); err != nil {
		return err.Error()
	}
	var inside []string
	for _, alike := range strings.Split(all.String(), "\n\n") {
		if strings.Contains(alike, "elloloop/identity/internal/") {
			inside = append(inside, alike)
		}
	}
	return strings.Join(inside[:min(len(inside), 12)], "\n\n")
}

// others are the numbers below n that are not in came.
func others(n int, came map[int]bool) []int {
	var left []int
	for i := range n {
		if !came[i] {
			left = append(left, i)
		}
	}
	return left
}

// Numbers are how a crowd was served. Refused counts the calls the service refused, Failed those that got no answer or
// an error that is none of its refusals, and Each both of them by reason or code. The times are of the calls that
// ended, from when each was due to begin, so what waited because the service was slow counts. Longest is the longest a
// call took by itself.
type Numbers struct {
	Calls    int
	Refused  int
	Failed   int
	P50, P95 time.Duration
	P99, Max time.Duration
	Longest  time.Duration
	Each     map[string]int
}

// Crowd is people who use the service at once for a while, at a steady rate.
type Crowd struct {
	w *World
	// Rate is how many begin each second, whether or not those before are done, so a slow service is seen to be slow.
	Rate int
	// For is how long new ones begin.
	For time.Duration
	// AtMost is how many may be under way. One more is counted as failed.
	AtMost int
}

// tooMany is what Numbers.Each calls a call that did not begin, as AtMost were under way.
const tooMany = "too many under way"

// Do runs one kind of work at the crowd's rate and returns how it went, once the last has ended.
func (c Crowd) Do(work func(ctx context.Context, i int) *Refusal) Numbers {
	t := c.w.T
	t.Helper()
	if c.Rate < 1 || c.AtMost < 1 {
		t.Fatalf("a crowd of %d a second with at most %d under way never begins", c.Rate, c.AtMost)
	}
	var (
		counted  tally
		underWay sync.WaitGroup
		places   = make(chan struct{}, c.AtMost)
		start    = time.Now()
		each     = time.Second / time.Duration(c.Rate)
	)
	for i := range int(c.For / each) {
		due := start.Add(time.Duration(i) * each)
		time.Sleep(time.Until(due)) // It keeps the crowd's pace, and waits for nothing.
		select {
		case places <- struct{}{}:
		default:
			counted.turnedAway()
			continue
		}
		underWay.Go(func() {
			began := time.Now()
			refused := &Refusal{Says: "ended before it was done"}
			defer func() {
				counted.add(refused, time.Since(due), time.Since(began))
				<-places
			}()
			refused = work(t.Context(), i)
		})
	}
	underWay.Wait()
	return counted.numbers()
}

// tally counts how each call of a crowd went.
type tally struct {
	mu   sync.Mutex
	so   Numbers
	took []time.Duration
}

// add counts one call. fromDue is how long it took from when it was due, and byItself from when it began.
func (y *tally) add(refused *Refusal, fromDue, byItself time.Duration) {
	y.mu.Lock()
	defer y.mu.Unlock()
	y.so.Calls++
	y.took = append(y.took, fromDue)
	y.so.Longest = max(y.so.Longest, byItself)
	switch {
	case refused == nil:
	case refused.Reason != "":
		y.so.Refused++
		y.because(string(refused.Reason))
	case refused.Code != 0:
		y.so.Failed++
		y.because(refused.Code.String())
	default:
		y.so.Failed++
		y.because(refused.Says)
	}
}

// turnedAway counts a call that did not begin.
func (y *tally) turnedAway() {
	y.mu.Lock()
	defer y.mu.Unlock()
	y.so.Calls++
	y.so.Failed++
	y.because(tooMany)
}

func (y *tally) because(why string) {
	if y.so.Each == nil {
		y.so.Each = map[string]int{}
	}
	y.so.Each[why]++
}

func (y *tally) numbers() Numbers {
	y.mu.Lock()
	defer y.mu.Unlock()
	n := y.so
	slices.Sort(y.took)
	n.P50, n.P95, n.P99 = percentile(y.took, 50), percentile(y.took, 95), percentile(y.took, 99)
	n.Max = percentile(y.took, 100)
	return n
}

// percentile is the time that so many of a hundred stay within, of times in order. None have none.
func percentile(took []time.Duration, of int) time.Duration {
	if len(took) == 0 {
		return 0
	}
	return took[(len(took)*of+99)/100-1]
}

// String is every number, for people to read.
func (n Numbers) String() string {
	text := fmt.Sprintf("%d calls, %d refused, %d failed; half within %s, 95 of 100 within %s, 99 within %s, all within %s; the longest took %s by itself",
		n.Calls, n.Refused, n.Failed, n.P50, n.P95, n.P99, n.Max, n.Longest)
	for _, why := range slices.Sorted(maps.Keys(n.Each)) {
		text += fmt.Sprintf("\n%d times %s", n.Each[why], why)
	}
	return text
}

// Within checks numbers against what is allowed, and prints all of them whether or not they pass. Nothing else is an
// allowance: a refusal the work did not expect is a failure, as is a crowd nobody was in.
func (n Numbers) Within(w *World, p95, p99 time.Duration) {
	w.T.Helper()
	w.T.Log(n)
	if n.Calls == 0 {
		w.T.Errorf("no call was made")
	}
	if n.Failed > 0 || n.Refused > 0 {
		w.T.Errorf("%d of %d calls failed and %d were refused, and none may be", n.Failed, n.Calls, n.Refused)
	}
	if n.P95 > p95 {
		w.T.Errorf("95 of 100 calls took up to %s, and may take %s", n.P95, p95)
	}
	if n.P99 > p99 {
		w.T.Errorf("99 of 100 calls took up to %s, and may take %s", n.P99, p99)
	}
}
