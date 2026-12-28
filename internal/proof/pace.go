package proof

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"
)

// The kinds of answers a pace knows beside the ways that send a code, whose times it keeps by the way.
const (
	paceSignUp  = "sign_up"
	paceChild   = "sign_up_child"
	paceUpgrade = "upgrade"
)

// paceKeeps is how many times of one kind are remembered.
const paceKeeps = 32

// pace makes an answer that did nothing take as long as one that did its work. It remembers how long the last ones
// took, so the wait follows the relay of the day and is no fixed number somebody could learn. Each project and each kind
// of answer has times of its own, as another project has another relay, and a text is slower than a mail.
type pace struct {
	mu   sync.Mutex
	took map[paceKey]*lastTimes
}

// paceKey is what times are kept by. Without a project they are those of all projects.
type paceKey struct{ project, kind string }

// lastTimes are the last times of one kind of answer, the oldest of them overwritten first.
type lastTimes struct {
	took [paceKeeps]int64
	next int
	full bool
}

// turn is one answer that must not tell by its time whether it did all of its work: its kind, and when it began.
type turn struct {
	kind    string
	beganMs int64
}

// unmailed is the turn of a sign-up whose address may get no mail just now. That one is over once the account stands. A
// child gets no mail at any time, so theirs stays as it is.
func (t turn) unmailed() turn {
	if t.kind != paceChild {
		t.kind += "_unmailed"
	}
	return t
}

// saw remembers how long an answer took that did its work. A time of zero or less is none's, and is left out.
func (p *pace) saw(project, kind string, tookMs int64) {
	if tookMs <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.took == nil {
		p.took = make(map[paceKey]*lastTimes)
	}
	for _, key := range []paceKey{{project, kind}, {"", kind}} {
		last := p.took[key]
		if last == nil {
			last = &lastTimes{}
			p.took[key] = last
		}
		last.took[last.next] = tookMs
		last.next = (last.next + 1) % paceKeeps
		last.full = last.full || last.next == 0
	}
}

// knows says whether a project gave an answer of this kind that did its work, since the server began.
func (p *pace) knows(project, kind string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.took[paceKey{project, kind}] != nil
}

// pick returns one of the remembered times of a project at random. Where it has none of this kind, it is one of all
// projects', and 0 where there is none at all.
func (p *pace) pick(project, kind string) int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	last := p.took[paceKey{project, kind}]
	if last == nil {
		last = p.took[paceKey{"", kind}]
	}
	if last == nil {
		return 0
	}
	n := last.next
	if last.full {
		n = paceKeeps
	}
	return last.took[rand.IntN(n)] //nolint:gosec // Which of the times it is keeps no secret.
}

// wait returns once an answer that began at beganMs has taken as long as one of the remembered ones, picked at random.
// With nothing remembered it returns at once: no real one has been seen that it could be told from.
func (p *pace) wait(ctx context.Context, project, kind string, beganMs, nowMs int64) error {
	left := p.pick(project, kind) - (nowMs - beganMs)
	if left <= 0 {
		return nil
	}
	timer := time.NewTimer(time.Duration(left) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
