package event

import (
	"context"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
)

// patience is how long a round waits for what it sends before it takes up more. A listener that is slower than that
// goes on answering beside the others.
const patience = 500 * time.Millisecond

// rounds sends the events of many projects side by side. Each project has a round of its own, so one whose listeners
// are slow holds up no other.
type rounds struct {
	s *Service
	// under is everything that was started and is not over.
	under sync.WaitGroup
	mu    sync.Mutex
	of    map[string]*round
}

// round is the sending for one project. on says it goes on, and again that the project was asked for since, so that
// what was written just as it ended is looked for once more.
type round struct {
	on, again bool
	answers   *answers
}

// lookAtAll starts a round for every project, and measures what waits there, every EveryMs until ctx ends.
func (r *rounds) lookAtAll(ctx context.Context) {
	every := time.NewTicker(time.Duration(r.s.sending.EveryMs) * time.Millisecond)
	defer every.Stop()
	for {
		err := r.s.projects.Each(ctx, func(ctx context.Context) error {
			r.start(ctx)
			if _, err := r.s.Waiting(ctx); err != nil {
				r.failed(ctx, identity.ProjectOf(ctx).ID, err)
			}
			return nil
		})
		if err != nil {
			r.failed(ctx, "", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-every.C:
		}
	}
}

// lookAt starts a round for one project.
func (r *rounds) lookAt(ctx context.Context, projectID string) {
	inProject, err := r.s.projects.With(ctx, projectID)
	if err != nil {
		r.failed(ctx, projectID, err)
		return
	}
	r.start(inProject)
}

// start starts a round for the project of ctx, or has the one that goes on look once more.
func (r *rounds) start(ctx context.Context) {
	projectID := identity.ProjectOf(ctx).ID
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.of[projectID]
	if p == nil {
		p = &round{answers: newAnswers()}
		r.of[projectID] = p
	}
	if p.on {
		p.again = true
		return
	}
	p.on = true
	r.under.Go(func() {
		for more := true; more; more = r.more(ctx, p) {
			if err := r.send(ctx, p.answers); err != nil {
				r.failed(ctx, projectID, err)
			}
		}
	})
}

// more ends a round, unless it is to look once more.
func (r *rounds) more(ctx context.Context, p *round) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	p.on, p.again = p.again && ctx.Err() == nil, false
	return p.on
}

// send sends what is due in the project of ctx until nothing is, or ctx ends.
func (r *rounds) send(ctx context.Context, a *answers) error {
	for ctx.Err() == nil {
		due, err := r.s.claim(ctx)
		if err != nil || len(due) == 0 {
			return err
		}
		over := make(chan struct{})
		r.under.Go(func() {
			defer close(over)
			sending := context.WithoutCancel(ctx)
			if err := r.s.sendAll(sending, due, a); err != nil {
				r.failed(sending, identity.ProjectOf(ctx).ID, err)
			}
		})
		select {
		case <-over:
		case <-time.After(patience):
		}
	}
	return nil
}

// failed logs an error that ends the work on one project for now. The next look takes it up again. What was cut off
// because the server stops is no error.
func (r *rounds) failed(ctx context.Context, projectID string, err error) {
	if ctx.Err() != nil {
		return
	}
	observability.LoggerFor(ctx, r.s.log).Error("events_delivery_error", zap.String("project_id", projectID), zap.Error(err))
}

// answers is what a server knows of how the listeners of one project answer. A listener that takes calls and answers
// none would else be called for every event that waits for it, and each time the other listeners would wait with it.
type answers struct {
	mu sync.Mutex
	of map[string]answer
}

type answer struct {
	// asked says that calls to the listener are under way.
	asked bool
	// missed is how many times in a row it answered nothing in time, and untilMs until when it is left alone for that.
	missed  int32
	untilMs int64
}

func newAnswers() *answers { return &answers{of: map[string]answer{}} }

// ask says whether a listener may be called now, and if so that it is being called. If not, it says until when what
// waits for it is put off: a first wait where calls are under way that it has not answered yet.
func (a *answers) ask(id string, nowMs int64, how Sending) (untilMs int64, may bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	is := a.of[id]
	if is.asked {
		return nowMs + how.FirstWaitMs, false
	}
	if is.untilMs > nowMs {
		return is.untilMs, false
	}
	is.asked = true
	a.of[id] = is
	return 0, true
}

// heard says that the calls ask allowed are over, and whether any of them was answered, be it with a refusal. A
// listener that answered none is left alone for a wait that doubles each time.
func (a *answers) heard(id string, answered bool, nowMs int64, how Sending) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if answered {
		delete(a.of, id)
		return
	}
	missed := a.of[id].missed + 1
	a.of[id] = answer{missed: missed, untilMs: nowMs + waitAfter(missed, how.FirstWaitMs, how.LongestWaitMs)}
}
