package app

import (
	"context"
	"net/http"
	"sync"

	"go.uber.org/zap"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
)

// Built is a whole server that listens nowhere yet. Whoever holds it gives Handler to a listener, calls Start once it
// answers, and Stop after its last answer.
type Built struct {
	// Handler answers every request over HTTP. A call over native gRPC is handed to it too (see identityserver), so
	// what stands in front of a call stands there once.
	Handler http.Handler
	// RateLimits are the limits Handler counts by.
	RateLimits []middleware.PathLimit

	drain func(ctx context.Context) (left int, err error)

	// clock does what is due by the clock.
	clock *clockwork
	// afterwards is what a start leaves to be done once the server answers.
	afterwards func(ctx context.Context)

	mu sync.Mutex
	// begun says that Start has nothing to do any more.
	begun bool
}

// New puts a server together and brings what is stored to what the server expects. It starts nothing: no timer runs
// before Start.
//
// It needs PostgreSQL. An error says what the host has to change; the server does not start with less than it was asked
// for.
func New(ctx context.Context, deps Deps) (*Built, error) {
	made, err := Make(ctx, deps)
	if err != nil {
		return nil, err
	}
	return made.Begin(ctx)
}

// Made is a server that has taken all of its settings and has not begun: nothing was read from the database or written
// to it, so whatever refuses the settings has done so.
type Made struct {
	built *Built
	begin func(ctx context.Context) error
}

// Begin does what a start writes, and returns the server.
func (m *Made) Begin(ctx context.Context) (*Built, error) {
	if err := m.begin(ctx); err != nil {
		return nil, err
	}
	return m.built, nil
}

// Make is New up to where the database is first used.
func Make(ctx context.Context, deps Deps) (*Made, error) {
	if deps.Logger == nil {
		deps.Logger = zap.NewNop()
	}
	if err := prepareConfig(deps.Config); err != nil {
		return nil, err
	}
	h, err := hostOf(deps, storeOf(deps.Repo))
	if err != nil {
		return nil, err
	}
	a, err := makeAreas(ctx, deps, h)
	if err != nil {
		return nil, err
	}
	clock, err := newClockwork(h, a)
	if err != nil {
		return nil, err
	}
	front, err := frontOf(deps, h)
	if err != nil {
		return nil, err
	}
	handler, err := answersOf(deps, h, a, front)
	if err != nil {
		return nil, err
	}
	// The start comes last, as it writes: whatever stops a start for its settings has stopped it by now.
	return &Made{begin: func(ctx context.Context) error { return begin(ctx, deps, h, a) }, built: &Built{
		Handler:    handler,
		RateLimits: front.limits,
		drain:      a.event.Drain,
		clock:      clock,
		afterwards: func(ctx context.Context) { tellAfterwards(ctx, h, a) },
		begun:      deps.ByHand,
	}}, nil
}

// storeOf is the database behind a repository, or nil for a repository that has none.
func storeOf(repo service.Repository) *store.DB {
	if kept, is := repo.(interface{ Store() *store.DB }); is {
		return kept.Store()
	}
	return nil
}

// answersOf is what answers a request: each call of the contract behind the gate, each page at its address, and in
// front of them all whatever every request passes.
func answersOf(deps Deps, h *host, a *areas, f front) (http.Handler, error) {
	edge, err := edgeOf(h, a)
	if err != nil {
		return nil, err
	}
	passes, err := interceptorsOf(deps, h, edge)
	if err != nil {
		return nil, err
	}
	calls, err := handlerOf(h, a)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(identityv1connect.NewIdentityServiceHandler(calls, passes...))
	if err = mount(mux, h, a); err != nil {
		return nil, err
	}
	return around(mux, deps, h, a, f)
}

// Start begins the timers, and tells the people whose name went to another account when the names were moved. It does
// nothing a second time, after Stop, and on a server whose clock is moved by hand (Deps.ByHand): there Work does what
// is due.
func (b *Built) Start() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.begun {
		return
	}
	b.begun = true
	b.clock.start()
	// An errand, so that Stop waits for it. No other runs yet, or few: there is room.
	b.clock.errands.Later(context.Background(), b.afterwards)
}

// Stop ends the timers and returns when everything under way is done and every audit line is written, or with an error
// that says what is left when ctx ends first. It belongs after the last answer and before the database is closed, and
// may be called again.
func (b *Built) Stop(ctx context.Context) error {
	b.mu.Lock()
	b.begun = true
	b.mu.Unlock()
	return b.clock.halt(ctx)
}

// DrainEvents sends the events that are due and returns how many still wait, for a listener that refuses them or
// because ctx ended. They are kept: the next server that starts sends them. It is for a program that changes something
// and ends, such as a repair, so that its listeners hear of it at once.
func (b *Built) DrainEvents(ctx context.Context) (int, error) { return b.drain(ctx) }
