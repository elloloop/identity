package app

import (
	"context"
	"sync"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
)

// errands are what a call leaves to be done after its answer has gone, such as a mail whose sending would tell the
// caller that an address has an account. A bounded number run at a time, and the server waits for them when it stops.
//
// Calls leave errands while somebody waits, which a sync.WaitGroup does not allow. So they are counted here.
type errands struct {
	log  *zap.Logger
	most int

	mu      sync.Mutex
	running int
	// idle is closed while none runs.
	idle chan struct{}
}

// errandsMost is how many run at a time on one server.
const errandsMost = 64

func newErrands(log *zap.Logger, most int) *errands {
	idle := make(chan struct{})
	close(idle)
	return &errands{log: log, most: most, idle: idle}
}

// Later runs do after the answer, on a context that has the call's values and does not end with it. It says whether
// there was room; where there was none, do does not run. A panic in do ends the errand and not the server.
func (e *errands) Later(ctx context.Context, do func(ctx context.Context)) bool {
	if !e.enter() {
		return false
	}
	after := context.WithoutCancel(ctx)
	go func() {
		defer e.leave()
		defer e.failed(after)
		do(after)
	}()
	return true
}

// enter takes a place for an errand, or says that none is free.
func (e *errands) enter() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running == e.most {
		return false
	}
	if e.running == 0 {
		e.idle = make(chan struct{})
	}
	e.running++
	return true
}

func (e *errands) leave() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.running--
	if e.running == 0 {
		close(e.idle)
	}
}

// failed ends a panic of an errand with one line. The line does not have the value of the panic, which may hold what
// somebody typed.
func (e *errands) failed(ctx context.Context) {
	if recover() == nil {
		return
	}
	observability.LoggerFor(ctx, e.log).Error("errand_failed",
		zap.String("procedure", identity.CallerOf(ctx).Procedure), zap.Stack("stack"))
}

// wait returns once no errand runs, or with ctx's error when ctx ends first. An errand that is left then is not
// stopped.
func (e *errands) wait(ctx context.Context) error {
	e.mu.Lock()
	idle := e.idle
	e.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
