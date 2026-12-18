package observability

import (
	"context"
	"sync"
)

// Outcome is what one request came to: the RPC it called and the code it was
// answered with. The middleware that writes the request line puts one on the
// request's context; the RPC layer, deeper in, records into it.
type Outcome struct {
	mu        sync.Mutex
	procedure string
	code      string
}

type outcomeKey struct{}

// WithOutcome returns ctx carrying a new, empty Outcome, and the Outcome.
func WithOutcome(ctx context.Context) (context.Context, *Outcome) {
	o := &Outcome{}
	return context.WithValue(ctx, outcomeKey{}, o), o
}

// OutcomeFrom returns the Outcome ctx carries, or nil outside a request.
func OutcomeFrom(ctx context.Context) *Outcome {
	o, _ := ctx.Value(outcomeKey{}).(*Outcome)
	return o
}

// RecordOutcome records the RPC procedure ctx's request called and the code it
// was answered with. It does nothing when ctx carries no Outcome, as on the
// native gRPC surface.
func RecordOutcome(ctx context.Context, procedure, code string) {
	o := OutcomeFrom(ctx)
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.procedure, o.code = procedure, code
}

// Get returns the recorded procedure and code, both "" when none was recorded:
// a request no RPC answered.
func (o *Outcome) Get() (procedure, code string) {
	if o == nil {
		return "", ""
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.procedure, o.code
}
