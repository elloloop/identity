package app

import (
	"context"
	"errors"
	"sync"

	"connectrpc.com/connect"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
)

// verifier mails the message that proves the address of somebody who has an account already, for a sign-up and for an
// invitation alike.
type verifier struct{ a *areas }

func (v verifier) Fits(ctx context.Context, returnTo string) error {
	return v.a.older.Fits(ctx, returnTo)
}

func (v verifier) Verify(ctx context.Context, userID, sid, returnTo string) error {
	return v.a.older.Verify(ctx, userID, sid, returnTo)
}

// today is what a project asks of a new person, and of a call that an app of before makes.
type today struct {
	h *host
	a *areas
}

// Assured refuses a call from an app that did not show it is a genuine one, where the project asks for that.
func (t today) Assured(ctx context.Context, endpoint, token string) error {
	err := t.h.kept.auth.Assured(ctx, service.AssuranceEndpoint(endpoint), token)
	if errors.Is(err, service.ErrAssuranceRequired) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProofNotAssured, proof.SayNotAssured)
	}
	return err
}

func (t today) Market(ctx context.Context, market string) (string, error) {
	return t.a.family.Market(ctx, market)
}

func (t today) Age(ctx context.Context, bornMs *int64, market string) (child bool, err error) {
	return t.a.family.Age(ctx, bornMs, market)
}

// CodeTries is how many wrong answers end one proof.
func (t today) CodeTries(ctx context.Context) (int32, error) {
	limits, err := t.h.own.Limits(ctx)
	return limits.CodeTries, err
}

// Probe takes one of the few times the caller's network may be told in a window that a username is taken, and returns
// what gives it back, for a caller that told nothing. The refusal is the same whichever username was asked about. Calls
// of no known network share one count.
func (t today) Probe(ctx context.Context) (release func(), err error) {
	most := perNetwork(ctx, t.h.cfg.RateLimitUsernameTakenPerIP, service.RateLimitSurfaceUsernameTaken)
	key := "username\x00" + identity.CallerOf(ctx).Network
	windowMs := t.h.cfg.RateLimitWindow().Milliseconds()
	if !t.h.windows.take(ctx, key, 1, most, windowMs) {
		return nil, identity.Refuse(connect.CodeResourceExhausted, refusal.RateLimited, service.ErrSignupThrottled.Error()).
			With(&errdetails.RetryInfo{RetryDelay: durationpb.New(t.h.cfg.RateLimitWindow())})
	}
	return sync.OnceFunc(func() { t.h.windows.giveBack(ctx, key, windowMs) }), nil
}

// Sends takes one of the few codes that the caller's network may have sent in a window, to whatever address or number
// and by whichever call, so that nobody pumps mail at one inbox after another. A code that only seems to be sent counts
// too, or the count would tell which one it was. Calls of no known network share one count.
func (t today) Sends(ctx context.Context) error {
	most := perNetwork(ctx, t.h.cfg.RateLimitPasswordlessPerIP, service.RateLimitSurfacePasswordless)
	window := t.h.cfg.RateLimitWindow()
	if t.h.windows.take(ctx, "code\x00"+identity.CallerOf(ctx).Network, 1, most, window.Milliseconds()) {
		return nil
	}
	return identity.Refuse(connect.CodeResourceExhausted, refusal.RateLimited,
		"Too many codes were asked for from this network. Wait a little, then ask again.").
		With(&errdetails.RetryInfo{RetryDelay: durationpb.New(window)})
}

// perNetwork is how many calls of a surface one network may make in a window: what the host says, or less where the
// project asks for less.
func perNetwork(ctx context.Context, host int, surface service.RateLimitSurface) int {
	own := service.ProjectScopeFromContext(ctx).RateLimitPerIP(surface)
	if own > 0 && (host <= 0 || own < host) {
		return own
	}
	return host
}

// Returns refuses an address to come back to that is not one of the project's.
func (t today) Returns(ctx context.Context, returnTo string) error {
	allowed, err := t.h.own.Allows(ctx, returnTo)
	if err != nil {
		return err
	}
	if !allowed {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.ReturnNotAllowed,
			"The address to come back to is not one of this product's.")
	}
	return nil
}
