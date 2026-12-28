package connect

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
)

// edgeOffers answers with the same steps for everybody, and keeps whose were asked for.
type edgeOffers struct {
	steps []identity.Step
	err   error
	of    []string
}

func (o *edgeOffers) Steps(_ context.Context, userID string, _ identity.Missing) ([]identity.Step, error) {
	o.of = append(o.of, userID)
	return o.steps, o.err
}

// edgePasswordOrPasskey is one step with two ways, as a page offers it and as the contract writes it.
var edgePasswordOrPasskey = identity.Step{
	{Need: identity.Need{Way: identity.WayPassword}, Name: "Password"},
	{Need: identity.Need{Way: identity.WayPasskey, Add: true}, Name: "Passkey"},
}

func edgePasswordOrPasskeyProto() *identitypb.ProofStep {
	return &identitypb.ProofStep{AnyOf: []*identitypb.WayOption{
		{Way: identitypb.Way_WAY_PASSWORD, Name: "Password"},
		{Way: identitypb.Way_WAY_PASSKEY, Name: "Passkey", Add: true},
	}}
}

var edgeMissing = identity.Missing{{{Way: identity.WayPassword}, {Way: identity.WayPasskey}}}

// edgeAnswer is an error as a client gets it.
func edgeAnswer(t *testing.T, err error) (*connect.Error, []proto.Message) {
	t.Helper()
	answer, ok := err.(*connect.Error) //nolint:errorlint // It has to be the answer itself.
	require.True(t, ok, "%T is no answer", err)
	var details []proto.Message
	for _, detail := range answer.Details() {
		value, err := detail.Value()
		require.NoError(t, err)
		details = append(details, value)
	}
	return answer, details
}

func TestEdgeAnswer(t *testing.T) {
	t.Parallel()
	made := connect.NewError(connect.CodeAborted, errors.New("made by the handler"))
	held := identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "another account has this address")
	more := identity.Refuse(connect.CodeFailedPrecondition, refusal.MoreProofNeeded, "prove more").Until(edgeMissing)
	steps := []*identitypb.ProofStep{edgePasswordOrPasskeyProto()}

	for name, c := range map[string]struct {
		err    error
		offers edgeOffers

		code    connect.Code
		say     string
		details []proto.Message
		of      []string
		// reason is that of the one line of a refusal, and fault says that there is one line of a fault.
		reason refusal.Reason
		fault  bool
	}{
		"an answer of the handler's own": {err: made, code: connect.CodeAborted, say: "made by the handler"},
		"a fault that a handler made an answer of": {
			err:  connect.NewError(connect.CodeInternal, errors.New("connecting as gate:hunter2")),
			code: connect.CodeInternal, say: "internal error", fault: true,
		},
		"a fault that passes, which a handler made an answer of": {
			err: connect.NewError(connect.CodeInternal,
				fmt.Errorf("adding: %w", &pgconn.PgError{Code: "53100", Message: "no space left on gate:hunter2"})),
			code: connect.CodeUnavailable, say: "the service cannot do this right now; try again in a moment", fault: true,
		},
		"an answer of another service, inside a fault of ours": {
			err:  fmt.Errorf("asking the relay: %w", made),
			code: connect.CodeInternal, say: "internal error", fault: true,
		},
		"a refusal": {
			err: held, code: connect.CodeAlreadyExists, say: "another account has this address", reason: refusal.IdentifierHeld,
		},
		"a refusal wrapped twice": {
			err:  fmt.Errorf("adding: %w", fmt.Errorf("proving: %w", held)),
			code: connect.CodeAlreadyExists, say: "another account has this address", reason: refusal.IdentifierHeld,
		},
		"a refusal with steps": {
			err: more, offers: edgeOffers{steps: []identity.Step{edgePasswordOrPasskey}},
			code: connect.CodeFailedPrecondition, say: "prove more", reason: refusal.MoreProofNeeded, of: []string{"alice"},
			details: []proto.Message{&identitypb.MoreProofNeededDetails{Steps: steps}},
		},
		"steps of another account": {
			err:    held.With(&identitypb.IdentifierHeldDetails{ProofId: "a proof"}).UntilFor("bob", edgeMissing),
			offers: edgeOffers{steps: []identity.Step{edgePasswordOrPasskey}},
			code:   connect.CodeAlreadyExists, say: "another account has this address", reason: refusal.IdentifierHeld, of: []string{"bob"},
			details: []proto.Message{&identitypb.IdentifierHeldDetails{ProofId: "a proof", Steps: steps}},
		},
		"nothing the caller could prove": {
			err: more, offers: edgeOffers{steps: []identity.Step{{}}},
			code: connect.CodeFailedPrecondition, say: "prove more", reason: refusal.MoreProofNeeded, of: []string{"alice"},
			details: []proto.Message{&identitypb.MoreProofNeededDetails{Steps: []*identitypb.ProofStep{{}}}},
		},
		"the steps cannot be read": {
			err: more, offers: edgeOffers{err: errors.New("the pool is closed")},
			code: connect.CodeInternal, say: "internal error", fault: true, of: []string{"alice"},
		},
		"the caller leaves while the steps are read": {
			err: more, offers: edgeOffers{err: context.Canceled},
			code: connect.CodeCanceled, say: "the call was given up", of: []string{"alice"},
		},
		"the session ends while the steps are read": {
			err:    more,
			offers: edgeOffers{err: identity.Refuse(connect.CodeUnauthenticated, refusal.SessionRevoked, "the session is over").Until(edgeMissing)},
			code:   connect.CodeUnauthenticated, say: "the session is over", reason: refusal.SessionRevoked, of: []string{"alice"},
		},
		"a detail with no room for the steps": {
			err:    held.With(&identitypb.RecoveryHoldDetails{HoldUntil: 5}).Until(edgeMissing),
			offers: edgeOffers{steps: []identity.Step{edgePasswordOrPasskey}},
			code:   connect.CodeInternal, say: "internal error", fault: true, of: []string{"alice"},
		},
		"the caller left": {
			err: fmt.Errorf("reading an account: %w", context.Canceled), code: connect.CodeCanceled, say: "the call was given up",
		},
		"too late": {
			err:  fmt.Errorf("reading an account: %w", context.DeadlineExceeded),
			code: connect.CodeDeadlineExceeded, say: "the call took too long",
		},
		"a fault": {
			err: errors.New("connecting as gate:hunter2"), code: connect.CodeInternal, say: "internal error", fault: true,
		},
		"a fault that passes": {
			err:  fmt.Errorf("adding: %w", &pgconn.PgError{Code: "53100", Message: "no space left on gate:hunter2"}),
			code: connect.CodeUnavailable, say: "the service cannot do this right now; try again in a moment", fault: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			core, logs := observer.New(zap.DebugLevel)
			offers := c.offers
			edge := NewEdge(EdgeDeps{Offers: &offers, Log: zap.New(core)})
			outcome := &observability.RequestOutcome{}
			ctx := observability.WithRequestOutcome(t.Context(), outcome)
			ctx = trace.ContextWithSpanContext(ctx, trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{7}, SpanID: trace.SpanID{7}}))
			ctx = identity.WithProject(ctx, identity.Project{ID: "a project"})
			ctx = identity.WithCaller(ctx, identity.Caller{
				Procedure: "AddIdentifier", UserID: "alice", SID: "a session", Claims: identity.Claims{Tenant: "acme"},
			})

			answer, details := edgeAnswer(t, edge.Answer(ctx, c.err))
			assert.Equal(t, c.code, answer.Code())
			assert.Equal(t, c.say, answer.Message())
			assert.Equal(t, c.of, offers.of)
			require.Len(t, details, len(c.details))
			for i, want := range c.details {
				callsSame(t, want, details[i])
			}

			var lines []observer.LoggedEntry
			if c.reason != "" {
				lines = logs.FilterMessage(refusal.Message(c.reason)).All()
				require.Len(t, lines, 1)
				said := lines[0].ContextMap()
				assert.Equal(t, string(c.reason), said["reason"])
				assert.Equal(t, "alice", said["user_id"])
				assert.Equal(t, "a session", said["session_id"])
				assert.Equal(t, "acme", said["tenant_id"])
				assert.Equal(t, string(c.reason), outcome.Snapshot().RefusalCode)
				assert.Equal(t, c.code.String(), outcome.Snapshot().ResultCode)
				assert.False(t, outcome.Snapshot().FaultLogged)
			}
			if c.fault {
				lines = logs.FilterMessage("request_error").All()
				require.Len(t, lines, 1)
				assert.NotEmpty(t, lines[0].ContextMap()["cause"])
				assert.True(t, outcome.Snapshot().FaultLogged)
				assert.Empty(t, outcome.Snapshot().RefusalCode)
			}
			assert.Equal(t, len(lines), logs.Len(), "one line, or none")
			for _, line := range lines {
				said := line.ContextMap()
				assert.Equal(t, "AddIdentifier", said["procedure"])
				assert.Equal(t, "a project", said["project_id"])
				assert.Equal(t, trace.TraceID{7}.String(), said[observability.TraceIDLogField])
			}
		})
	}
}

// The line of a refusal goes by whom the refusal names, and never mixes that with the caller: a sign-in that is refused
// may come with another person's token.
func TestEdgeAnswerSaysWhomItIsAbout(t *testing.T) {
	t.Parallel()
	refused := identity.Refuse(connect.CodeUnauthenticated, refusal.SessionOver, "the session is over")
	for name, c := range map[string]struct {
		whom identity.Whom
		want map[string]any
	}{
		"nobody named": {want: map[string]any{"user_id": "alice", "session_id": "a session", "tenant_id": "acme"}},
		"an account alone": {
			whom: identity.Whom{UserID: "carol"},
			want: map[string]any{"user_id": "carol"},
		},
		"a session at a company, and what ended it": {
			whom: identity.Whom{UserID: "carol", TenantID: "beta", SID: "another session", Why: "ways_changed"},
			want: map[string]any{"user_id": "carol", "session_id": "another session", "tenant_id": "beta", "why": "ways_changed"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			core, logs := observer.New(zap.DebugLevel)
			edge := NewEdge(EdgeDeps{Offers: &edgeOffers{}, Log: zap.New(core)})
			ctx := identity.WithCaller(t.Context(), identity.Caller{
				Procedure: "RefreshToken", UserID: "alice", SID: "a session", Claims: identity.Claims{Tenant: "acme"},
			})

			answer, _ := edgeAnswer(t, edge.Answer(ctx, refused.Of(c.whom)))
			assert.Equal(t, "the session is over", answer.Message(), "the caller is told nothing of it")
			lines := logs.FilterMessage(refusal.MsgRPC).All()
			require.Len(t, lines, 1)
			said := lines[0].ContextMap()
			for _, field := range []string{"user_id", "session_id", "tenant_id", "why"} {
				assert.Equal(t, c.want[field], said[field], field)
			}
		})
	}
}

func TestEdgeAnswerOfNoError(t *testing.T) {
	t.Parallel()
	require.NoError(t, NewEdge(EdgeDeps{}).Answer(t.Context(), nil))
}

func TestRefusedError(t *testing.T) {
	t.Parallel()
	refused := identity.Refuse(connect.CodeFailedPrecondition, refusal.CallerInHold, "this session changes nothing yet")
	steps := []identity.Step{edgePasswordOrPasskey}
	stepsSaid := []*identitypb.ProofStep{edgePasswordOrPasskeyProto()}
	for name, c := range map[string]struct {
		refused *identity.Refusal
		steps   []identity.Step
		detail  proto.Message
	}{
		"no detail": {refused: refused},
		"the contract's own detail": {
			refused: refused.With(&identitypb.RecoveryHoldDetails{HoldUntil: 5}),
			detail:  &identitypb.RecoveryHoldDetails{HoldUntil: 5},
		},
		"steps alone": {
			refused: refused.Until(edgeMissing), steps: steps,
			detail: &identitypb.MoreProofNeededDetails{Steps: stepsSaid},
		},
		"a detail with steps": {
			refused: refused.With(&identitypb.IdentifierHeldDetails{ProofId: "a proof"}).Until(edgeMissing), steps: steps,
			detail: &identitypb.IdentifierHeldDetails{ProofId: "a proof", Steps: stepsSaid},
		},
		"nothing is missing, so steps say nothing": {refused: refused, steps: steps},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			made, err := refusedError(c.refused, c.steps)
			require.NoError(t, err)
			answer, details := edgeAnswer(t, made)
			assert.Equal(t, connect.CodeFailedPrecondition, answer.Code())
			assert.Equal(t, "this session changes nothing yet", answer.Message(), "the sentence alone, with no word before it")
			if c.detail == nil {
				assert.Empty(t, details)
				return
			}
			require.Len(t, details, 1)
			callsSame(t, c.detail, details[0])
		})
	}

	_, err := refusedError(refused.With(&identitypb.RecoveryHoldDetails{}).Until(edgeMissing), steps)
	var refusedAgain *identity.Refusal
	require.Error(t, err)
	assert.NotErrorAs(t, err, &refusedAgain, "a detail that cannot be written is a fault")
}

func TestWithSteps(t *testing.T) {
	t.Parallel()
	steps := []*identitypb.ProofStep{edgePasswordOrPasskeyProto(), {}}
	own := []*identitypb.ProofStep{{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_COMPANY}}}}
	for name, c := range map[string]struct {
		detail proto.Message
		steps  []*identitypb.ProofStep
		want   proto.Message
	}{
		"none":              {nil, steps, &identitypb.MoreProofNeededDetails{Steps: steps}},
		"none, and no step": {nil, nil, &identitypb.MoreProofNeededDetails{}},
		"MoreProofNeededDetails": {
			&identitypb.MoreProofNeededDetails{}, steps, &identitypb.MoreProofNeededDetails{Steps: steps},
		},
		"IdentifierHeldDetails": {
			&identitypb.IdentifierHeldDetails{ProofId: "a proof"}, steps,
			&identitypb.IdentifierHeldDetails{ProofId: "a proof", Steps: steps},
		},
		"TenantSelectionRefusedDetails": {
			&identitypb.TenantSelectionRefusedDetails{PhoneCallingCodes: []string{"44"}}, steps,
			&identitypb.TenantSelectionRefusedDetails{PhoneCallingCodes: []string{"44"}, Steps: steps},
		},
		"one that brought its own": {
			&identitypb.MoreProofNeededDetails{Steps: own}, steps, &identitypb.MoreProofNeededDetails{Steps: own},
		},
		"one with no room, and no step": {
			&identitypb.RecoveryHoldDetails{HoldUntil: 5}, nil, &identitypb.RecoveryHoldDetails{HoldUntil: 5},
		},
		"one with no room": {&identitypb.RecoveryHoldDetails{HoldUntil: 5}, steps, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var before proto.Message
			if c.detail != nil {
				before = proto.Clone(c.detail)
			}
			got, err := withSteps(c.detail, c.steps)
			if c.want == nil {
				require.ErrorContains(t, err, "RecoveryHoldDetails")
			} else {
				require.NoError(t, err)
				callsSame(t, c.want, got)
			}
			if c.detail != nil {
				callsSame(t, before, c.detail)
			}
		})
	}
}

func TestStepsProto(t *testing.T) {
	t.Parallel()
	google := identity.Step{{Need: identity.Need{Way: identity.WayProvider, Source: "google"}, Name: "Google"}}
	googleSaid := &identitypb.ProofStep{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PROVIDER, Provider: "google", Name: "Google"}}}
	for name, c := range map[string]struct {
		steps []identity.Step
		want  []*identitypb.ProofStep
	}{
		"none":                           {nil, nil},
		"one of two options":             {[]identity.Step{edgePasswordOrPasskey}, []*identitypb.ProofStep{edgePasswordOrPasskeyProto()}},
		"two, in their order":            {[]identity.Step{google, edgePasswordOrPasskey}, []*identitypb.ProofStep{googleSaid, edgePasswordOrPasskeyProto()}},
		"an empty one beside a full one": {[]identity.Step{{}, google}, []*identitypb.ProofStep{{}, googleSaid}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, &identitypb.MoreProofNeededDetails{Steps: c.want}, &identitypb.MoreProofNeededDetails{Steps: stepsProto(c.steps)})
		})
	}
}

// A refusal at the door has the line the operations page names for its reason. Where the token was looked at first, that
// line is written already, and there is no second one.
func TestEdgeAnswerAtTheDoor(t *testing.T) {
	t.Parallel()
	core, logs := observer.New(zapcore.InfoLevel)
	edge := NewEdge(EdgeDeps{Offers: &edgeOffers{}, Log: zap.New(core)})
	outcome := &observability.RequestOutcome{}
	ctx := identity.WithCaller(observability.WithRequestOutcome(t.Context(), outcome), identity.Caller{Procedure: "ListMySessions"})

	err := edge.Answer(ctx, identity.Refuse(connect.CodeUnauthenticated, refusal.MissingBearer, "this call takes a token"))
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	lines := logs.TakeAll()
	require.Len(t, lines, 1)
	assert.Equal(t, refusal.MsgAuth, lines[0].Message)
	assert.Equal(t, "missing_bearer", lines[0].ContextMap()["reason"])
	assert.Equal(t, "/identity.v1.IdentityService/ListMySessions", lines[0].ContextMap()["path"])

	refusal.Log(ctx, zap.New(core), refusal.MsgAuth, refusal.TokenExpired)
	err = edge.Answer(ctx, identity.Refuse(connect.CodeUnauthenticated, refusal.TokenExpired, "Invalid or expired access token"))
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	assert.Equal(t, 1, logs.Len(), "the token has its line")
	assert.Equal(t, "token_expired", outcome.Snapshot().RefusalCode)
}
