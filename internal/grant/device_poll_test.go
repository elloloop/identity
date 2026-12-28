package grant

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// newPollWorld is a world whose program may ask with a code.
func newPollWorld(t *testing.T) (*bench, context.Context, standingWorld) {
	t.Helper()
	b, ctx, w := newStandingWorld(t)
	ctx = b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.Codes = true })
	b.exec(ctx, t, `UPDATE programs SET shows_codes = true WHERE project_id = $1 AND client_id = $2`, identity.ProjectOf(ctx).ID, w.program)
	return b, ctx, w
}

// pollAsked has the program of the world ask with a code, and returns what it was given.
func pollAsked(ctx context.Context, t *testing.T, b *bench, clientID, resource string) (Codes, Credentials) {
	t.Helper()
	c := Credentials{ClientID: clientID, Network: benchNetwork}
	codes, err := b.AskByCode(ctx, Ask{Scope: "tasks:read", Resources: []string{resource}}, c)
	require.NoError(t, err)
	return codes, c
}

// pollAnswer has the caller of ctx open the request of a poll code and say yes or no to it.
func pollAnswer(ctx context.Context, t *testing.T, b *bench, poll string, yes bool) {
	t.Helper()
	r, err := b.d.Requests.ByPoll(ctx, digest(poll))
	require.NoError(t, err)
	require.NotNil(t, r)
	a := answerOpens(ctx, t, b, r.ID)
	a.Yes = yes
	_, err = b.Answer(ctx, a)
	require.NoError(t, err)
}

func TestPoll(t *testing.T) {
	t.Parallel()

	t.Run("nobody has answered", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newPollWorld(t)
		codes, c := pollAsked(ctx, t, b, w.program, w.resource)
		_, err := b.Poll(ctx, c, codes.Poll)
		benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramCodeWaits)
		_, err = b.Poll(ctx, c, codes.Poll)
		benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramCodeTooSoon)
		b.clock.Add(benchMinute)
		_, err = b.Poll(ctx, c, codes.Poll)
		benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramCodeWaits)
		b.clock.Add(requestMs)
		_, err = b.Poll(ctx, c, codes.Poll)
		benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramCodeOver)
	})

	t.Run("a code that is not the program's", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newPollWorld(t)
		codes, c := pollAsked(ctx, t, b, w.program, w.resource)
		_, err := b.Poll(ctx, c, "made up")
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCodeDead)
		other := Credentials{ClientID: b.known(ctx, t, "other", identity.ProgramByAddress), Network: benchNetwork}
		_, err = b.Poll(ctx, other, codes.Poll)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCodeDead)

		off := b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.On = false })
		_, err = b.Poll(off, c, codes.Poll)
		benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramsOff)
	})

	t.Run("the person said no", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newPollWorld(t)
		codes, c := pollAsked(ctx, t, b, w.program, w.resource)
		pollAnswer(b.signedIn(ctx, t, w.alice, ""), t, b, codes.Poll, false)
		_, err := b.Poll(ctx, c, codes.Poll)
		benchRefused(t, err, connect.CodePermissionDenied, refusal.ProgramCodeDenied)
	})

	t.Run("the person said yes, and the code is good once", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newPollWorld(t)
		codes, c := pollAsked(ctx, t, b, w.program, w.resource)
		pollAnswer(b.signedIn(ctx, t, w.alice, ""), t, b, codes.Poll, true)
		tokens, err := b.Poll(ctx, c, codes.Poll)
		require.NoError(t, err)
		assert.NotEmpty(t, tokens.Access)
		assert.NotEmpty(t, tokens.Refresh)
		assert.Equal(t, []string{"tasks:read"}, tokens.Scopes)

		b.clock.Add(benchMinute)
		again, err := b.Poll(ctx, c, codes.Poll)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCodeReused)
		assert.Empty(t, again.Access)
		assert.Zero(t, answerActing(ctx, t, b, w.alice), "what the first one was given ends with it")
	})

	t.Run("where no code is taken, none is given", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newPollWorld(t)
		ctx = b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.Codes = false })
		_, err := b.AskByCode(ctx, Ask{Scope: "tasks:read", Resources: []string{w.resource}},
			Credentials{ClientID: w.program, Network: benchNetwork})
		benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramGrantTypeOff)
	})
}

// A code that a person types is one request's at a time.
func TestKeepShownMakesAnotherCodeWhereOneIsTaken(t *testing.T) {
	t.Parallel()
	b, ctx, w := newPollWorld(t)
	row := func() identity.ProgramRequest {
		id := identity.NewID()
		return identity.ProgramRequest{
			ID: id, ProjectID: identity.ProjectOf(ctx).ID, ClientID: w.program, Resource: w.resource,
			Scopes: []string{"tasks:read"}, PollSHA256: benchDigest("asked again " + id), PollSeconds: pollSeconds,
			AskedFrom: benchNetwork, AskedAtMs: b.now(), ExpiresAtMs: b.now() + requestMs, Given: []string{}, Revision: 1,
		}
	}
	makes := func(codes ...string) func() string {
		return func() string {
			code := codes[0]
			if len(codes) > 1 {
				codes = codes[1:]
			}
			return code
		}
	}
	first, err := b.keepShown(ctx, row(), makes("BCDF-GHJK"))
	require.NoError(t, err)
	assert.Equal(t, "BCDF-GHJK", first)

	second, err := b.keepShown(ctx, row(), makes("BCDF-GHJK", "LMNP-QRST"))
	require.NoError(t, err)
	assert.Equal(t, "LMNP-QRST", second)

	none, err := b.keepShown(ctx, row(), makes("BCDF-GHJK"))
	require.Error(t, err)
	assert.Empty(t, none)
	assert.True(t, isShownTaken(err))
}
