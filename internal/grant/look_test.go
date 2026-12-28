package grant

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestLookCountsTypedCodes(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	b.d.Typed, b.d.Network = newKnownLimit(2), newKnownLimit(5)
	from := func(name, network string) context.Context {
		who := b.signedIn(ctx, t, b.person(ctx, t, name), "")
		caller := identity.CallerOf(who)
		caller.Network = network
		return identity.WithCaller(who, caller)
	}
	wrong := func(ctx context.Context, why string) {
		t.Helper()
		_, err := b.Look(ctx, "", "BCDF-GHJK")
		assert.Equal(t, refusal.ProgramCodeWrong, benchRefused(t, err, connect.CodeNotFound, refusal.ProgramCodeWrong).Reason, why)
	}
	tooMany := func(ctx context.Context, why string) {
		t.Helper()
		_, err := b.Look(ctx, "", "BCDF-GHJK")
		assert.Equal(t, refusal.ProgramCodeTries, benchRefused(t, err, connect.CodeResourceExhausted, refusal.ProgramCodeTries).Reason, why)
	}
	const office = "2001:db8:1::1"
	alice := from("alice", office)
	wrong(alice, "her first")
	wrong(alice, "her second")
	for range 9 {
		tooMany(alice, "one account has no more")
	}
	wrong(from("bob", office), "what Alice was refused does not count for her office")
	wrong(from("carol", office), "an office types more than one account may")
	wrong(from("dave", office), "the fifth of the office")
	tooMany(from("erin", office), "the office has no more")
	wrong(from("frank", "2001:db8:2::1"), "another network is another")
	b.clock.Add(time.Minute.Milliseconds())
	wrong(alice, "a minute later it begins again")
}

func TestLookByATypedCode(t *testing.T) {
	t.Parallel()
	b, ctx, w := newStandingWorld(t)
	ctx = b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.Codes = true })
	b.exec(ctx, t, `UPDATE programs SET shows_codes = true WHERE project_id = $1 AND client_id = $2`, identity.ProjectOf(ctx).ID, w.program)
	shows := func() string {
		t.Helper()
		codes, err := b.AskByCode(ctx, Ask{Scope: "tasks:read", Resources: []string{w.resource}}, Credentials{ClientID: w.program, Network: benchNetwork})
		require.NoError(t, err)
		return codes.Shown
	}
	isWrong := func(ctx context.Context, code, why string) {
		t.Helper()
		_, err := b.Look(ctx, "", code)
		refused := benchRefused(t, err, connect.CodeNotFound, refusal.ProgramCodeWrong)
		assert.Equal(t, "no program shows this code now", refused.Say, why)
	}
	isWrong(ctx, "BCDF-GHJK", "nobody has it")

	code := shows()
	asking, err := b.Look(ctx, "", code)
	require.NoError(t, err)
	assert.True(t, asking.ByCode)
	again, err := b.Look(ctx, "", code)
	require.NoError(t, err)
	assert.Equal(t, asking.RequestID, again.RequestID, "whoever opened it may type it again")
	isWrong(b.signedIn(ctx, t, b.person(ctx, t, "bob"), ""), code, "somebody else opened it")

	_, err = b.Answer(ctx, Answer{RequestID: asking.RequestID, ExpectedRevision: again.Revision})
	require.NoError(t, err)
	isWrong(ctx, code, "it was answered")

	late := shows()
	b.clock.Add(requestMs)
	isWrong(ctx, late, "it ran out")

	_, err = b.Look(ctx, asking.RequestID, "")
	benchRefused(t, err, connect.CodeNotFound, refusal.ProgramRequestUnknown)
}
