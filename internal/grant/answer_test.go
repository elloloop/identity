package grant

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// answerAsks has a program ask the caller of ctx, who opens the request. It returns what was asked, and a yes to all of
// it in the place they have open.
func answerAsks(ctx context.Context, t *testing.T, b *bench, clientID, resource string, scopes ...string) (benchAsked, Answer) {
	t.Helper()
	asked := b.begins(ctx, t, clientID, resource, scopes...)
	return asked, answerOpens(ctx, t, b, asked.RequestID)
}

// answerOpens gives a request to the caller of ctx, and returns a yes to all of it in the place they have open.
func answerOpens(ctx context.Context, t *testing.T, b *bench, id string) Answer {
	t.Helper()
	caller := identity.CallerOf(ctx)
	r, err := b.d.Requests.Take(ctx, id, caller.UserID)
	require.NoError(t, err)
	require.NotNil(t, r)
	require.Equal(t, caller.UserID, r.UserID)
	return Answer{RequestID: id, ExpectedRevision: r.Revision, Yes: true, TenantID: caller.Claims.Tenant, Scopes: r.Scopes}
}

// answerTyped is answerAsks for a program that shows a code, which it may from then on.
func answerTyped(ctx context.Context, t *testing.T, b *bench, clientID, resource string, scopes ...string) Answer {
	t.Helper()
	projectID, id := identity.ProjectOf(ctx).ID, identity.NewID()
	b.exec(ctx, t, `UPDATE programs SET shows_codes = true WHERE project_id = $1 AND client_id = $2`, projectID, clientID)
	written, err := b.d.Requests.InsertWithin(ctx, identity.ProgramRequest{
		ID: id, ProjectID: projectID, ClientID: clientID, Resource: resource, Scopes: scopes,
		ShownSHA256: benchDigest("shown " + id), PollSHA256: benchDigest("asked again " + id), PollSeconds: pollSeconds,
		AskedFrom: benchNetwork, AskedAtMs: b.now(), ExpiresAtMs: b.now() + requestMs, Given: []string{}, Revision: 1,
	}, b.d.Limits.Waiting)
	require.NoError(t, err)
	require.True(t, written)
	return answerOpens(ctx, t, b, id)
}

// answerRead reads a request.
func answerRead(ctx context.Context, t *testing.T, b *bench, id string) identity.ProgramRequest {
	t.Helper()
	r, err := b.d.Requests.Get(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, r)
	return *r
}

// answerActing counts what programs may do for somebody now.
func answerActing(ctx context.Context, t *testing.T, b *bench, userID string) int {
	t.Helper()
	live, err := b.d.Grants.CountOf(ctx, userID)
	require.NoError(t, err)
	return live
}

// answerBack reads what an answer sends back to the program. The address has to be the one of the request, with the
// program's state and who answers.
func answerBack(t *testing.T, asked benchAsked, address string) url.Values {
	t.Helper()
	at, err := url.Parse(address)
	require.NoError(t, err)
	says := at.Query()
	at.RawQuery = ""
	require.Equal(t, asked.Redirect, at.String())
	assert.Equal(t, asked.State, says.Get("state"))
	assert.Equal(t, benchOrigin, says.Get("iss"))
	return says
}

// answerCode is the code that a yes sends back.
func answerCode(t *testing.T, asked benchAsked, address string) string {
	t.Helper()
	says := answerBack(t, asked, address)
	require.Empty(t, says.Get("error"))
	require.NotEmpty(t, says.Get("code"))
	return says.Get("code")
}

func TestAnswer(t *testing.T) {
	t.Parallel()

	t.Run("in the own space, with fewer scopes and an earlier end", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		ctx = b.signedIn(ctx, t, w.alice, "")
		asked, a := answerAsks(ctx, t, b, w.program, w.resource, "tasks:read", "tasks:write")
		a.Scopes, a.EndsAtMs = []string{"tasks:read"}, benchAt+dayMs
		endingTaken(t, b)
		b.logs.TakeAll()
		b.clock.Add(benchMinute)

		back, err := b.Answer(ctx, a)
		require.NoError(t, err)
		code := answerCode(t, asked, back)
		r := answerRead(ctx, t, b, asked.RequestID)
		assert.Equal(t, identity.ProgramAnswerYes, r.Answer)
		assert.Equal(t, w.alice, r.UserID)
		assert.Empty(t, r.TenantID)
		assert.Empty(t, r.ActsAsUserID)
		assert.Equal(t, []string{"tasks:read"}, r.Given)
		assert.Equal(t, benchAt+dayMs, r.EndsAtMs)
		assert.Equal(t, benchAt+benchMinute, r.AnsweredAtMs)
		assert.Equal(t, benchNetwork, r.AnsweredFrom)
		assert.Equal(t, r.AnsweredAtMs+tradeMs, r.ExpiresAtMs, "the code is good for a minute")
		assert.Greater(t, r.Revision, a.ExpectedRevision)
		assert.JSONEq(t, string(b.proofs(ctx, t, identity.CallerOf(ctx).SID)), string(r.Proofs))
		assert.Equal(t, benchDigest(code), r.TradeSHA256, "what is kept of the code is its digest")
		kept := b.text(ctx, t, `SELECT to_jsonb(r)::text FROM program_requests r WHERE project_id = $1 AND id = $2`, r.ProjectID, r.ID)
		assert.NotContains(t, kept, code)
		assert.Zero(t, answerActing(ctx, t, b, w.alice), "nothing acts before the code is traded")

		assert.Empty(t, endingTaken(t, b).lines, "a yes is told of when it becomes a grant")
		for _, line := range b.logs.All() {
			assert.NotContains(t, line.Message, code)
			for _, value := range line.ContextMap() {
				assert.NotEqual(t, code, value)
			}
		}
		lines := endingLogged(b, "program_request_decided")
		require.Len(t, lines, 1)
		assert.Equal(t, identity.ProgramAnswerYes, lines[0]["answer"])
	})

	t.Run("in a company, as a non-human identity", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		asked, a := answerAsks(ctx, t, b, w.program, w.resource, "tasks:read", "tasks:write")
		a.ActsAsUserID = b.nonHuman(ctx, t, w.alice, w.acme)
		back, err := b.Answer(ctx, a)
		require.NoError(t, err)
		answerCode(t, asked, back)
		r := answerRead(ctx, t, b, asked.RequestID)
		assert.Equal(t, w.acme, r.TenantID)
		assert.Equal(t, a.ActsAsUserID, r.ActsAsUserID)
		assert.Equal(t, w.alice, r.UserID)
		assert.Equal(t, []string{"tasks:read", "tasks:write"}, r.Given)
		assert.Zero(t, r.EndsAtMs)
	})

	t.Run("an end past the longest is the longest", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		b.company(ctx, t, "Acme", func(rule *identity.TenantRule) {
			rule.Programs = questionMerged(rule.Programs, "longest_seconds", 3600)
		})
		for chosen, want := range map[int64]int64{
			0: benchAt + 3600*1000, benchAt + dayMs: benchAt + 3600*1000, benchAt + benchMinute: benchAt + benchMinute,
		} {
			asked, a := answerAsks(ctx, t, b, w.program, w.resource, "tasks:read")
			a.EndsAtMs = chosen
			_, err := b.Answer(ctx, a)
			require.NoError(t, err)
			assert.Equal(t, want, answerRead(ctx, t, b, asked.RequestID).EndsAtMs)
		}
	})

	t.Run("a code that was typed gives no address", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		ctx = b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.Codes = true })
		b.company(ctx, t, "Acme", func(rule *identity.TenantRule) {
			rule.Programs = questionMerged(rule.Programs, "codes_allowed", true)
		})
		early := answerTyped(ctx, t, b, w.program, w.resource, "tasks:read")
		late := answerTyped(ctx, t, b, w.program, w.resource, "tasks:read")

		back, err := b.Answer(ctx, early)
		require.NoError(t, err)
		assert.Empty(t, back)
		r := answerRead(ctx, t, b, early.RequestID)
		assert.Equal(t, identity.ProgramAnswerYes, r.Answer)
		assert.Empty(t, r.TradeSHA256, "its program asks for the answer, and trades nothing")
		assert.Equal(t, benchAt+requestMs, r.ExpiresAtMs)

		b.clock.Add(requestMs - 1000)
		_, err = b.Answer(ctx, late)
		require.NoError(t, err)
		assert.Equal(t, b.now()+tradeMs, answerRead(ctx, t, b, late.RequestID).ExpiresAtMs, "the program still has time to ask")
	})
}

func TestAnswerIsRefused(t *testing.T) {
	t.Parallel()
	rule := func(field string, value any) func(ctx context.Context, t *testing.T, b *bench, w standingWorld, a *Answer) context.Context {
		return func(ctx context.Context, t *testing.T, b *bench, _ standingWorld, _ *Answer) context.Context {
			t.Helper()
			b.company(ctx, t, "Acme", func(rule *identity.TenantRule) { rule.Programs = questionMerged(rule.Programs, field, value) })
			return ctx
		}
	}
	answers := func(change func(a *Answer)) func(ctx context.Context, t *testing.T, b *bench, w standingWorld, a *Answer) context.Context {
		return func(ctx context.Context, _ *testing.T, _ *bench, _ standingWorld, a *Answer) context.Context {
			change(a)
			return ctx
		}
	}
	for name, c := range map[string]struct {
		change func(ctx context.Context, t *testing.T, b *bench, w standingWorld, a *Answer) context.Context
		code   connect.Code
		reason refusal.Reason
	}{
		"there is no such request": {
			answers(func(a *Answer) { a.RequestID = identity.NewID() }), connect.CodeNotFound, refusal.ProgramRequestUnknown,
		},
		"somebody else opened it": {
			func(ctx context.Context, t *testing.T, b *bench, w standingWorld, _ *Answer) context.Context {
				t.Helper()
				bob := b.person(ctx, t, "bob")
				b.place(ctx, t, w.acme, bob, identity.RoleMember, identity.PlaceActive)
				return b.signedIn(ctx, t, bob, w.acme)
			}, connect.CodeNotFound, refusal.ProgramRequestUnknown,
		},
		"nobody opened it yet": {
			func(ctx context.Context, t *testing.T, b *bench, w standingWorld, a *Answer) context.Context {
				t.Helper()
				a.RequestID = b.begins(ctx, t, w.program, w.resource, "tasks:read").RequestID
				a.ExpectedRevision = 1
				return ctx
			}, connect.CodeNotFound, refusal.ProgramRequestUnknown,
		},
		"it ran out": {
			func(ctx context.Context, _ *testing.T, b *bench, _ standingWorld, _ *Answer) context.Context {
				b.clock.Add(requestMs)
				return ctx
			}, connect.CodeNotFound, refusal.ProgramRequestUnknown,
		},
		"the page is older than the request": {
			answers(func(a *Answer) { a.ExpectedRevision-- }), connect.CodeAborted, refusal.ProgramRequestChanged,
		},
		"with no scope":           {answers(func(a *Answer) { a.Scopes = nil }), connect.CodeInvalidArgument, refusal.ProgramScopesInvalid},
		"with one nobody named":   {answers(func(a *Answer) { a.Scopes = []string{"tasks:read", "tasks:all"} }), connect.CodeInvalidArgument, refusal.ProgramScopesInvalid},
		"with one twice":          {answers(func(a *Answer) { a.Scopes = []string{"tasks:read", "tasks:read"} }), connect.CodeInvalidArgument, refusal.ProgramScopesInvalid},
		"with an end in the past": {answers(func(a *Answer) { a.EndsAtMs = benchAt }), connect.CodeInvalidArgument, refusal.ProgramEndInvalid},
		"as nobody's identity":    {answers(func(a *Answer) { a.ActsAsUserID = identity.NewID() }), connect.CodeNotFound, refusal.ProgramActorUnknown},
		"as another person's identity": {
			func(ctx context.Context, t *testing.T, b *bench, w standingWorld, a *Answer) context.Context {
				t.Helper()
				a.ActsAsUserID = b.nonHuman(ctx, t, b.person(ctx, t, "bob"), w.acme)
				return ctx
			}, connect.CodeNotFound, refusal.ProgramActorUnknown,
		},
		"for a company there is none of": {
			answers(func(a *Answer) { a.TenantID = identity.NewID() }), connect.CodePermissionDenied, refusal.ProgramNotLet,
		},
		"for a company of other people": {
			func(ctx context.Context, t *testing.T, b *bench, _ standingWorld, a *Answer) context.Context {
				t.Helper()
				a.TenantID = b.company(ctx, t, "Beta", nil)
				return ctx
			}, connect.CodePermissionDenied, refusal.ProgramNotLet,
		},
		"the company takes no programs": {rule("allowed", identity.ProgramsNobody), connect.CodePermissionDenied, refusal.ProgramNotLet},
		"an admin has to allow it":      {rule("allowed", identity.ProgramsListed), connect.CodeFailedPrecondition, refusal.ProgramNeedsAdmin},
		"a proof is missing": {
			func(ctx context.Context, t *testing.T, b *bench, _ standingWorld, _ *Answer) context.Context {
				t.Helper()
				b.company(ctx, t, "Acme", func(rule *identity.TenantRule) { rule.Members = questionMerged(rule.Members, "two_steps", true) })
				return ctx
			}, connect.CodeFailedPrecondition, refusal.ProgramNeedsProof,
		},
		"programs are turned off": {
			func(ctx context.Context, _ *testing.T, b *bench, _ standingWorld, _ *Answer) context.Context {
				return b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.On = false })
			}, connect.CodePermissionDenied, refusal.ProgramNotLet,
		},
		"as many act already as may": {
			func(ctx context.Context, t *testing.T, b *bench, w standingWorld, _ *Answer) context.Context {
				t.Helper()
				b.acts(ctx, t, w.program, w.resource)
				b.acts(ctx, t, w.program, w.resource, func(g *identity.ProgramGrant) { g.TenantID = "" })
				return b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.MostGrants = 2 })
			}, connect.CodeResourceExhausted, refusal.ProgramGrantsTooMany,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, w := newStandingWorld(t)
			asked, a := answerAsks(ctx, t, b, w.program, w.resource, "tasks:read", "tasks:write")
			before := answerRead(ctx, t, b, asked.RequestID)
			back, err := b.Answer(c.change(ctx, t, b, w, &a), a)
			refused := benchRefused(t, err, c.code, c.reason)
			assert.Empty(t, back)
			assert.Equal(t, c.reason == refusal.ProgramNeedsProof, len(refused.Missing) > 0)
			assert.Equal(t, before, answerRead(ctx, t, b, asked.RequestID), "nothing is written")
		})
	}
}

// answerAgainst has Alice say yes while something is taken away that the yes hangs on, each round in a world of its own.
// In the first round the yes comes first, in the second it comes last, and from then on both come at the same moment.
// Whichever way it goes, nothing acts for her afterwards: there is no yes, or its code trades for nothing.
func answerAgainst(t *testing.T, ends standingEnding, rounds int) {
	t.Helper()
	b, ctx := newBench(t)
	b.d.Limits.Waiting = rounds
	for round := range rounds {
		w := standingAdds(ctx, t, b, strconv.Itoa(round))
		in := b.signedIn(ctx, t, w.alice, w.acme)
		asked, a := answerAsks(in, t, b, w.program, w.resource, "tasks:read")
		a.ActsAsUserID = b.nonHuman(ctx, t, w.alice, w.acme)

		var back string
		both := []func() error{
			func() (err error) {
				back, err = b.Answer(in, a)
				return err
			},
			func() error { return ends(ctx, b, w, a.ActsAsUserID) },
		}
		errs, began := make([]error, 2), time.Now()
		switch round {
		case 0:
			errs[0] = both[0]()
			errs[1] = both[1]()
			require.NoError(t, errs[0], "nothing was taken away yet")
		case 1:
			errs[1] = both[1]()
			errs[0] = both[0]()
			require.Error(t, errs[0], "it was all gone")
		default:
			errs = together(t, 2, func(i int) error { return both[i]() })
		}
		require.Less(t, time.Since(began), 5*time.Second, "round %d", round)
		require.NoError(t, errs[1])

		var refused *identity.Refusal
		if errs[0] != nil {
			require.ErrorAs(t, errs[0], &refused, "round %d", round)
			require.Empty(t, answerRead(ctx, t, b, asked.RequestID).Answer)
			continue
		}
		_, err := endingTrades(ctx, b, asked, answerCode(t, asked, back))
		require.ErrorAs(t, err, &refused, "round %d", round)
		require.Zero(t, answerActing(ctx, t, b, w.alice))
	}
}

func TestAnswerRaces(t *testing.T) {
	t.Parallel()

	t.Run("two yes at the same moment for two companies", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		beta := b.company(ctx, t, "Beta", nil)
		b.place(ctx, t, beta, w.alice, identity.RoleMember, identity.PlaceActive)
		for range 10 {
			asked, a := answerAsks(ctx, t, b, w.program, w.resource, "tasks:read")
			tenants, backs := []string{w.acme, beta}, make([]string, 2)
			errs := together(t, 2, func(i int) (err error) {
				mine := a
				mine.TenantID = tenants[i]
				backs[i], err = b.Answer(ctx, mine)
				return err
			})
			won := slices.Index(errs, nil)
			require.GreaterOrEqual(t, won, 0, "%v", errs)
			benchRefused(t, errs[1-won], connect.CodeFailedPrecondition, refusal.ProgramRequestAnswered)
			r := answerRead(ctx, t, b, asked.RequestID)
			assert.Equal(t, tenants[won], r.TenantID)
			assert.Equal(t, benchDigest(answerCode(t, asked, backs[won])), r.TradeSHA256)
		}
	})

	t.Run("the same yes twice", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		for range 10 {
			asked, a := answerAsks(ctx, t, b, w.program, w.resource, "tasks:read")
			b.logs.TakeAll()
			backs := make([]string, 2)
			for _, err := range together(t, 2, func(i int) (err error) {
				backs[i], err = b.Answer(ctx, a)
				return err
			}) {
				require.NoError(t, err)
			}
			assert.Len(t, endingLogged(b, "program_request_decided"), 1, "it was decided once")

			first, last := answerCode(t, asked, backs[0]), answerCode(t, asked, backs[1])
			if slices.Equal(benchDigest(first), answerRead(ctx, t, b, asked.RequestID).TradeSHA256) {
				first, last = last, first
			}
			_, err := endingTrades(ctx, b, asked, first)
			benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramCodeDead)
			_, err = endingTrades(ctx, b, asked, last)
			require.NoError(t, err)
		}
	})

	endings := standingEndings()
	for _, name := range []string{"the place ends", "its rule closes", "the staff refuse the program", "she signs out everywhere"} {
		t.Run("while "+name, func(t *testing.T) {
			t.Parallel()
			answerAgainst(t, endings[name], 12)
		})
	}
}

func TestDeny(t *testing.T) {
	t.Parallel()
	b, ctx, w := newStandingWorld(t)
	asked, yes := answerAsks(ctx, t, b, w.program, w.resource, "tasks:read")
	no := Answer{RequestID: asked.RequestID, ExpectedRevision: yes.ExpectedRevision}

	bob := b.signedIn(ctx, t, b.person(ctx, t, "bob"), "")
	_, err := b.Answer(bob, no)
	benchRefused(t, err, connect.CodeNotFound, refusal.ProgramRequestUnknown)
	assert.Empty(t, answerRead(ctx, t, b, asked.RequestID).Answer)

	endingTaken(t, b)
	b.logs.TakeAll()
	back, err := b.Answer(ctx, no)
	require.NoError(t, err)
	says := answerBack(t, asked, back)
	assert.Equal(t, "access_denied", says.Get("error"))
	assert.Empty(t, says.Get("code"))
	r := answerRead(ctx, t, b, asked.RequestID)
	assert.Equal(t, identity.ProgramAnswerNo, r.Answer)
	assert.Equal(t, w.alice, r.UserID)
	assert.Equal(t, benchNetwork, r.AnsweredFrom)
	assert.Equal(t, benchAt, r.AnsweredAtMs)
	assert.Empty(t, r.TradeSHA256)

	again, err := b.Answer(ctx, no)
	require.NoError(t, err)
	assert.Equal(t, back, again, "the first answer may have been lost")
	assert.Equal(t, r, answerRead(ctx, t, b, asked.RequestID))
	lines := endingTaken(t, b).lines
	require.Len(t, lines, 1, "it was said once")
	assert.Equal(t, auditRefused, lines[0].EventType)
	assert.Len(t, endingLogged(b, "program_request_decided"), 1)

	yes.ExpectedRevision = r.Revision
	_, err = b.Answer(ctx, yes)
	benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramRequestAnswered)

	answered, yes := answerAsks(ctx, t, b, w.program, w.resource, "tasks:read")
	_, err = b.Answer(ctx, yes)
	require.NoError(t, err)
	_, err = b.Answer(ctx, Answer{RequestID: answered.RequestID, ExpectedRevision: yes.ExpectedRevision})
	benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramRequestAnswered)
	assert.Equal(t, identity.ProgramAnswerYes, answerRead(ctx, t, b, answered.RequestID).Answer)

	typed := answerTyped(ctx, t, b, w.program, w.resource, "tasks:read")
	back, err = b.Answer(ctx, Answer{RequestID: typed.RequestID, ExpectedRevision: typed.ExpectedRevision})
	require.NoError(t, err)
	assert.Empty(t, back, "its program asks for the answer itself")
	assert.Equal(t, identity.ProgramAnswerNo, answerRead(ctx, t, b, typed.RequestID).Answer)

	old, _ := answerAsks(ctx, t, b, w.program, w.resource, "tasks:read")
	b.clock.Add(requestMs)
	_, err = b.Answer(ctx, Answer{RequestID: old.RequestID})
	benchRefused(t, err, connect.CodeNotFound, refusal.ProgramRequestUnknown)
}

func TestRepeats(t *testing.T) {
	t.Parallel()
	answered := identity.ProgramRequest{
		Answer: identity.ProgramAnswerYes, TenantID: "acme", ActsAsUserID: "builder", Given: []string{"tasks:read", "tasks:write"}, Revision: 3,
	}
	same := Answer{Yes: true, ExpectedRevision: 2, TenantID: "acme", ActsAsUserID: "builder", Scopes: []string{"tasks:read", "tasks:write"}}
	for name, c := range map[string]struct {
		request func(r *identity.ProgramRequest)
		answer  func(a *Answer)
		want    bool
	}{
		"the same":                    {want: true},
		"its scopes in another order": {answer: func(a *Answer) { a.Scopes = []string{"tasks:write", "tasks:read"} }, want: true},
		"sent for the third time":     {request: func(r *identity.ProgramRequest) { r.Revision = 4 }, want: true},
		"another end, which is not asked": {
			answer: func(a *Answer) { a.EndsAtMs = benchAt }, want: true,
		},
		"another company":       {answer: func(a *Answer) { a.TenantID = "beta" }},
		"the own space":         {answer: func(a *Answer) { a.TenantID = "" }},
		"another identity":      {answer: func(a *Answer) { a.ActsAsUserID = "" }},
		"fewer scopes":          {answer: func(a *Answer) { a.Scopes = []string{"tasks:read"} }},
		"other scopes":          {answer: func(a *Answer) { a.Scopes = []string{"tasks:read", "tasks:all"} }},
		"a no":                  {answer: func(a *Answer) { a.Yes = false }},
		"after a no":            {request: func(r *identity.ProgramRequest) { r.Answer = identity.ProgramAnswerNo }},
		"after the trade":       {request: func(r *identity.ProgramRequest) { r.TradedAtMs = benchAt }},
		"by a page that saw it": {answer: func(a *Answer) { a.ExpectedRevision = 3 }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, a := answered, same
			if c.request != nil {
				c.request(&r)
			}
			if c.answer != nil {
				c.answer(&a)
			}
			assert.Equal(t, c.want, repeats(r, a))
		})
	}
}

func TestChosen(t *testing.T) {
	t.Parallel()
	offers := []string{"tasks:read", "tasks:write", "lists:read"}
	for name, c := range map[string]struct{ wants, want []string }{
		"all":                             {offers, offers},
		"some":                            {[]string{"tasks:write"}, []string{"tasks:write"}},
		"in another order":                {[]string{"lists:read", "tasks:read"}, []string{"tasks:read", "lists:read"}},
		"none":                            {nil, nil},
		"one that the place lacks":        {[]string{"tasks:read", "tasks:all"}, nil},
		"one twice":                       {[]string{"tasks:read", "tasks:read"}, nil},
		"one twice and one that it lacks": {[]string{"tasks:read", "tasks:read", "tasks:all"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			left, err := chosen(offers, c.wants)
			assert.Equal(t, c.want, left)
			if c.want == nil {
				benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramScopesInvalid)
				return
			}
			require.NoError(t, err)
		})
	}
}
