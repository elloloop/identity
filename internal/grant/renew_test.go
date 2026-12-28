package grant

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// renews has the editor renew, for all that it was given.
func (s tradeScene) renews(ctx context.Context, refresh string) (Tokens, error) {
	return s.Renew(ctx, Credentials{ClientID: s.editor, Network: benchNetwork}, refresh, "", nil)
}

// renewUsed is when a refresh token was used first, as the table has it: "0" for one that was not.
func renewUsed(ctx context.Context, t *testing.T, b *bench, refresh string) string {
	t.Helper()
	return b.text(ctx, t, `SELECT used_at_ms::text FROM program_tokens WHERE sha256 = $1`, benchDigest(refresh))
}

func TestRenew(t *testing.T) {
	t.Parallel()

	t.Run("a good one gives the next", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		grant, first := s.acts(s.in, t, s.editor, s.notes.Resource)
		s.clock.Add(tokenHour)
		require.False(t, s.learns(ctx, t, first.Access).Active, "its access token ran out")
		endingTaken(t, s.bench)
		s.logs.TakeAll()

		second, err := s.renews(ctx, first.Refresh)
		require.NoError(t, err)
		assert.NotEqual(t, first.Refresh, second.Refresh)
		assert.Equal(t, grant.Scopes, second.Scopes)
		assert.Equal(t, identity.ProjectOf(ctx).Ways.Programs.TokenSeconds, second.Seconds)
		worth := s.learns(ctx, t, second.Access)
		assert.Equal(t, []string{grant.ID, s.alice, s.acme, "notes:read notes:write"}, []string{worth.Grant, worth.Subject, worth.Tenant, worth.Scope})

		assert.Equal(t, strconv.FormatInt(s.now(), 10), renewUsed(ctx, t, s.bench, first.Refresh))
		assert.Equal(t, "0", renewUsed(ctx, t, s.bench, second.Refresh))
		assert.Equal(t, s.now(), endingRead(ctx, t, s.bench, grant.ID).LastUsedAtMs)
		told := endingTaken(t, s.bench)
		assert.Empty(t, told.mails, "nobody is written to because a program goes on")
		assert.Empty(t, told.lines)
		assert.Len(t, endingLogged(s.bench, "program_renewed"), 1)

		third, err := s.renews(ctx, second.Refresh)
		require.NoError(t, err)
		assert.NotEqual(t, second.Refresh, third.Refresh)
	})

	t.Run("the same one again", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		replay := identity.ProjectOf(ctx).Ways.Times.ReplaySeconds * 1000
		require.NotZero(t, replay)
		grant, first := s.acts(s.in, t, s.editor, s.notes.Resource)
		second, err := s.renews(ctx, first.Refresh)
		require.NoError(t, err)

		s.clock.Add(replay - 1)
		again, err := s.renews(ctx, first.Refresh)
		require.NoError(t, err, "the answer was lost, or another process of the program has the same file")
		assert.NotEqual(t, second.Refresh, again.Refresh)
		for _, refresh := range []string{second.Refresh, again.Refresh} {
			_, err := s.renews(ctx, refresh)
			require.NoError(t, err, "each goes on with its own")
		}
		assert.NotEqual(t, strconv.FormatInt(s.now(), 10), renewUsed(ctx, t, s.bench, first.Refresh),
			"the time counts from the first use, or a copy could be used for ever")

		s.clock.Add(1)
		_, err = s.renews(ctx, first.Refresh)
		refused := benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramRenewalReused)
		assert.Equal(t, renewalDeadSay, refused.Error())
		assert.Empty(t, s.alive(ctx, t, s.alice), "with every chain of it")
		assert.Equal(t, endedRenewalReused, endingRead(ctx, t, s.bench, grant.ID).EndedWhy)
	})

	t.Run("one that is not for whoever shows it", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		other := s.known(ctx, t, "other", identity.ProgramByAddress)
		grant, tokens := s.acts(s.in, t, s.editor, s.notes.Resource)
		_, byHand := s.acts(s.in, t, "", s.notes.Resource)
		for name, tc := range map[string]struct {
			clientID, refresh string
			resources         []string
		}{
			"another program":            {other, tokens.Refresh, nil},
			"for another service":        {s.editor, tokens.Refresh, []string{"https://tasks.example.com"}},
			"for a second service":       {s.editor, tokens.Refresh, []string{s.notes.Resource, "https://tasks.example.com"}},
			"an access token":            {s.editor, tokens.Access, nil},
			"a token made by hand":       {s.editor, byHand.Access, nil},
			"one without its beginning":  {s.editor, strings.TrimPrefix(tokens.Refresh, identity.ProgramRefreshPrefix), nil},
			"one that nobody made":       {s.editor, identity.ProgramRefreshPrefix + benchSecret(), nil},
			"the beginning alone":        {s.editor, identity.ProgramRefreshPrefix, nil},
			"nothing":                    {s.editor, "", nil},
			"the id of the grant itself": {s.editor, grant.ID, nil},
		} {
			got, err := s.Renew(ctx, Credentials{ClientID: tc.clientID}, tc.refresh, "", tc.resources)
			refused := benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramRenewalDead)
			assert.Equal(t, renewalDeadSay, refused.Error(), name)
			assert.Empty(t, got, name)
		}
		_, err := s.renews(s.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.On = false }), tokens.Refresh)
		benchRefused(t, err, connect.CodeFailedPrecondition, refusal.ProgramsOff)
		_, err = s.renews(knownOther(ctx, t, s.bench), tokens.Refresh)
		require.Error(t, err, "another project knows neither the program nor its token")

		assert.Equal(t, "0", renewUsed(ctx, t, s.bench, tokens.Refresh), "none of it used it up")
		_, err = s.renews(ctx, tokens.Refresh)
		require.NoError(t, err)

		_, err = s.EndMine(s.in, Which{GrantID: grant.ID})
		require.NoError(t, err)
		endingTaken(t, s.bench)
		s.clock.Add(tokenHour)
		_, err = s.renews(ctx, tokens.Refresh)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramRenewalDead)
		assert.Empty(t, endingTaken(t, s.bench).mails, "one that comes twice after the end has nothing to end, and nobody is told again")
	})

	t.Run("for fewer scopes", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		_, tokens := s.acts(s.in, t, s.editor, s.notes.Resource)
		_, err := s.Renew(ctx, Credentials{ClientID: s.editor}, tokens.Refresh, "notes:read notes:delete", nil)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramScopeUnknown)
		assert.Equal(t, "0", renewUsed(ctx, t, s.bench, tokens.Refresh))

		for _, tc := range []struct{ asks, gets string }{
			{"notes:read", "notes:read"}, {"notes:write offline_access", "notes:write"}, {"", "notes:read notes:write"},
		} {
			tokens, err = s.Renew(ctx, Credentials{ClientID: s.editor}, tokens.Refresh, tc.asks, []string{s.notes.Resource})
			require.NoError(t, err, "it may ask for all again after it asked for fewer")
			assert.Equal(t, strings.Fields(tc.gets), tokens.Scopes)
			assert.Equal(t, tc.gets, s.learns(ctx, t, tokens.Access).Scope)
		}
	})

	t.Run("the new token says what is so now", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		signer, ok := s.d.Signer.(*jwttest.Signer)
		require.True(t, ok)
		_, tokens := s.acts(s.in, t, s.editor, s.notes.Resource)
		s.place(ctx, t, s.acme, s.alice, identity.RoleAdmin, identity.PlaceActive)
		tokens, err := s.renews(ctx, tokens.Refresh)
		require.NoError(t, err)
		says, err := jwt.VerifyProgramToken(tokens.Access, signer, benchOrigin)
		require.NoError(t, err)
		assert.Equal(t, identity.RoleAdmin, says.TenantRole)
	})

	t.Run("a refusal uses nothing up", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		_, tokens := s.acts(s.in, t, s.editor, s.notes.Resource)
		s.place(ctx, t, s.acme, s.alice, "", identity.PlaceSuspended)
		_, err := s.renews(ctx, tokens.Refresh)
		benchRefused(t, err, connect.CodePermissionDenied, refusal.ProgramNotLet)
		s.place(ctx, t, s.acme, s.alice, "", identity.PlaceActive)

		deps := s.d
		deps.Signer = tokenSigner{deps.Signer}
		_, err = New(deps).Renew(ctx, Credentials{ClientID: s.editor}, tokens.Refresh, "", nil)
		require.ErrorIs(t, err, errTokenSigner)

		assert.Equal(t, "0", renewUsed(ctx, t, s.bench, tokens.Refresh))
		_, err = s.renews(ctx, tokens.Refresh)
		require.NoError(t, err)
	})

	t.Run("until its end, and no longer", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		_, tokens := s.acts(s.in, t, s.editor, s.notes.Resource, func(g *identity.ProgramGrant) { g.EndsAtMs = s.now() + benchMinute })
		s.clock.Add(benchMinute - 20*1000)
		tokens, err := s.renews(ctx, tokens.Refresh)
		require.NoError(t, err)
		assert.Equal(t, 20, tokens.Seconds, "no token outlives what was given")
		s.clock.Add(20 * 1000)
		_, err = s.renews(ctx, tokens.Refresh)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramRenewalDead)
	})

	t.Run("not too often", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		_, one := s.acts(s.in, t, s.editor, s.notes.Resource)
		_, two := s.acts(s.in, t, s.editor, s.notes.Resource)
		deps := s.d
		deps.Asked = newKnownLimit(1)
		server, c := New(deps), Credentials{ClientID: s.editor}
		one, err := server.Renew(ctx, c, one.Refresh, "", nil)
		require.NoError(t, err)
		_, err = server.Renew(ctx, c, one.Refresh, "", nil)
		benchRefused(t, err, connect.CodeResourceExhausted, refusal.ProgramsAskTooOften)
		_, err = server.Renew(ctx, c, two.Refresh, "", nil)
		require.NoError(t, err, "each grant has a count of its own")
		s.clock.Add(benchMinute)
		_, err = server.Renew(ctx, c, one.Refresh, "", nil)
		require.NoError(t, err, "a wait costs the program nothing")
	})
}

// renewAgainst has a program renew while something is taken away that its grant hangs on, each round in a world of its own.
// In the first round the renewal comes first, in the second it comes last, and from then on both come at the same moment.
// Whichever way it goes, what the renewal gives is worth nothing once the end is over.
func renewAgainst(t *testing.T, ends standingEnding, rounds int, change ...func(*pgxpool.Config)) {
	t.Helper()
	b, ctx := newBench(t, change...)
	for round := range rounds {
		w := standingAdds(ctx, t, b, strconv.Itoa(round))
		builder := b.nonHuman(ctx, t, w.alice, w.acme)
		grant, tokens := b.acts(b.signedIn(ctx, t, w.alice, w.acme), t, w.program, w.resource, func(g *identity.ProgramGrant) {
			g.ActsAsUserID = builder
		})

		var next Tokens
		both := []func() error{
			func() (err error) {
				next, err = b.Renew(ctx, Credentials{ClientID: w.program, Network: benchNetwork}, tokens.Refresh, "", nil)
				return err
			},
			func() error { return ends(ctx, b, w, builder) },
		}
		errs, began := make([]error, 2), time.Now()
		switch round {
		case 0:
			errs[0], errs[1] = both[0](), both[1]()
			require.NoError(t, errs[0], "nothing was taken away yet")
		case 1:
			errs[1], errs[0] = both[1](), both[0]()
			require.Error(t, errs[0], "it was all gone")
		default:
			errs = together(t, 2, func(i int) error { return both[i]() })
		}
		require.Less(t, time.Since(began), 5*time.Second, "round %d", round)
		require.NoError(t, errs[1], "round %d", round)
		if errs[0] != nil {
			var refused *identity.Refusal
			require.ErrorAs(t, errs[0], &refused, "round %d", round)
			require.Empty(t, next, "round %d", round)
		}
		tradeOver(ctx, t, b, w, round, tokens, next)
		require.NotEqual(t, endedRenewalReused, endingRead(ctx, t, b, grant.ID).EndedWhy, "round %d", round)
	}
}

func TestRenewRaces(t *testing.T) {
	t.Parallel()
	for name, ends := range standingEndings() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			renewAgainst(t, ends, 12)
		})
	}

	t.Run("two processes of one program", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		servers := []*Service{s.Service, s.second()}
		for range 12 {
			_, tokens := s.acts(s.in, t, s.editor, s.notes.Resource)
			got := make([]Tokens, len(servers))
			for _, err := range together(t, len(servers), func(i int) (err error) {
				got[i], err = servers[i].Renew(ctx, Credentials{ClientID: s.editor}, tokens.Refresh, "", nil)
				return err
			}) {
				require.NoError(t, err)
			}
			require.NotEqual(t, got[0].Refresh, got[1].Refresh)
			for _, of := range got {
				_, err := s.renews(ctx, of.Refresh)
				require.NoError(t, err, "both chains go on")
			}
		}
	})

	t.Run("twenty at once", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		grant, tokens := s.acts(s.in, t, s.editor, s.notes.Resource)
		got := make([]Tokens, 20)
		for _, err := range together(t, len(got), func(i int) (err error) {
			got[i], err = s.renews(ctx, tokens.Refresh)
			return err
		}) {
			require.NoError(t, err)
		}
		assert.Equal(t, "21 1", s.text(ctx, t, `SELECT count(*) || ' ' || count(*) FILTER (WHERE used_at_ms > 0) FROM program_tokens WHERE grant_id = $1`, grant.ID))
		assert.Equal(t, 1, answerActing(ctx, t, s.bench, s.alice))
	})

	t.Run("a copy at the same moment as its program", func(t *testing.T) {
		t.Parallel()
		s, ctx := newTradeScene(t)
		for range 12 {
			grant, first := s.acts(s.in, t, s.editor, s.notes.Resource)
			second, err := s.renews(ctx, first.Refresh)
			require.NoError(t, err)
			s.clock.Add(identity.ProjectOf(ctx).Ways.Times.ReplaySeconds * 1000)
			errs := together(t, 2, func(i int) error {
				_, err := s.renews(ctx, []string{first.Refresh, second.Refresh}[i])
				return err
			})
			benchRefused(t, errs[0], connect.CodeInvalidArgument, refusal.ProgramRenewalReused)
			if errs[1] != nil {
				benchRefused(t, errs[1], connect.CodeInvalidArgument, refusal.ProgramRenewalDead)
			}
			require.Equal(t, endedRenewalReused, endingRead(ctx, t, s.bench, grant.ID).EndedWhy)
			require.Empty(t, s.alive(ctx, t, s.alice))
		}
	})
}

func TestStillGood(t *testing.T) {
	t.Parallel()
	const minute = int64(60)
	for name, tc := range map[string]struct {
		token  identity.ProgramToken
		replay int64
		want   use
	}{
		"never used":                        {identity.ProgramToken{MadeAtMs: 1}, minute, useGood},
		"never used, and none taken twice":  {identity.ProgramToken{}, 0, useGood},
		"used this moment":                  {identity.ProgramToken{UsedAtMs: benchAt}, minute, useGood},
		"used in the last moment that is":   {identity.ProgramToken{UsedAtMs: benchAt - 59_999}, minute, useGood},
		"used one moment before that":       {identity.ProgramToken{UsedAtMs: benchAt - 60_000}, minute, useCopy},
		"used long ago":                     {identity.ProgramToken{UsedAtMs: 1}, minute, useCopy},
		"used where the clock is ahead":     {identity.ProgramToken{UsedAtMs: benchAt + 5000}, minute, useGood},
		"used, and none taken twice":        {identity.ProgramToken{UsedAtMs: benchAt}, 0, useCopy},
		"used ahead, and none taken twice":  {identity.ProgramToken{UsedAtMs: benchAt + 5000}, 0, useCopy},
		"one moment left":                   {identity.ProgramToken{ExpiresAtMs: benchAt + 1}, minute, useGood},
		"it ran out":                        {identity.ProgramToken{ExpiresAtMs: benchAt}, minute, useDead},
		"it ran out, and was used long ago": {identity.ProgramToken{ExpiresAtMs: benchAt, UsedAtMs: 1}, minute, useDead},
	} {
		assert.Equal(t, tc.want, stillGood(tc.token, tc.replay, benchAt), name)
	}
}

func TestNarrowed(t *testing.T) {
	t.Parallel()
	has := []string{"notes:read", "notes:write", "notes:share"}
	for asked, want := range map[string][]string{
		"": has, "  ": has, "notes:read notes:write notes:share": has, "offline_access": has, "openid offline_access": has,
		"notes:write": {"notes:write"}, "notes:share  notes:read notes:share": {"notes:read", "notes:share"},
		"notes:read offline_access": {"notes:read"},
	} {
		got, err := narrowed(has, asked)
		require.NoError(t, err, "%q", asked)
		assert.Equal(t, want, got, "%q", asked)
	}
	for _, asked := range []string{"notes:delete", "notes:read notes:delete", "NOTES:READ", "notes:", "*"} {
		got, err := narrowed(has, asked)
		refused := benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramScopeUnknown)
		assert.NotContains(t, refused.Error(), asked)
		assert.Nil(t, got, "%q", asked)
	}
	assert.Equal(t, []string{"notes:read", "notes:write", "notes:share"}, has, "the grant keeps what it has")
}

func TestRenewalCameTwice(t *testing.T) {
	t.Parallel()
	const elsewhere = "198.51.100.77"
	s, ctx := newTradeScene(t)
	grant, first := s.acts(s.in, t, s.editor, s.notes.Resource)
	second, err := s.renews(ctx, first.Refresh)
	require.NoError(t, err)
	third, err := s.renews(ctx, first.Refresh)
	require.NoError(t, err)
	require.True(t, s.learns(ctx, t, second.Access).Active)
	endingTaken(t, s.bench)
	s.logs.TakeAll()

	refused := benchRefused(t, s.renewalCameTwice(ctx, grant, elsewhere), connect.CodeInvalidArgument, refusal.ProgramRenewalReused)
	assert.Equal(t, renewalDead().Error(), refused.Error(), "whoever has the copy learns not that it was noticed")
	assert.Empty(t, s.alive(ctx, t, s.alice), "every chain of it ended")
	assert.Equal(t, Worth{}, s.learns(ctx, t, second.Access), "the service learns it at once")
	ended := endingRead(ctx, t, s.bench, grant.ID)
	assert.Equal(t, []any{endedRenewalReused, s.now()}, []any{ended.EndedWhy, ended.EndedAtMs})

	told := endingTaken(t, s.bench)
	assert.Len(t, wordsMails(told, mailEnded), 1)
	assert.Equal(t, 1, wordsLines(told, auditEnded))
	require.Equal(t, 1, wordsLines(told, auditReused))
	line := told.lines[slices.IndexFunc(told.lines, func(line identity.AuditEvent) bool { return line.EventType == auditReused })]
	assert.Equal(t, elsewhere, line.IPAddress, "the network is the one trace of whoever came")
	for _, token := range []string{first.Refresh, second.Refresh, third.Refresh, second.Access} {
		assert.NotContains(t, string(line.Details), token)
	}

	refused = benchRefused(t, s.renewalCameTwice(ctx, grant, elsewhere), connect.CodeInvalidArgument, refusal.ProgramRenewalReused)
	assert.Equal(t, renewalDeadSay, refused.Error())
	assert.Equal(t, ended, endingRead(ctx, t, s.bench, grant.ID), "it ended before")
	told = endingTaken(t, s.bench)
	assert.Empty(t, told.mails, "and is told once")
	assert.Empty(t, told.lines)

	// It ends for somebody whose account is stopped, too.
	grant, _ = s.acts(s.in, t, s.editor, s.notes.Resource)
	standingAccount(ctx, t, s.bench, s.alice, identity.StatusDeactivated)
	benchRefused(t, s.renewalCameTwice(ctx, grant, elsewhere), connect.CodeInvalidArgument, refusal.ProgramRenewalReused)
	assert.Zero(t, answerActing(ctx, t, s.bench, s.alice))
}
