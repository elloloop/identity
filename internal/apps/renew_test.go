package apps

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// firstRenewal gives an app session its first renewal token, as whoever gives its first access token does.
func (b *insideBench) firstRenewal(ctx context.Context, t *testing.T, session identity.AppSession) string {
	t.Helper()
	token := newRenewal(session.ID)
	require.NoError(t, b.keepRenewal(ctx, renewal{ID: session.ID, Next: token, NowMs: b.now()}))
	return token
}

// renewal returns what is kept of a renewal token of an app session, or nil.
func (b *insideBench) renewal(ctx context.Context, t *testing.T, session identity.AppSession, token string) *store.AppRenewal {
	t.Helper()
	kept, err := b.d.Openings.Renewal(ctx, session.ID, renewalDigest(token))
	require.NoError(t, err)
	return kept
}

// renewing has somebody inside an app that renews, and returns that with the first token.
func (b *insideBench) renewing(ctx context.Context, t *testing.T) (identity.AppSession, string) {
	t.Helper()
	app := b.app(ctx, t, "", insideUntold)
	session := b.puts(ctx, t, identity.AppSession{ClientID: app.Client.ID, UserID: "alice", SID: "phone"}, nil)
	return session, b.firstRenewal(ctx, t, session)
}

// renews renews an app session, which must work, and returns the token that comes next.
func (b *insideBench) renews(ctx context.Context, t *testing.T, clientID, token string) string {
	t.Helper()
	_, next, err := b.Renew(ctx, clientID, token)
	require.NoError(t, err)
	return next
}

func TestRenew(t *testing.T) {
	t.Parallel()

	t.Run("the answer has the session as it is now, and a token that renews next", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		b.later(insideMinute)

		renewed, next, err := b.Renew(ctx, session.ClientID, token)
		require.NoError(t, err)
		assert.Equal(t, session.ID, renewed.ID)
		assert.Equal(t, "alice", renewed.UserID)
		assert.Equal(t, b.now(), renewed.RenewedAtMs)
		assert.Equal(t, session.ExpiresAtMs, renewed.ExpiresAtMs, "renewing makes nothing last longer")
		assert.Equal(t, &store.AppRenewal{
			SHA256: renewalDigest(next), ProjectID: session.ProjectID, AppSessionID: session.ID, MadeAtMs: b.now(),
			IssuedFor: renewalDigest(token),
		}, b.renewal(ctx, t, session, next), "the token itself is kept nowhere")
		assert.Equal(t, b.now(), b.renewal(ctx, t, session, token).UsedAtMs)
		assert.Equal(t, b.kept(ctx, t, session).AppSession, renewed)
		assert.Equal(t, []insideUse{{SID: "phone"}}, b.sessions.used)

		app, err := b.d.Apps.Get(ctx, session.ClientID)
		require.NoError(t, err)
		require.NotNil(t, app)
		assert.Equal(t, b.now(), app.LastRenewedAtMs)

		assert.NotContains(t, []string{token, next}, b.renews(ctx, t, session.ClientID, next))
		assert.Empty(t, b.lines(ctx, t, "app_closed"))
		assert.False(t, b.woken())
	})

	t.Run("an app that cannot be seen to renew gets its token all the same", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b, ctx := newInsideBench(t, cut.Into)
		session, token := b.renewing(ctx, t)
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "SET last_renewed_at_ms") {
				return storetest.Lost
			}
			return storetest.Answered
		})

		next := b.renews(ctx, t, session.ClientID, token)
		assert.Equal(t, 1, b.logged("writing that an app renews failed"))
		cut.When(nil)
		b.renews(ctx, t, session.ClientID, next)
	})
}

func TestRenewWith(t *testing.T) {
	t.Parallel()
	first, second := renewalDigest("the first access token"), renewalDigest("the second access token")
	// given returns the renewal token that an access token stands with, or nil where the access token stopped.
	given := func(ctx context.Context, t *testing.T, b *insideBench, access []byte) *store.AppRenewal {
		t.Helper()
		with, err := b.d.Openings.RenewalOfAccess(ctx, access)
		require.NoError(t, err)
		return with
	}

	t.Run("the access token given out with the one shown stops with the renewal", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		_, token, err := b.renewWith(ctx, session.ClientID, token, first, b.now()+insideMinute)
		require.NoError(t, err)
		require.NotNil(t, given(ctx, t, b, first))

		_, next, err := b.renewWith(ctx, session.ClientID, token, second, b.now()+insideHour)
		require.NoError(t, err)
		assert.Nil(t, given(ctx, t, b, first))
		assert.Equal(t, &store.AppRenewal{
			SHA256: renewalDigest(next), ProjectID: session.ProjectID, AppSessionID: session.ID, MadeAtMs: b.now(),
			AccessSHA256: second, AccessExpiresAtMs: b.now() + insideHour, IssuedFor: renewalDigest(token),
		}, given(ctx, t, b, second))
	})

	t.Run("two that renewed with one token each keep their access", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		for _, access := range [][]byte{first, second} {
			_, _, err := b.renewWith(ctx, session.ClientID, token, access, b.now()+insideHour)
			require.NoError(t, err)
		}
		assert.NotNil(t, given(ctx, t, b, first))
		assert.NotNil(t, given(ctx, t, b, second))
	})

	t.Run("a token that came again gives no access, and stops what there was", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		next := b.renews(ctx, t, session.ClientID, token)
		_, _, err := b.renewWith(ctx, session.ClientID, next, first, b.now()+insideHour)
		require.NoError(t, err)
		b.later(insideReplay + 1)

		_, _, err = b.renewWith(ctx, session.ClientID, token, second, b.now()+insideHour)
		insideRefused(t, err, connect.CodeUnauthenticated, refusal.AppRenewalReused)
		assert.Nil(t, given(ctx, t, b, second), "whoever holds a copy gets nothing that opens anything")
		assert.Nil(t, given(ctx, t, b, first))
	})

	t.Run("the access token of an answer that was lost stops with it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		_, _, err := b.renewWith(ctx, session.ClientID, token, first, b.now()+insideHour)
		require.NoError(t, err)
		b.later(insideReplay + 1)

		_, _, err = b.renewWith(ctx, session.ClientID, token, second, b.now()+insideHour)
		require.NoError(t, err)
		assert.Nil(t, given(ctx, t, b, first))
		assert.NotNil(t, given(ctx, t, b, second))
	})
}

func TestRenewOnce(t *testing.T) {
	t.Parallel()

	// refused is a renewal that gets nothing, whatever it is refused for.
	refused := func(ctx context.Context, t *testing.T, b *insideBench, clientID, token string, reason refusal.Reason) {
		t.Helper()
		session, next, err := b.Renew(ctx, clientID, token)
		said := insideRefused(t, err, connect.CodeUnauthenticated, reason)
		assert.Equal(t, "this session has ended", said.Say, "one that was stolen reads like one that is old")
		assert.Empty(t, session)
		assert.Empty(t, next)
	}

	t.Run("the newest is taken each time", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		for range 3 {
			b.later(insideMinute)
			token = b.renews(ctx, t, session.ClientID, token)
		}
		assert.Empty(t, b.endedWhy(ctx, t, session))
	})

	t.Run("one that was traded is answered again for as long as the project says, and both go on", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		one := b.renews(ctx, t, session.ClientID, token)
		b.later(insideReplay)
		other := b.renews(ctx, t, session.ClientID, token)
		assert.NotEqual(t, one, other)

		for range 3 {
			b.later(insideMinute)
			one, other = b.renews(ctx, t, session.ClientID, one), b.renews(ctx, t, session.ClientID, other)
		}
		assert.Empty(t, b.endedWhy(ctx, t, session))
	})

	t.Run("after that it is answered anew where nothing of its answer was used", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		lost := b.renews(ctx, t, session.ClientID, token)
		b.later(10 * insideMinute)

		b.renews(ctx, t, session.ClientID, token)
		said := b.logs.FilterMessage("app_lost_answer_accepted").All()
		require.Len(t, said, 1)
		assert.Equal(t, map[string]any{
			"project_id": session.ProjectID, "tenant_id": session.TenantID, "user_id": session.UserID,
			"client_id": session.ClientID, "app_session_id": session.ID, "seconds_since_use": int64(600), "retired": int64(1), "retired_before": int64(0),
		}, said[0].ContextMap(), "and nothing of a token")
		b.later(10 * insideMinute)
		next := b.renews(ctx, t, session.ClientID, b.renews(ctx, t, session.ClientID, token))
		assert.Empty(t, b.endedWhy(ctx, t, session), "the next answer may be lost, too")
		said = b.logs.FilterMessage("app_lost_answer_accepted").All()
		require.Len(t, said, 2)
		assert.Equal(t, int64(1), said[1].ContextMap()["retired_before"], "the line says that it is not the first time")

		refused(ctx, t, b, session.ClientID, lost, refusal.AppRenewalReused)
		assert.Equal(t, EndedRenewalReused, b.endedWhy(ctx, t, session), "what was taken back is in two hands")
		refused(ctx, t, b, session.ClientID, next, refusal.AppSessionEnded)
	})

	t.Run("after that it ends the session where ten answers were lost before", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		newest := b.renews(ctx, t, session.ClientID, token)
		for range 10 {
			b.later(insideReplay + 1)
			newest = b.renews(ctx, t, session.ClientID, token)
		}
		assert.Len(t, b.logs.FilterMessage("app_lost_answer_accepted").All(), 10)
		assert.Empty(t, b.endedWhy(ctx, t, session))
		b.later(insideReplay + 1)

		refused(ctx, t, b, session.ClientID, token, refusal.AppRenewalReused)
		assert.Equal(t, EndedRenewalReused, b.endedWhy(ctx, t, session))
		refused(ctx, t, b, session.ClientID, newest, refusal.AppSessionEnded)
	})

	t.Run("ten answers within that time are one that was lost", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		for range 10 {
			b.renews(ctx, t, session.ClientID, token)
		}
		for _, want := range [][2]any{{int64(10), int64(0)}, {int64(1), int64(10)}} {
			b.later(insideReplay + 1)
			b.logs.TakeAll()
			b.renews(ctx, t, session.ClientID, token)
			said := b.logs.FilterMessage("app_lost_answer_accepted").All()
			require.Len(t, said, 1)
			fields := said[0].ContextMap()
			assert.Equal(t, want, [2]any{fields["retired"], fields["retired_before"]})
		}
		assert.Empty(t, b.endedWhy(ctx, t, session))
	})

	t.Run("after that it ends the session where a release before kept no record", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		b.renews(ctx, t, session.ClientID, token)
		_, err := b.db.Exec(ctx, `UPDATE app_renewals SET issued_for = NULL WHERE app_session_id = $1`, session.ID)
		require.NoError(t, err)
		b.later(insideReplay + 1)
		refused(ctx, t, b, session.ClientID, token, refusal.AppRenewalReused)
		assert.Equal(t, EndedRenewalReused, b.endedWhy(ctx, t, session))
	})

	t.Run("after that it ends the session where its answer was used, and that stays though the call is refused", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		app := b.app(ctx, t, "", insideUntold)
		// An app may take to being told while somebody is inside it with a token.
		session := b.puts(ctx, t, identity.AppSession{ClientID: app.Client.ID, UserID: "alice", SID: "phone"}, insideTell())
		token := b.firstRenewal(ctx, t, session)
		next := b.renews(ctx, t, session.ClientID, b.renews(ctx, t, session.ClientID, token))
		b.later(insideReplay + 1)

		refused(ctx, t, b, session.ClientID, token, refusal.AppRenewalReused)
		row := b.kept(ctx, t, session)
		assert.Equal(t, EndedRenewalReused, row.EndedWhy)
		assert.Equal(t, b.now(), row.EndedAtMs)
		assert.Equal(t, b.now(), row.NextTellAtMs, "its app is told")
		assert.True(t, b.woken())
		assert.Equal(t, 1, b.refusedAs(refusal.AppRenewalReused))
		lines := b.lines(ctx, t, "app_closed")
		require.Len(t, lines, 1)
		assert.Equal(t, map[string]string{"app_session_id": session.ID, "why": EndedRenewalReused}, insideSays(t, lines[0]))

		refused(ctx, t, b, session.ClientID, next, refusal.AppSessionEnded)
		assert.Len(t, b.lines(ctx, t, "app_closed"), 1, "it ended once")
	})

	t.Run("the time counts from the first trade, however often it is answered", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		for range 3 {
			b.renews(ctx, t, session.ClientID, b.renews(ctx, t, session.ClientID, token))
			b.later(insideReplay / 2)
		}
		refused(ctx, t, b, session.ClientID, token, refusal.AppRenewalReused)
		assert.Equal(t, EndedRenewalReused, b.endedWhy(ctx, t, session))
	})

	for name, part := range map[string]string{"asked for": "bool_or(issued_for", "taken back": "SET retired_at_ms"} {
		t.Run("a lost answer that cannot be "+name+" is an error, and ends nothing", func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			b, ctx := newInsideBench(t, cut.Into)
			session, token := b.renewing(ctx, t)
			lost := b.renews(ctx, t, session.ClientID, token)
			b.later(insideReplay + 1)
			cut.When(func(sql string) storetest.Fate {
				if strings.Contains(sql, part) {
					return storetest.Lost
				}
				return storetest.Answered
			})

			_, next, err := b.Renew(ctx, session.ClientID, token)

			cut.When(nil)
			require.Error(t, err)
			var refused *identity.Refusal
			require.NotErrorAs(t, err, &refused, "it is a fault of ours")
			assert.Empty(t, next)
			assert.Empty(t, b.endedWhy(ctx, t, session))
			assert.Nil(t, b.renewal(ctx, t, session, lost).RetiredAtMs, "nothing was taken back")
			assert.Empty(t, b.logs.FilterMessage("app_lost_answer_accepted").All())
			b.renews(ctx, t, session.ClientID, token)
		})
	}

	t.Run("in a project without such a time it is good once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		project := identity.ProjectOf(ctx)
		project.Ways.Times.ReplaySeconds = 0
		ctx = identity.WithProject(ctx, project)
		session, token := b.renewing(ctx, t)
		b.renews(ctx, t, session.ClientID, token)

		refused(ctx, t, b, session.ClientID, token, refusal.AppRenewalReused)
		assert.Equal(t, EndedRenewalReused, b.endedWhy(ctx, t, session))
	})

	t.Run("one made up for a session that is there gets nothing and ends nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		refused(ctx, t, b, session.ClientID, newRenewal(session.ID), refusal.AppSessionEnded)
		assert.Empty(t, b.endedWhy(ctx, t, session), "an id is no secret, so whoever knows it puts nobody out")
		b.renews(ctx, t, session.ClientID, token)
	})

	t.Run("one of another session of the app", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		other := b.puts(ctx, t, identity.AppSession{ClientID: session.ClientID, UserID: "bob", SID: "desk"}, nil)
		theirs := b.firstRenewal(ctx, t, other)
		mixed := renewalPrefix + session.ID + theirs[len(renewalPrefix)+renewalIDLen:]
		refused(ctx, t, b, session.ClientID, mixed, refusal.AppSessionEnded)
		b.renews(ctx, t, session.ClientID, token)
		b.renews(ctx, t, session.ClientID, theirs)
	})

	t.Run("another app's gets nothing and ends nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		other := b.app(ctx, t, "", insideUntold)

		refused(ctx, t, b, other.Client.ID, token, refusal.AppSessionEnded)
		assert.Empty(t, b.endedWhy(ctx, t, session))
		b.renews(ctx, t, session.ClientID, token)
	})

	t.Run("one of a session that ended", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		ended, err := b.End(ctx, identity.Which{SID: session.SID}, EndedSignedOut)
		require.NoError(t, err)
		require.Equal(t, 1, ended)
		assert.Nil(t, b.renewal(ctx, t, session, token), "nothing of it is kept")

		refused(ctx, t, b, session.ClientID, token, refusal.AppSessionEnded)
		assert.Equal(t, EndedSignedOut, b.endedWhy(ctx, t, session), "it keeps the reason it has")
		assert.Zero(t, b.refusedAs(refusal.AppRenewalReused))
	})

	t.Run("one of a session whose time is over, before anything has marked it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		b.clock.Store(session.ExpiresAtMs)

		refused(ctx, t, b, session.ClientID, token, refusal.AppSessionEnded)
		assert.Empty(t, b.endedWhy(ctx, t, session))
	})

	t.Run("a visit that ran out ends the app session, and that stays though the call is refused", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		b.sessions.fault = identity.Refuse(connect.CodeUnauthenticated, refusal.SessionOver, "this session is over")

		refused(ctx, t, b, session.ClientID, token, refusal.AppSessionEnded)
		assert.Equal(t, EndedVisits, b.endedWhy(ctx, t, session))
		assert.Len(t, b.lines(ctx, t, "app_closed"), 1)
	})

	t.Run("a session that cannot be read is an error, and ends nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		b.sessions.fault = errInside

		_, _, err := b.Renew(ctx, session.ClientID, token)
		require.ErrorIs(t, err, errInside)
		assert.Empty(t, b.endedWhy(ctx, t, session))
		b.sessions.fault = nil
		b.renews(ctx, t, session.ClientID, token)
	})

	t.Run("a shape that is not ours ends nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		session, token := b.renewing(ctx, t)
		for _, shown := range []string{"", session.ID, token + "A", token[:len(token)-1], strings.ToLower(token)} {
			refused(ctx, t, b, session.ClientID, shown, refusal.AppSessionEnded)
		}
		assert.Empty(t, b.endedWhy(ctx, t, session))
		b.renews(ctx, t, session.ClientID, token)
	})

	t.Run("one whose app session nobody has", func(t *testing.T) {
		t.Parallel()
		b, ctx := newInsideBench(t)
		app := b.app(ctx, t, "", insideUntold)
		refused(ctx, t, b, app.Client.ID, newRenewal(identity.NewID()), refusal.AppSessionEnded)
	})
}

func TestRenewTwoAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newInsideBench(t, insideMost(4))
	session, token := b.renewing(ctx, t)

	var (
		next  [2]string
		fault [2]error
	)
	renew := func(i int) func() {
		return func() { _, next[i], fault[i] = b.Renew(ctx, session.ClientID, token) }
	}
	insideAtOnce(renew(0), renew(1))

	require.NoError(t, fault[0])
	require.NoError(t, fault[1])
	assert.NotEqual(t, next[0], next[1])
	for _, got := range next {
		id, ours := readRenewal(got)
		assert.True(t, ours)
		assert.Equal(t, session.ID, id)
	}
	for _, got := range next {
		b.renews(ctx, t, session.ClientID, got)
	}
	assert.Empty(t, b.endedWhy(ctx, t, session))
	assert.Empty(t, b.lines(ctx, t, "app_closed"))
}

func TestRenewTwoLateAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newInsideBench(t, insideMost(4))
	session, token := b.renewing(ctx, t)
	b.renews(ctx, t, session.ClientID, token)
	b.later(insideReplay + 1)

	var (
		next  [2]string
		fault [2]error
	)
	renew := func(i int) func() {
		return func() { _, next[i], fault[i] = b.Renew(ctx, session.ClientID, token) }
	}
	insideAtOnce(renew(0), renew(1))

	require.NoError(t, fault[0])
	require.NoError(t, fault[1])
	taken := 0
	for _, got := range next {
		if b.renewal(ctx, t, session, got).RetiredAtMs != nil {
			taken++
		}
	}
	assert.Equal(t, 1, taken, "the second took back what the first got")
	assert.Empty(t, b.endedWhy(ctx, t, session))
}

// Somebody who is put out while their app renews comes back with nothing: whichever of the two is first, the session is
// over at the end and no token of it renews.
func TestRenewWhileItEnds(t *testing.T) {
	t.Parallel()
	b, ctx := newInsideBench(t, insideMost(4))
	for range 10 {
		session, token := b.renewing(ctx, t)
		var (
			next       string
			fault, bad error
		)
		insideAtOnce(
			func() { _, next, fault = b.Renew(ctx, session.ClientID, token) },
			func() { _, bad = b.End(ctx, identity.Which{SID: session.SID}, EndedSignedOut) },
		)
		require.NoError(t, bad)
		assert.Equal(t, EndedSignedOut, b.endedWhy(ctx, t, session))
		if fault != nil {
			insideRefused(t, fault, connect.CodeUnauthenticated, refusal.AppSessionEnded)
			next = token
		}
		_, _, fault = b.Renew(ctx, session.ClientID, next)
		insideRefused(t, fault, connect.CodeUnauthenticated, refusal.AppSessionEnded)
	}
}

func TestTrading(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		usedAtMs, seconds int64
		want              bool
	}{
		"never traded":                  {0, 10, true},
		"never traded, and no time":     {0, 0, true},
		"just now":                      {insideAt, 10, true},
		"just now, and no time":         {insideAt, 0, false},
		"at the last moment":            {insideAt - 10_000, 10, true},
		"a millisecond too late":        {insideAt - 10_001, 10, false},
		"by a clock that is not as far": {insideAt + 5, 10, true},
	} {
		assert.Equal(t, c.want, trading(store.AppRenewal{UsedAtMs: c.usedAtMs}, c.seconds, insideAt), name)
	}
}

func TestNewRenewal(t *testing.T) {
	t.Parallel()
	id := identity.NewID()
	token := newRenewal(id)

	of, ours := readRenewal(token)
	assert.True(t, ours)
	assert.Equal(t, id, of)
	assert.True(t, strings.HasPrefix(token, "oidcr_"+id+"."))
	assert.Len(t, token, len("oidcr_")+32+1+52)
	assert.NotEqual(t, token, newRenewal(id), "nobody who knows the id knows the token")
}

func TestRenewalDigest(t *testing.T) {
	t.Parallel()
	// The SHA-256 of "abc", as its standard gives it.
	assert.Equal(t, []byte{
		0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
		0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
	}, renewalDigest("abc"))
}

func TestReadRenewal(t *testing.T) {
	t.Parallel()
	id, secret := strings.Repeat("0a", 16), strings.Repeat("A7", 26)
	good := renewalPrefix + id + "." + secret
	for name, c := range map[string]struct {
		token string
		ours  bool
	}{
		"one of ours":                       {good, true},
		"another prefix":                    {"oidct_" + id + "." + secret, false},
		"no prefix":                         {strings.Repeat("x", len(renewalPrefix)) + id + "." + secret, false},
		"no dot":                            {renewalPrefix + id + "A" + secret, false},
		"the dot at another place":          {renewalPrefix + id[1:] + "." + secret + "A", false},
		"too long":                          {good + "A", false},
		"too short":                         {good[:len(good)-1], false},
		"only the prefix":                   {renewalPrefix, false},
		"empty":                             {"", false},
		"an id that is not hex":             {renewalPrefix + strings.Repeat("0g", 16) + "." + secret, false},
		"an id in capitals":                 {renewalPrefix + strings.ToUpper(id) + "." + secret, false},
		"a secret of other letters":         {renewalPrefix + id + "." + strings.Repeat("a7", 26), false},
		"a second dot":                      {renewalPrefix + id + "." + secret[:51] + ".", false},
		"a letter of more than one byte":    {renewalPrefix + id + "." + secret[:50] + "é", false},
		"a space before it":                 {" " + good[:len(good)-1], false},
		"a line that ends inside the token": {renewalPrefix + id + "." + secret[:51] + "\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, ours := readRenewal(c.token)
			assert.Equal(t, c.ours, ours)
			if c.ours {
				assert.Equal(t, id, got)
			} else {
				assert.Empty(t, got)
			}
		})
	}
}

func FuzzReadRenewal(f *testing.F) {
	for _, token := range []string{
		"", ".", renewalPrefix, newRenewal(strings.Repeat("0", renewalIDLen)), strings.Repeat("oidcr_.", 13), "oidcr_é.",
	} {
		f.Add(token)
	}
	f.Fuzz(func(t *testing.T, token string) {
		id, ours := readRenewal(token)
		if !ours {
			assert.Empty(t, id)
			return
		}
		assert.Regexp(t, `\A[0-9a-f]{32}\z`, id)
		assert.True(t, strings.HasPrefix(token, renewalPrefix+id+"."))
	})
}

func TestRenews(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		app  identity.App
		want bool
	}{
		"one that is told nothing":  {identity.App{Kind: KindOIDC}, true},
		"one that is told":          {identity.App{Kind: KindOIDC, SignOutURL: insideEnds}, false},
		"a gate, which asks":        {identity.App{Kind: KindGate}, false},
		"one that speaks SAML":      {identity.App{Kind: KindSAML}, false},
		"a SAML app that is told":   {identity.App{Kind: KindSAML, SignOutURL: insideEnds}, false},
		"a gate that is told, also": {identity.App{Kind: KindGate, SignOutURL: insideEnds}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, renews(c.app))
		})
	}
}
