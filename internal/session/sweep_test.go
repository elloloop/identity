package session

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

// endingDay is a day in the milliseconds the clock counts in.
const endingDay = 24 * enteringHour

// endingSwept runs a sweep that must work, and returns how many it says.
func endingSwept(ctx context.Context, t *testing.T, sweep func(context.Context) (int, error)) int {
	t.Helper()
	n, err := sweep(ctx)
	require.NoError(t, err)
	return n
}

func TestSweepSessions(t *testing.T) {
	t.Parallel()

	t.Run("those nobody renewed in time", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		ranOut, renewed := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
		machine := b.endingRun(ctx, t, b.nonHuman(ctx, t, alice.id))
		b.later(ranOutMarginMs)
		within := b.session(ctx, t, alice.id, alice.own)
		b.later(1)
		left := b.session(ctx, t, alice.id, alice.own)
		b.renews(ctx, t, renewed.token, "")

		b.clock.Store(enteringAt + b.set.RenewSeconds*1000 + ranOutMarginMs)
		assert.Equal(t, 1, endingSwept(ctx, t, b.SweepSessions))

		b.endingEach(ctx, t, whyExpired, ranOut)
		b.endingEach(ctx, t, "", within, left, renewed, machine)
		lines := b.lines(ctx, t, auditEnded, alice.id)
		require.Equal(t, []string{whyExpired}, enteringSays(t, "why", lines))
		assert.Equal(t, bySystem, lines[0].Actor)
		assert.Equal(t, []enteringTold{{
			Which: identity.Which{ProjectID: identity.ProjectOf(ctx).ID, UserID: alice.id, SID: ranOut.sid}, Why: appsSession,
		}}, b.apps.endings(), "an app that stayed open closes")
		b.refuses(ctx, t, Renewal{Token: ranOut.token}, connect.CodeUnauthenticated, refusal.SessionOver)
		b.renews(ctx, t, left.token, "") // Its token has a moment left.

		b.later(ranOutMarginMs)
		assert.Equal(t, 1, endingSwept(ctx, t, b.SweepSessions), "the margin of the other is over now")
		b.endingEach(ctx, t, whyExpired, within)
		b.endingEach(ctx, t, "", left, renewed, machine)
	})

	t.Run("nothing to do", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		assert.Zero(t, endingSwept(ctx, t, b.SweepSessions))
		b.endingEach(ctx, t, "", s)
		assert.Empty(t, b.lines(ctx, t, auditEnded, alice.id))
	})

	t.Run("more than a round takes", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		b.exec(ctx, t, `INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms)
			SELECT 'row ' || n || $2::text, $1::text, 'session ' || n || $2::text, $2::text, $3::bigint
			FROM generate_series(1, $4::int) AS n`,
			identity.ProjectOf(ctx).ID, alice.id, enteringAt-enteringHour, sweepAtOnce+1)

		assert.Equal(t, sweepAtOnce+1, endingSwept(ctx, t, b.SweepSessions))

		assert.Zero(t, b.liveOf(ctx, t, alice.id))
		assert.Len(t, b.apps.endings(), sweepAtOnce+1)
	})

	t.Run("one that cannot be told of stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.later(b.set.RenewSeconds*1000 + ranOutMarginMs)
		b.events.fault = errEntering

		n, err := b.SweepSessions(ctx)

		require.ErrorIs(t, err, errEntering)
		assert.Zero(t, n)
		b.endingEach(ctx, t, "", s)
		b.events.fault = nil
		assert.Equal(t, 1, endingSwept(ctx, t, b.SweepSessions), "the next sweep ends it")
	})

	t.Run("two servers at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t, enteringMost(4))
		another := New(b.d)
		alice := b.alice(ctx, t)
		const each = 10
		for n := range 20 {
			for range each {
				b.session(ctx, t, alice.id, alice.own)
			}
			b.later(b.set.RenewSeconds*1000 + ranOutMarginMs)
			var swept [2]int
			var errs [2]error

			enteringAtOnce(
				func() { swept[0], errs[0] = b.SweepSessions(ctx) },
				func() { swept[1], errs[1] = another.SweepSessions(ctx) },
			)

			require.NoError(t, errs[0], enteringRound(n))
			require.NoError(t, errs[1], enteringRound(n))
			require.Equal(t, each, swept[0]+swept[1], enteringRound(n))
			require.Zero(t, b.liveOf(ctx, t, alice.id), enteringRound(n))
			require.Len(t, b.apps.endings(), (n+1)*each, "%s: each ends once", enteringRound(n))
		}
	})
}

// endingRows counts what a project has of what a sweep deletes.
type endingRows struct{ Sessions, Tokens, Handoffs int }

func (b *enteringBench) endingRows(ctx context.Context, t *testing.T) endingRows {
	t.Helper()
	var rows endingRows
	require.NoError(t, b.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM sessions WHERE project_id = $1),
		(SELECT count(*) FROM refresh_tokens WHERE project_id = $1),
		(SELECT count(*) FROM qr_login_sessions WHERE project_id = $1)`, identity.ProjectOf(ctx).ID,
	).Scan(&rows.Sessions, &rows.Tokens, &rows.Handoffs))
	return rows
}

// endingHandoff writes a QR sign-in that runs out at a time.
func (b *enteringBench) endingHandoff(ctx context.Context, t *testing.T, expiresAtMs int64) {
	t.Helper()
	id := identity.NewID()
	require.NoError(t, b.d.Handoffs.Insert(ctx, store.QRLoginRow{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, SessionID: id, Status: qrPending, PollSecretHash: digestOf(id), Number: "42",
		ExpiresAtMs: expiresAtMs, CreatedAtMs: expiresAtMs - enteringMinute, UpdatedAtMs: expiresAtMs - enteringMinute,
	}))
}

// endingOld writes one row of each kind a sweep deletes, each too old by a moment.
func (b *enteringBench) endingOld(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	require.NoError(t, b.d.Sessions.Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(), UserID: userID,
		CreatedAtMs: b.now() - 2*keepEndedMs, RevokedAtMs: b.now() - keepEndedMs - 1, EndedWhy: whySignedOut,
	}))
	b.token(ctx, t, store.RefreshTokenRow{
		UserID: userID, CreatedAtMs: b.now() - 2*keepEndedMs, ExpiresAtMs: b.now() - keepEndedMs - 1,
	})
	b.endingHandoff(ctx, t, b.now()-keepHandoffMs-1)
}

func TestSweepOld(t *testing.T) {
	t.Parallel()

	t.Run("each kind", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		b.endingOld(ctx, t, alice.id)
		b.endingHandoff(ctx, t, b.now()-keepHandoffMs)
		assert.Equal(t, endingRows{Sessions: 1, Tokens: 1, Handoffs: 2}, b.endingRows(ctx, t))

		assert.Equal(t, 3, endingSwept(ctx, t, b.SweepOld))
		assert.Equal(t, endingRows{Handoffs: 1}, b.endingRows(ctx, t), "a device that asks late is told that it ran out")

		b.later(1)
		assert.Equal(t, 1, endingSwept(ctx, t, b.SweepOld))
		assert.Zero(t, endingSwept(ctx, t, b.SweepOld))
	})

	t.Run("a session that ended, with what hangs on it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		b.set.RenewSeconds = 365 * 24 * 3600
		alice := b.alice(ctx, t)
		first, second := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
		live := b.session(ctx, t, alice.id, alice.own)
		b.enters(ctx, t, first, alice.acme)
		end := identity.End{Why: whySignedOut, By: alice.id}
		require.NoError(t, b.Session(ctx, first.sid, end))
		b.later(keepEndedMs - endingDay)
		require.NoError(t, b.Session(ctx, second.sid, end))
		b.later(endingDay)
		assert.Zero(t, endingSwept(ctx, t, b.SweepOld), "whoever renews it is still told that it is over")
		b.refuses(ctx, t, Renewal{Token: first.token}, connect.CodeUnauthenticated, refusal.SessionOver)

		b.later(1)
		assert.Equal(t, 1, endingSwept(ctx, t, b.SweepOld))

		gone, err := b.d.Sessions.Get(ctx, first.sid)
		require.NoError(t, err)
		assert.Nil(t, gone)
		proofs, err := b.d.Proofs.Of(ctx, first.sid)
		require.NoError(t, err)
		assert.Empty(t, proofs)
		b.refuses(ctx, t, Renewal{Token: first.token}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
		assert.NotNil(t, b.visit(ctx, t, first.sid, alice.acme), "it says when she was last there")
		b.endingEach(ctx, t, whySignedOut, second) // It ended a day ago.
		b.endingEach(ctx, t, "", live)
		assert.Len(t, b.lines(ctx, t, auditEnded, alice.id), 2, "the audit list keeps its lines")
	})

	t.Run("a used token goes once it ran out, and its session lives on", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		newest := s.token
		for range 3 {
			b.later(20 * endingDay)
			newest = b.renews(ctx, t, newest, "").RefreshToken
		}
		assert.Zero(t, endingSwept(ctx, t, b.SweepOld))
		b.kept(ctx, t, s.token)

		b.later(1)
		assert.Equal(t, 1, endingSwept(ctx, t, b.SweepOld))

		gone, err := b.d.Renewals.ByHash(ctx, digestOf(s.token))
		require.NoError(t, err)
		assert.Nil(t, gone)
		b.renews(ctx, t, newest, "")
	})

	// What each kind is deleted with, and what of the three stays where that fails.
	for name, c := range map[string]struct {
		sql    string
		stands endingRows
	}{
		"sessions that ended":         {`DELETE FROM sessions`, endingRows{Sessions: 1}},
		"refresh tokens that ran out": {`DELETE FROM refresh_tokens WHERE project_id = $1 AND id IN`, endingRows{Tokens: 1}},
		"QR sign-ins that are over":   {`DELETE FROM qr_login_sessions`, endingRows{Handoffs: 1}},
	} {
		t.Run("the others go where it fails: "+name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			b, ctx := newEnteringBench(t, cut.Into)
			b.endingOld(ctx, t, b.alice(ctx, t).id)
			cut.When(func(sql string) storetest.Fate {
				if strings.Contains(sql, c.sql) {
					return storetest.Lost
				}
				return storetest.Answered
			})

			n, err := b.SweepOld(ctx)

			cut.When(nil)
			require.ErrorContains(t, err, "deleting "+name)
			assert.Equal(t, 2, n)
			assert.Equal(t, c.stands, b.endingRows(ctx, t))
			assert.Equal(t, 1, endingSwept(ctx, t, b.SweepOld), "the next sweep takes it")
		})
	}
}

func TestInRounds(t *testing.T) {
	t.Parallel()
	type round struct {
		found, done int
		err         error
	}
	for name, c := range map[string]struct {
		rounds []round
		want   int
		err    error
	}{
		"nothing":           {rounds: []round{{}}},
		"less than a round": {rounds: []round{{found: 2, done: 2}}, want: 2},
		"exactly a round":   {rounds: []round{{found: sweepAtOnce, done: sweepAtOnce}, {}}, want: sweepAtOnce},
		"where another server was first": {
			rounds: []round{{found: sweepAtOnce, done: 1}, {found: 3}}, want: 1,
		},
		"one that fails": {
			rounds: []round{{found: sweepAtOnce, done: sweepAtOnce}, {found: 4, done: 4, err: errEntering}}, want: sweepAtOnce, err: errEntering,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ran := 0
			total, err := inRounds(func() (found, done int, err error) {
				require.Less(t, ran, len(c.rounds), "it goes on after the last round")
				r := c.rounds[ran]
				ran++
				return r.found, r.done, r.err
			})
			require.ErrorIs(t, err, c.err)
			assert.Equal(t, c.want, total)
			assert.Len(t, c.rounds, ran)
		})
	}
}
