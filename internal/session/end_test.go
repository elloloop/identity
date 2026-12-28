package session

import (
	"context"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// endingTaken is the end of a session whose way in was taken back.
var endingTaken = identity.End{Why: "way_taken_back", By: "credential:directory"}

// suspends switches an account off as its part does: the account and its sessions in one transaction.
func (b *enteringBench) suspends(ctx context.Context, userID string) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := b.db.Exec(ctx, `UPDATE users SET status = 'suspended' WHERE id = $1`, userID); err != nil {
			return err
		}
		_, err := b.Sessions(ctx, identity.ProjectOf(ctx).ID, userID, identity.End{Why: whyAccountSuspended, By: "an admin"})
		return err
	})
}

// liveOf counts the live sessions of an account.
func (b *enteringBench) liveOf(ctx context.Context, t *testing.T, userID string) int {
	t.Helper()
	rows, err := storetest.LiveSessions(ctx, b.db, userID)
	require.NoError(t, err)
	return len(rows)
}

func TestSession(t *testing.T) {
	t.Parallel()
	end := identity.End{Why: whySignedOut, By: "somebody"}

	t.Run("a live one", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s, other := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
		b.later(enteringMinute)

		require.NoError(t, b.Session(ctx, s.sid, end))

		row := b.row(ctx, t, s.sid)
		assert.Equal(t, whySignedOut, row.EndedWhy)
		assert.Equal(t, enteringAt+enteringMinute, row.RevokedAtMs)
		assert.Empty(t, b.endedWhy(ctx, t, other.sid))
		b.refuses(ctx, t, Renewal{Token: s.token}, connect.CodeUnauthenticated, refusal.SessionOver)
	})

	t.Run("one that ended before keeps its reason", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		require.NoError(t, b.Session(ctx, s.sid, end))

		require.NoError(t, b.Session(ctx, s.sid, endingTaken))

		assert.Equal(t, whySignedOut, b.endedWhy(ctx, t, s.sid))
		assert.Equal(t, []string{whySignedOut}, enteringSays(t, "why", b.lines(ctx, t, auditEnded, alice.id)))
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		require.NoError(t, b.Session(ctx, "no session", end))
		assert.Empty(t, b.apps.endings())
		assert.Empty(t, b.cache.invalidated())
	})

	t.Run("for a reason that is none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		err := b.Session(ctx, s.sid, identity.End{Why: "tired", By: "somebody"})

		require.Error(t, err)
		assert.Empty(t, reasonOf(err), "it is a fault of the code and not of the caller")
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
	})

	t.Run("in a transaction that fails", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		err := b.db.InTx(ctx, func(ctx context.Context) error {
			if err := b.Session(ctx, s.sid, end); err != nil {
				return err
			}
			return errEntering
		})

		require.ErrorIs(t, err, errEntering)
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
		assert.Empty(t, b.lines(ctx, t, auditEnded, alice.id))
		assert.Empty(t, b.cache.invalidated())
		b.renews(ctx, t, s.token, "")
	})
}

func TestSessions(t *testing.T) {
	t.Parallel()

	t.Run("those of one person", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		bob := b.member(ctx, t, "bob", alice.acme, identity.RoleMember)
		hers := []enteringSession{b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.work)}
		his := b.session(ctx, t, bob.id, bob.own)
		unwritten := b.token(ctx, t, store.RefreshTokenRow{UserID: alice.id, SID: "older session"})
		projectID := identity.ProjectOf(ctx).ID

		for _, want := range []int{2, 0} {
			ended, err := b.Sessions(ctx, projectID, alice.id, identity.End{Why: "password_changed", By: alice.id})
			require.NoError(t, err)
			assert.Equal(t, want, ended)
		}

		for _, s := range hers {
			assert.Equal(t, "password_changed", b.endedWhy(ctx, t, s.sid))
		}
		assert.Empty(t, b.endedWhy(ctx, t, his.sid))
		b.refuses(ctx, t, Renewal{Token: unwritten}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	})

	t.Run("the programs that act for them end too, also with no session", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		account := identity.Which{ProjectID: identity.ProjectOf(ctx).ID, UserID: alice.id}
		its := account
		its.SID = s.sid
		end := identity.End{Why: "password_changed", By: alice.id}

		ended, err := b.Sessions(ctx, account.ProjectID, alice.id, end)
		require.NoError(t, err)
		assert.Equal(t, 1, ended)
		told := []enteringTold{{Which: its, Why: appsSession}, {Which: account, Why: end.Why}}
		assert.Equal(t, told, b.apps.endings())

		ended, err = b.Sessions(ctx, account.ProjectID, alice.id, end)
		require.NoError(t, err)
		assert.Zero(t, ended)
		assert.Equal(t, append(told, told[1]), b.apps.endings())

		b.apps.fault = errEntering
		_, err = b.Sessions(ctx, account.ProjectID, alice.id, end)
		require.ErrorIs(t, err, errEntering, "a program that goes on is a fault, and not left unsaid")
	})

	t.Run("of another project", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		_, err := b.Sessions(ctx, "another project", alice.id, endingTaken)

		require.ErrorIs(t, err, errOtherProject)
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
	})

	t.Run("a sign-in at the same moment as a suspension", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t, enteringMost(4))
		for n := range 20 {
			userID, addressID := b.person(ctx, t, "alice"+strconv.Itoa(n))
			proof := identity.SessionProof{
				AttemptID: identity.NewID(), IdentifierID: addressID, Way: identity.WayEmailCode, ProvedAtMs: b.now(),
			}
			var signInErr, suspendErr error

			enteringAtOnce(
				func() {
					signInErr = b.db.InTx(b.from(ctx), func(ctx context.Context) error {
						_, err := b.Open(ctx, identity.NewSession{UserID: userID, Proved: []identity.SessionProof{proof}})
						return err
					})
				},
				func() { suspendErr = b.suspends(ctx, userID) },
			)

			require.NoError(t, suspendErr, enteringRound(n))
			if signInErr != nil {
				require.Equal(t, refusal.AccountNotActive, reasonOf(signInErr), "%s: %v", enteringRound(n), signInErr)
			}
			require.Zero(t, b.liveOf(ctx, t, userID), enteringRound(n))
		}
	})
}

// unproves takes ways away in a transaction of its own.
func (b *enteringBench) unproves(ctx context.Context, ids ...string) (ended int, err error) {
	err = b.db.InTx(ctx, func(ctx context.Context) error {
		ended, err = b.Unproved(ctx, identity.ProjectOf(ctx).ID, ids, endingTaken)
		return err
	})
	return ended, err
}

func TestJoined(t *testing.T) {
	t.Parallel()
	b, ctx := newEnteringBench(t)
	alice := b.alice(ctx, t)
	s, untouched := b.session(ctx, t, alice.id, alice.work), b.session(ctx, t, alice.id, alice.own)
	joins := func(projectID, goesID, staysID string) error {
		return b.d.DB.InTx(ctx, func(ctx context.Context) error { return b.Joined(ctx, projectID, goesID, staysID) })
	}

	require.ErrorIs(t, joins("another project", alice.work, alice.own), errOtherProject)
	require.ErrorIs(t, b.Joined(ctx, identity.ProjectOf(ctx).ID, alice.work, alice.own), errNotInside)
	require.NoError(t, joins(identity.ProjectOf(ctx).ID, alice.work, alice.own))

	for _, one := range []enteringSession{s, untouched} {
		assert.Empty(t, b.endedWhy(ctx, t, one.sid))
		proofs, err := b.d.Proofs.Of(ctx, one.sid)
		require.NoError(t, err)
		require.Len(t, proofs, 1)
		assert.Equal(t, alice.own, proofs[0].IdentifierID)
	}
	assert.Empty(t, b.apps.rechecks(), "nothing is asked again")
}

func TestUnproved(t *testing.T) {
	t.Parallel()

	t.Run("the only proof, and one of two", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		only, both := b.session(ctx, t, alice.id, alice.work), b.session(ctx, t, alice.id, alice.work, alice.own)
		another := b.session(ctx, t, alice.id, alice.work, alice.own)
		untouched := b.session(ctx, t, alice.id, alice.own)

		ended, err := b.unproves(ctx, alice.work)

		require.NoError(t, err)
		assert.Equal(t, 1, ended)
		assert.Equal(t, endingTaken.Why, b.endedWhy(ctx, t, only.sid))
		for _, s := range []enteringSession{both, another, untouched} {
			assert.Empty(t, b.endedWhy(ctx, t, s.sid))
			proofs, err := b.d.Proofs.Of(ctx, s.sid)
			require.NoError(t, err)
			require.Len(t, proofs, 1)
			assert.Equal(t, alice.own, proofs[0].IdentifierID)
		}
		assert.Equal(t, []enteringTold{{
			Which: identity.Which{ProjectID: identity.ProjectOf(ctx).ID, UserID: alice.id}, Why: endingTaken.Why,
		}}, b.apps.rechecks(), "the apps of a person are asked again once, however many sessions go on")
	})

	t.Run("a passkey", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		credentialID := b.passkey(ctx, t, alice.id)
		s := b.session(ctx, t, alice.id)
		b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayPasskey, CredentialID: credentialID, TwoSteps: true})

		ended, err := b.unproves(ctx, credentialID)

		require.NoError(t, err)
		assert.Equal(t, 1, ended)
		assert.Equal(t, endingTaken.Why, b.endedWhy(ctx, t, s.sid))
		assert.Empty(t, b.apps.rechecks())
	})

	t.Run("those of two people in one call", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		bob := b.member(ctx, t, "bob", alice.acme, identity.RoleMember)
		hers, his := b.session(ctx, t, alice.id, alice.work), b.session(ctx, t, bob.id, bob.work)

		ended, err := b.unproves(ctx, bob.work, alice.work, "an id of nothing")

		require.NoError(t, err)
		assert.Equal(t, 2, ended)
		for _, s := range []enteringSession{hers, his} {
			assert.Equal(t, endingTaken.Why, b.endedWhy(ctx, t, s.sid))
			assert.Len(t, b.lines(ctx, t, auditEnded, s.userID), 1)
		}
	})

	t.Run("no ids", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		ended, err := b.Unproved(ctx, identity.ProjectOf(ctx).ID, nil, endingTaken)
		require.NoError(t, err)
		assert.Zero(t, ended)
	})

	t.Run("where it cannot be asked", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.work)
		projectID := identity.ProjectOf(ctx).ID

		_, err := b.Unproved(ctx, projectID, []string{alice.work}, endingTaken)
		require.ErrorIs(t, err, errNotInside)
		_, err = b.Unproved(ctx, "another project", []string{alice.work}, endingTaken)
		require.ErrorIs(t, err, errOtherProject)
		_, err = b.Unproved(ctx, projectID, []string{alice.work}, identity.End{Why: endingTaken.Why})
		require.ErrorIs(t, err, errByNobody)

		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
	})

	t.Run("in a transaction that fails", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		only, both := b.session(ctx, t, alice.id, alice.work), b.session(ctx, t, alice.id, alice.work, alice.own)
		b.apps.fault = errEntering // The apps part cannot be told.

		_, err := b.unproves(ctx, alice.work)

		require.ErrorIs(t, err, errEntering)
		assert.Empty(t, b.endedWhy(ctx, t, only.sid))
		for s, want := range map[enteringSession]int{only: 1, both: 2} {
			proofs, err := b.d.Proofs.Of(ctx, s.sid)
			require.NoError(t, err)
			assert.Len(t, proofs, want)
		}
		assert.Empty(t, b.lines(ctx, t, auditEnded, alice.id))
	})

	t.Run("two calls that take the last two proofs at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t, enteringMost(4))
		alice := b.alice(ctx, t)
		bob := b.member(ctx, t, "bob", alice.acme, identity.RoleMember)
		for n := range 20 {
			hers, his := b.session(ctx, t, alice.id, alice.own, alice.work), b.session(ctx, t, bob.id, bob.own, bob.work)
			var ended [2]int
			var errs [2]error

			enteringAtOnce(
				func() { ended[0], errs[0] = b.unproves(ctx, alice.own, bob.work, bob.own) },
				func() { ended[1], errs[1] = b.unproves(ctx, bob.own, bob.work, alice.work) },
			)

			require.NoError(t, errs[0], enteringRound(n))
			require.NoError(t, errs[1], enteringRound(n))
			require.Equal(t, 2, ended[0]+ended[1], "%s: each session ends once", enteringRound(n))
			require.Equal(t, endingTaken.Why, b.endedWhy(ctx, t, hers.sid), enteringRound(n))
			require.Equal(t, endingTaken.Why, b.endedWhy(ctx, t, his.sid), enteringRound(n))
		}
	})
}

func TestEnded(t *testing.T) {
	t.Parallel()
	sessions := []store.Ended{{SID: "first", UserID: "alice"}, {SID: "second", UserID: "bob"}}
	told := func(ctx context.Context, why string) []enteringTold {
		projectID := identity.ProjectOf(ctx).ID
		return []enteringTold{
			{Which: identity.Which{ProjectID: projectID, UserID: "alice", SID: "first"}, Why: why},
			{Which: identity.Which{ProjectID: projectID, UserID: "bob", SID: "second"}, Why: why},
		}
	}

	t.Run("each with its line, its apps and its log", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)

		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			err := b.ended(ctx, sessions, endingTaken)
			assert.Empty(t, b.cache.invalidated(), "nobody is told before it is so")
			assert.Zero(t, b.logs.FilterMessage("session_ended").Len())
			return err
		}))

		for _, one := range sessions {
			lines := b.lines(ctx, t, auditEnded, one.UserID)
			require.Len(t, lines, 1)
			assert.Equal(t, endingTaken.By, lines[0].Actor)
			assert.True(t, lines[0].Success)
			assert.JSONEq(t, `{"sid":"`+one.SID+`","why":"way_taken_back"}`, string(lines[0].Details))
		}
		assert.Equal(t, told(ctx, appsSession), b.apps.endings())
		assert.Equal(t, []string{"first", "second"}, b.cache.invalidated())
		logged := b.logs.FilterMessage("session_ended").All()
		require.Len(t, logged, 2)
		assert.Equal(t, zapcore.InfoLevel, logged[0].Level)
		assert.Equal(t, "way_taken_back", logged[0].ContextMap()["reason"])
		assert.Equal(t, "first", logged[0].ContextMap()["session_id"])
	})

	t.Run("an app is told that somebody signed out", func(t *testing.T) {
		t.Parallel()
		for _, why := range []string{whySignedOut, whySignedOutElsewhere, whySignedOutEverywhere} {
			b, ctx := newEnteringBench(t)
			require.NoError(t, b.ended(ctx, sessions, identity.End{Why: why, By: "alice"}))
			assert.Equal(t, told(ctx, appsSignedOut), b.apps.endings(), why)
		}
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		b.apps.fault, b.events.fault = errEntering, errEntering
		require.NoError(t, b.ended(ctx, nil, endingTaken))
		assert.Zero(t, b.logs.Len())
	})

	t.Run("what cannot be told ends nothing", func(t *testing.T) {
		t.Parallel()
		for name, breaks := range map[string]func(*enteringBench){
			"the apps part":  func(b *enteringBench) { b.apps.fault = errEntering },
			"the audit list": func(b *enteringBench) { b.events.fault = errEntering },
		} {
			b, ctx := newEnteringBench(t)
			alice := b.alice(ctx, t)
			s := b.session(ctx, t, alice.id, alice.own)
			breaks(b)

			require.ErrorIs(t, b.Session(ctx, s.sid, endingTaken), errEntering, name)

			assert.Empty(t, b.endedWhy(ctx, t, s.sid), name)
			assert.Empty(t, b.cache.invalidated(), name)
		}
	})
}

func TestCheckEnd(t *testing.T) {
	t.Parallel()
	for _, why := range identity.EndReasons {
		assert.NoError(t, checkEnd(identity.End{Why: why, By: "system"}), why)
	}
	for _, why := range []string{"", "tired", "Signed_out"} {
		assert.ErrorContains(t, checkEnd(identity.End{Why: why, By: "system"}), "is no reason for a session to end", why)
	}
	assert.ErrorIs(t, checkEnd(identity.End{Why: whySignedOut}), errByNobody)
}
