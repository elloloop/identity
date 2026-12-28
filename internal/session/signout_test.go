package session

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const endingPassword = "correct horse battery staple"

// identityCalls returns the context of a call of a non-human identity's session.
func (b *enteringBench) identityCalls(ctx context.Context, s enteringSession) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: s.userID, SID: s.sid, Network: enteringNetwork, Claims: identity.Claims{Kind: identity.ClaimNonHuman},
	})
}

// endingEach checks why each of some sessions ended. An empty reason is a session that lives.
func (b *enteringBench) endingEach(ctx context.Context, t *testing.T, why string, sessions ...enteringSession) {
	t.Helper()
	for _, s := range sessions {
		require.Equal(t, why, b.endedWhy(ctx, t, s.sid))
	}
}

func TestSignOut(t *testing.T) {
	t.Parallel()

	t.Run("the session of a token", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s, other := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)

		for range 2 {
			require.NoError(t, b.SignOut(ctx, s.token), "signing out twice is no error")
		}

		b.endingEach(ctx, t, whySignedOut, s)
		b.endingEach(ctx, t, "", other)
		lines := b.lines(ctx, t, auditEnded, alice.id)
		require.Len(t, lines, 1)
		assert.Equal(t, alice.id, lines[0].Actor)
		assert.Equal(t, []enteringTold{{
			Which: identity.Which{ProjectID: identity.ProjectOf(ctx).ID, UserID: alice.id, SID: s.sid}, Why: appsSignedOut,
		}}, b.apps.endings(), "what was opened from it closes too")
	})

	t.Run("a token that is of nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)

		require.NoError(t, b.SignOut(b.calls(ctx, s), ""))
		require.NoError(t, b.SignOut(b.calls(ctx, s), "no such token"))

		b.endingEach(ctx, t, "", s)
	})

	cases := map[string]func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman) enteringSession{
		"a token whose session was never written": func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman) enteringSession {
			t.Helper()
			s := enteringSession{userID: alice.id, sid: "older session"}
			s.token = b.token(ctx, t, store.RefreshTokenRow{UserID: s.userID, SID: s.sid})
			return s
		},
		"a token that was used before": func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman) enteringSession {
			t.Helper()
			s := b.session(ctx, t, alice.id, alice.own)
			b.renews(ctx, t, s.token, "")
			return s
		},
		"a token that ran out": func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman) enteringSession {
			t.Helper()
			s := b.session(ctx, t, alice.id, alice.own)
			b.later(b.set.RenewSeconds*1000 + 1)
			return s
		},
		"while the account is held after it was got back": func(ctx context.Context, t *testing.T, b *enteringBench, alice enteringHuman) enteringSession {
			t.Helper()
			return b.session(ctx, t, alice.id, b.address(ctx, t, alice.id, "alice.recovery@example.com", identity.ForRecovery))
		},
	}
	for name, begins := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			alice := b.alice(ctx, t)
			s := begins(ctx, t, b, alice)
			other := b.session(ctx, t, alice.id, alice.own)

			require.NoError(t, b.SignOut(ctx, s.token))

			b.endingEach(ctx, t, whySignedOut, s)
			b.endingEach(ctx, t, "", other)
		})
	}

	t.Run("a token that names no session", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		first, second := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.work)
		token := b.token(ctx, t, store.RefreshTokenRow{UserID: alice.id})

		require.NoError(t, b.SignOut(ctx, token))

		b.endingEach(ctx, t, whySignedOut, first, second)
		b.refuses(ctx, t, Renewal{Token: token}, connect.CodeUnauthenticated, refusal.RefreshTokenInvalid)
	})

	t.Run("a non-human identity", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		id := b.nonHuman(ctx, t, b.alice(ctx, t).id)
		s, other := b.session(ctx, t, id), b.session(ctx, t, id)

		require.NoError(t, b.SignOut(b.identityCalls(ctx, s), ""))

		b.endingEach(ctx, t, whySignedOut, s)
		b.endingEach(ctx, t, "", other)
	})
}

func TestSignOutEverywhere(t *testing.T) {
	t.Parallel()

	t.Run("with the password", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		bob := b.member(ctx, t, "bob", alice.acme, identity.RoleMember)
		b.people.passwords[alice.id] = endingPassword
		asks := b.session(ctx, t, alice.id, alice.own)
		second, third := b.session(ctx, t, alice.id, alice.work), b.session(ctx, t, alice.id, alice.own)
		his := b.session(ctx, t, bob.id, bob.own)

		ended, err := b.SignOutEverywhere(b.calls(ctx, asks), endingPassword)

		require.NoError(t, err)
		assert.Equal(t, 3, ended)
		b.endingEach(ctx, t, whySignedOutEverywhere, asks, second, third)
		b.endingEach(ctx, t, "", his)
		b.renews(ctx, t, b.session(ctx, t, alice.id, alice.own).token, "") // A new sign-in is not touched.
	})

	t.Run("with a wrong password", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		b.people.passwords[alice.id] = endingPassword
		asks, other := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)

		_, err := b.SignOutEverywhere(b.calls(ctx, asks), "a guess")

		enteringRefusedFor(t, err, connect.CodePermissionDenied, refusal.PasswordWrong)
		assert.NotContains(t, err.Error(), "a guess")
		b.endingEach(ctx, t, "", asks, other)
	})

	t.Run("an account without a password", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		other := b.session(ctx, t, alice.id, alice.own)
		b.later(enteringHour)
		asks := b.session(ctx, t, alice.id, alice.own)

		_, err := b.SignOutEverywhere(b.calls(ctx, other), "")
		enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.SessionEndsNeedProof)
		b.endingEach(ctx, t, "", asks, other)

		ended, err := b.SignOutEverywhere(b.calls(ctx, asks), "")
		require.NoError(t, err)
		assert.Equal(t, 2, ended)
		b.endingEach(ctx, t, whySignedOutEverywhere, asks, other)
	})

	t.Run("a non-human identity", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		id := b.nonHuman(ctx, t, alice.id)
		asks, other := b.session(ctx, t, id), b.session(ctx, t, id)
		hers := b.session(ctx, t, alice.id, alice.own)

		ended, err := b.SignOutEverywhere(b.identityCalls(ctx, asks), "")

		require.NoError(t, err)
		assert.Equal(t, 2, ended)
		b.endingEach(ctx, t, whySignedOutEverywhere, asks, other)
		b.endingEach(ctx, t, "", hers)
	})
}

func TestMayEndAll(t *testing.T) {
	t.Parallel()

	t.Run("with a password", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		b.people.passwords[alice.id] = endingPassword
		asks := b.calls(ctx, b.session(ctx, t, alice.id, alice.own))

		require.NoError(t, b.mayEndAll(asks, endingPassword))
		for _, wrong := range []string{"", "a guess"} {
			// The address was proved a moment ago, and that is no way round the password.
			enteringRefusedFor(t, b.mayEndAll(asks, wrong), connect.CodePermissionDenied, refusal.PasswordWrong)
		}
	})

	t.Run("with a passkey", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		passkey := identity.SessionProof{Way: identity.WayPasskey, CredentialID: b.passkey(ctx, t, alice.id), TwoSteps: true}
		s := b.session(ctx, t, alice.id)
		b.proves(ctx, t, s.sid, passkey)
		asks := b.calls(ctx, s)

		require.NoError(t, b.mayEndAll(asks, ""))

		b.later(enteringHour)
		err := b.mayEndAll(asks, "")
		enteringRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.SessionEndsNeedProof)
		var why *identity.Refusal
		require.ErrorAs(t, err, &why)
		require.NotEmpty(t, why.Missing, "the page is told what to ask for")
		assert.False(t, door.IsNever(why.Missing))

		b.proves(ctx, t, s.sid, passkey)
		require.NoError(t, b.mayEndAll(asks, ""))
	})

	t.Run("an account a company made", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		b.exec(ctx, t, `DELETE FROM identifiers WHERE id = $1`, alice.own)
		b.exec(ctx, t, `UPDATE users SET managed_by_tenant_id = $2, set_up_at_ms = 1 WHERE id = $1`, alice.id, alice.acme)
		s := b.session(ctx, t, alice.id, alice.work)
		asks := b.calls(ctx, s)

		require.NoError(t, b.mayEndAll(asks, ""), "they have no way of their own, so their company's door is asked")

		b.rule(ctx, t, alice.acme, `{"again_after_seconds":600}`)
		b.later(enteringHour)
		enteringRefusedFor(t, b.mayEndAll(asks, ""), connect.CodeFailedPrecondition, refusal.SessionEndsNeedProof)

		b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: alice.work})
		require.NoError(t, b.mayEndAll(asks, ""))
	})

	t.Run("a session that is over", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		require.NoError(t, b.SignOut(ctx, s.token))
		enteringRefusedFor(t, b.mayEndAll(b.calls(ctx, s), ""), connect.CodeUnauthenticated, refusal.SessionOver)
	})
}

func TestRevoke(t *testing.T) {
	t.Parallel()

	t.Run("one of the caller's", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		asks, another := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
		stays := b.session(ctx, t, alice.id, alice.own)

		require.NoError(t, b.Revoke(b.calls(ctx, asks), another.sid))
		b.endingEach(ctx, t, whySignedOutElsewhere, another)
		b.endingEach(ctx, t, "", asks, stays)

		require.NoError(t, b.Revoke(b.calls(ctx, asks), asks.sid))
		b.endingEach(ctx, t, whySignedOut, asks)
		b.endingEach(ctx, t, "", stays)
	})

	t.Run("one that is not the caller's, or not there, reads the same", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		bob := b.member(ctx, t, "bob", alice.acme, identity.RoleMember)
		asks, ended := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
		require.NoError(t, b.SignOut(ctx, ended.token))
		his := b.session(ctx, t, bob.id, bob.own)
		robot := b.session(ctx, t, b.nonHuman(ctx, t, alice.id)) // Its owner ends it where identities are looked after.

		said := map[string]bool{}
		for name, sid := range map[string]string{
			"another person's": his.sid, "nobody's": identity.NewID(), "one that ended": ended.sid, "her identity's": robot.sid,
		} {
			err := b.Revoke(b.calls(ctx, asks), sid)
			enteringRefusedFor(t, err, connect.CodeNotFound, refusal.SessionUnknown)
			assert.NotContains(t, err.Error(), sid, name)
			said[err.Error()] = true
		}

		assert.Len(t, said, 1, "nobody learns whether an id is somebody else's")
		b.endingEach(ctx, t, "", asks, his, robot)
		b.endingEach(ctx, t, whySignedOut, ended)
	})

	t.Run("no name", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		asks := b.session(ctx, t, alice.id, alice.own)
		enteringRefusedFor(t, b.Revoke(b.calls(ctx, asks), ""), connect.CodeInvalidArgument, refusal.SessionNotNamed)
		b.endingEach(ctx, t, "", asks)
	})

	t.Run("a non-human identity ends one of its own", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		id := b.nonHuman(ctx, t, b.alice(ctx, t).id)
		asks, another := b.session(ctx, t, id), b.session(ctx, t, id)

		require.NoError(t, b.Revoke(b.identityCalls(ctx, asks), another.sid))

		b.endingEach(ctx, t, whySignedOutElsewhere, another)
		b.endingEach(ctx, t, "", asks)
	})
}
