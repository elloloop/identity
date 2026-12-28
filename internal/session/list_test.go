package session

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// endingListed are the sids of the caller's list, in its order, and the one that is marked as the one that asks.
func (b *enteringBench) endingListed(ctx context.Context, t *testing.T) (sids []string, current string) {
	t.Helper()
	list, err := b.List(ctx)
	require.NoError(t, err)
	for _, one := range list {
		sids = append(sids, one.SID)
		if one.Current {
			require.Empty(t, current, "one session asks")
			current = one.SID
		}
	}
	return sids, current
}

// endingRun begins the session of a non-human identity now, with what is kept beside it.
func (b *enteringBench) endingRun(ctx context.Context, t *testing.T, identityID string, change ...func(*store.NonHumanSession)) enteringSession {
	t.Helper()
	s := enteringSession{userID: identityID, sid: identity.NewID()}
	run := store.NonHumanSession{
		ProjectID: identity.ProjectOf(ctx).ID, SID: s.sid, IdentityID: identityID, KeyID: "key",
		IPAddress: enteringNetwork, UserAgent: "reports/1.0", CreatedAtMs: b.now(), RenewedAtMs: b.now(),
	}
	for _, c := range change {
		c(&run)
	}
	require.NoError(t, b.d.Sessions.Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: run.ProjectID, SID: s.sid, UserID: identityID, CreatedAtMs: run.CreatedAtMs,
	}))
	require.NoError(t, b.d.NonHumans.Insert(ctx, run))
	return s
}

func TestList(t *testing.T) {
	t.Parallel()

	t.Run("a person's live sessions, the last used first", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		bob := b.member(ctx, t, "bob", alice.acme, identity.RoleMember)
		first := b.session(ctx, t, alice.id, alice.own)
		b.later(enteringMinute)
		asks := b.session(ctx, t, alice.id, alice.work)
		b.later(enteringMinute)
		last := b.session(ctx, t, alice.id, alice.own)
		b.session(ctx, t, bob.id, bob.own)
		over, ranOut := b.session(ctx, t, alice.id, alice.own), b.session(ctx, t, alice.id, alice.own)
		require.NoError(t, b.Session(ctx, over.sid, identity.End{Why: whySignedOut, By: alice.id}))
		b.exec(ctx, t, `UPDATE refresh_tokens SET expires_at_ms = $2 WHERE sid = $1`, ranOut.sid, b.now())
		ctx = b.calls(ctx, asks)

		sids, current := b.endingListed(ctx, t)
		assert.Equal(t, []string{last.sid, asks.sid, first.sid}, sids)
		assert.Equal(t, asks.sid, current)

		b.later(enteringMinute)
		token := b.renews(ctx, t, first.token, alice.acme).RefreshToken
		b.later(enteringMinute)
		b.renews(ctx, t, token, "")
		sids, current = b.endingListed(ctx, t)
		assert.Equal(t, []string{first.sid, last.sid, asks.sid}, sids, "it is there once, by the id it had before")
		assert.Equal(t, asks.sid, current)

		list, err := b.List(ctx)
		require.NoError(t, err)
		assert.Equal(t, store.LiveSession{
			ID: first.sid, SID: first.sid, DeviceName: "Browser on Unknown OS", IPAddress: enteringNetwork, UserAgent: "phone",
			StartedAtMs: enteringAt, LastUsedAtMs: enteringAt + 4*enteringMinute,
			ExpiresAtMs: enteringAt + 4*enteringMinute + b.set.RenewSeconds*1000,
		}, list[0].LiveSession, "where it is now, and since when")
	})

	t.Run("one whose token was sent twice is there once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		for range 2 {
			b.renews(ctx, t, s.token, "")
		}

		sids, _ := b.endingListed(b.calls(ctx, s), t)

		assert.Equal(t, []string{s.sid}, sids)
	})

	t.Run("while the account is held after it was got back", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		before := b.session(ctx, t, alice.id, alice.own)
		b.later(1)
		s := b.session(ctx, t, alice.id, b.address(ctx, t, alice.id, "alice.recovery@example.com", identity.ForRecovery))

		sids, current := b.endingListed(b.calls(ctx, s), t)

		assert.Equal(t, []string{s.sid, before.sid}, sids, "whoever got it back sees who else is in")
		assert.Equal(t, s.sid, current)
	})

	t.Run("a non-human identity", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		id, another := b.nonHuman(ctx, t, alice.id), b.nonHuman(ctx, t, alice.id)
		b.endingRun(ctx, t, id, func(n *store.NonHumanSession) { n.IdleTimeoutMs = 2 * enteringMinute }) // Idle for too long.
		over := b.endingRun(ctx, t, id)
		require.NoError(t, b.Session(ctx, over.sid, identity.End{Why: whySignedOut, By: id}))
		b.endingRun(ctx, t, another)
		b.later(2 * enteringMinute)
		asks := b.endingRun(ctx, t, id)
		b.later(enteringMinute)
		renewed := b.endingRun(ctx, t, id, func(n *store.NonHumanSession) {
			n.CreatedAtMs, n.ExpiresAtMs = enteringAt, enteringAt+enteringHour
		})
		ctx = b.identityCalls(ctx, asks)

		sids, current := b.endingListed(ctx, t)
		assert.Equal(t, []string{renewed.sid, asks.sid}, sids)
		assert.Equal(t, asks.sid, current)

		list, err := b.List(ctx)
		require.NoError(t, err)
		assert.Equal(t, store.LiveSession{
			ID: renewed.sid, SID: renewed.sid, DeviceName: "Browser on Unknown OS", IPAddress: enteringNetwork, UserAgent: "reports/1.0",
			StartedAtMs: enteringAt, LastUsedAtMs: enteringAt + 3*enteringMinute, ExpiresAtMs: enteringAt + enteringHour,
		}, list[0].LiveSession)
	})

	t.Run("nobody is signed in anywhere", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		list, err := b.List(b.calls(ctx, enteringSession{userID: alice.id, sid: "no session"}))
		require.NoError(t, err)
		assert.Empty(t, list)
	})

	t.Run("it cannot be read", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b, ctx := newEnteringBench(t, cut.Into)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		cut.When(func(string) storetest.Fate { return storetest.Lost })

		for _, ctx := range []context.Context{b.calls(ctx, s), b.identityCalls(ctx, s)} {
			list, err := b.List(ctx)
			require.ErrorContains(t, err, "reading the sessions of an account")
			assert.Empty(t, reasonOf(err))
			assert.Nil(t, list)
		}
		cut.When(nil)
	})
}
