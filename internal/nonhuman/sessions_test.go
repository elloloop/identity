package nonhuman

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

// enteringOwner is ctx for a call of a person about an identity of their own.
func enteringOwner(ctx context.Context, userID string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, Network: enteringElsewhere})
}

// enteringStaff is ctx for a call of one of the server's operators.
func enteringStaff(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: "olga", Operator: true, Network: enteringElsewhere})
}

func TestSessions(t *testing.T) {
	t.Parallel()

	t.Run("in a company and in none, newest first", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.tokens.limits[s.acme] = enteringLimits{idleMs: enteringHour}
		none, err := w.SignIn(ctx, w.assertion(ctx, t, s.alices))
		require.NoError(t, err)
		w.passes(1)
		acme, err := w.SignIn(ctx, w.assertion(ctx, t, s.alices, enteringInto(s.acme)))
		require.NoError(t, err)
		w.enters(ctx, t, s.acmes, s.acme) // Another identity's is not among them.

		got, err := w.Sessions(enteringOwner(ctx, s.alice), SurfaceOwn, s.alices.identityID)
		require.NoError(t, err)
		assert.Equal(t, []store.NonHumanSession{acme.Session, none.Session}, got)
		assert.Empty(t, w.lines(ctx, t, audit.EventNonHumanIdentitySessionsListed), "an owner looks at their own")

		got, err = w.Sessions(enteringStaff(ctx), SurfaceOperator, s.alices.identityID)
		require.NoError(t, err)
		assert.Len(t, got, 2)
		assert.Equal(t, []enteringLine{{
			actor: "olga", target: s.alices.identityID, success: true, network: enteringElsewhere,
			details: map[string]any{"owner_user_id": s.alice},
		}}, w.lines(ctx, t, audit.EventNonHumanIdentitySessionsListed))
	})

	t.Run("those that are over are left out", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		goesOn := w.enters(ctx, t, s.alices, "")
		ended := w.enters(ctx, t, s.alices, "")
		_, err := store.NewSessions(w.db).End(ctx, []string{ended}, endByStaff, enteringNow)
		require.NoError(t, err)
		w.tokens.limits[""] = enteringLimits{longestMs: enteringMinute}
		w.enters(ctx, t, s.alices, "")
		w.tokens.limits[""] = enteringLimits{idleMs: enteringMinute}
		w.enters(ctx, t, s.alices, "")
		w.passes(enteringMinute)

		got, err := w.Sessions(enteringOwner(ctx, s.alice), SurfaceOwn, s.alices.identityID)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, goesOn, got[0].SID)
	})

	t.Run("a suspended identity has none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		w.enters(ctx, t, s.alices, s.acme)
		owner := enteringOwner(ctx, s.alice)
		require.NoError(t, w.Deactivate(owner, SurfaceOwn, s.alices.identityID, ""))
		got, err := w.Sessions(owner, SurfaceOwn, s.alices.identityID)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("a person is no identity", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		_, err := w.Sessions(enteringStaff(ctx), SurfaceOperator, s.alice)
		assert.Equal(t, refusal.NamedIdentityUnknown, enteringReason(err))
	})
}

func TestRevokeSessions(t *testing.T) {
	t.Parallel()

	t.Run("all of them", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		none, acme := w.enters(ctx, t, s.alices, ""), w.enters(ctx, t, s.alices, s.acme)
		others := w.enters(ctx, t, s.acmes, s.acme)

		gone, err := w.RevokeSessions(enteringOwner(ctx, s.alice), SurfaceOwn, s.alices.identityID, "")
		require.NoError(t, err)
		assert.Equal(t, 2, gone)
		end := identity.End{Why: endElsewhere, By: s.alice}
		assert.Equal(t, map[string]identity.End{none: end, acme: end}, w.ending.all())
		assert.Equal(t, enteringOpen, w.why(ctx, t, others))
		assert.Equal(t, []enteringLine{{
			actor: s.alice, target: s.alices.identityID, success: true, network: enteringElsewhere,
			details: map[string]any{"owner_user_id": s.alice, "sessions_ended": 2.0},
		}}, w.lines(ctx, t, audit.EventNonHumanIdentitySessionsRevoked))
		assert.NoError(t, w.tries(ctx, t, s.alices, s.acme), "its keys stay")
	})

	t.Run("one of them", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		none, acme := w.enters(ctx, t, s.alices, ""), w.enters(ctx, t, s.alices, s.acme)

		gone, err := w.RevokeSessions(enteringOwner(ctx, s.alice), SurfaceOwn, s.alices.identityID, " "+acme+" ")
		require.NoError(t, err)
		assert.Equal(t, 1, gone)
		assert.Equal(t, enteringOpen, w.why(ctx, t, none))
		assert.Equal(t, endElsewhere, w.why(ctx, t, acme))
		lines := w.lines(ctx, t, audit.EventNonHumanIdentitySessionsRevoked)
		require.Len(t, lines, 1)
		assert.Equal(t, map[string]any{"owner_user_id": s.alice, "sessions_ended": 1.0, "session_id": acme}, lines[0].details)
	})

	t.Run("one of another identity", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		mine, others := w.enters(ctx, t, s.alices, s.acme), w.enters(ctx, t, s.acmes, s.acme)
		gone, err := w.RevokeSessions(enteringOwner(ctx, s.alice), SurfaceOwn, s.alices.identityID, others)
		require.NoError(t, err)
		assert.Zero(t, gone)
		assert.Equal(t, enteringOpen, w.why(ctx, t, mine))
		assert.Equal(t, enteringOpen, w.why(ctx, t, others))
	})

	t.Run("none is open", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		gone, err := w.RevokeSessions(enteringOwner(ctx, s.alice), SurfaceOwn, s.alices.identityID, "")
		require.NoError(t, err)
		assert.Zero(t, gone)
	})

	t.Run("by staff, of a company's own", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		sid := w.enters(ctx, t, s.acmes, s.acme)
		gone, err := w.RevokeSessions(enteringStaff(ctx), SurfaceOperator, s.acmes.identityID, "")
		require.NoError(t, err)
		assert.Equal(t, 1, gone)
		assert.Equal(t, map[string]identity.End{sid: {Why: endByStaff, By: "olga"}}, w.ending.all())
		lines := w.lines(ctx, t, audit.EventNonHumanIdentitySessionsRevoked)
		require.Len(t, lines, 1)
		assert.Equal(t, s.acme, lines[0].tenantID, "the company sees in its own list what staff did")
	})

	t.Run("by somebody whose it is not", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t)
		s := w.scene(ctx, t)
		sid := w.enters(ctx, t, s.alices, s.acme)
		gone, err := w.RevokeSessions(enteringOwner(ctx, s.bob), SurfaceOwn, s.alices.identityID, "")
		assert.Equal(t, refusal.NamedIdentityUnknown, enteringReason(err))
		assert.Zero(t, gone)
		assert.Equal(t, enteringOpen, w.why(ctx, t, sid))
	})

	t.Run("one that is opened at that moment", func(t *testing.T) {
		t.Parallel()
		w, ctx := newEnteringWorld(t, enteringPool)
		s := w.scene(ctx, t)
		compact := w.assertion(ctx, t, s.alices, enteringInto(s.acme))
		require.NoError(t, w.meanwhile(ctx, t,
			func(ctx context.Context) error {
				_, err := w.SignIn(ctx, compact)
				return err
			},
			func(ctx context.Context) error {
				_, err := w.RevokeSessions(enteringOwner(ctx, s.alice), SurfaceOwn, s.alices.identityID, "")
				return err
			}))
		assert.Zero(t, w.open(ctx, t, s.alices.identityID))
	})
}
