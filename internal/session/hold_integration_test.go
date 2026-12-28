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
)

func TestASessionThatGotItsAccountBack(t *testing.T) {
	t.Parallel()
	// The hold runs from when the address first got the account back, an hour before these tests begin.
	const heldUntil = openingStart - openingHour + 7*openingDay
	recovered := func(ctx context.Context, t *testing.T, b *openingBench) (openingHuman, identity.SignedIn) {
		t.Helper()
		b.set.AppBase, b.set.QRSeconds, b.set.TenantTokens = "https://app.example.com", 75, true
		alice := b.aliceAtAcme(ctx, t)
		recovery := b.address(ctx, t, alice.id, "alice@recovery.example", identity.ForRecovery)
		return alice, b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(recovery), Recovers: true})
	}
	approves := func(ctx, caller context.Context, t *testing.T, b *openingBench) error {
		t.Helper()
		started, err := b.StartQR(ctx, "Tablet", "tablet/1")
		require.NoError(t, err)
		_, err = b.DecideQR(caller, started.SessionID, true, started.Number)
		return err
	}
	isHeld := func(ctx context.Context, t *testing.T, b *openingBench, sid string) bool {
		t.Helper()
		held, err := b.Held(ctx, sid) // It is what the gate asks before each call that changes something.
		require.NoError(t, err)
		return held
	}

	t.Run("until the hold is over", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice, in := recovered(ctx, t, b)
		caller := b.calls(ctx, alice.id, in.SID)
		assert.Len(t, b.teller.messages(), 1)

		for _, atMs := range []int64{openingStart, heldUntil - 1} {
			b.clock.Store(atMs)
			renewed, err := b.Renew(ctx, Renewal{Token: in.RefreshToken})
			require.NoError(t, err)
			in.RefreshToken = renewed.RefreshToken
			user, err := b.User(ctx, in.SID)
			require.NoError(t, err)
			assert.Equal(t, alice.id, user.ID)
			assert.Equal(t, "alice@home.example", user.Email, "it reads the account whole")

			assert.True(t, isHeld(ctx, t, b, in.SID))
			openingRefused(t, approves(ctx, caller, t, b), connect.CodeFailedPrecondition, refusal.QRLoginInHold)
			_, err = b.Enter(caller, in.SID, alice.acme)
			openingRefused(t, err, connect.CodeFailedPrecondition, refusal.EntryMoreProof)
			_, err = b.Renew(ctx, Renewal{Token: in.RefreshToken, TenantID: alice.acme})
			openingRefused(t, err, connect.CodeFailedPrecondition, refusal.EntryMoreProof)
		}
		assert.Len(t, b.teller.messages(), 1, "the other addresses are told once")

		require.NoError(t, b.SignOut(ctx, in.RefreshToken))
		openingRefused(t, b.Used(ctx, in.SID, ""), connect.CodeUnauthenticated, refusal.SessionOver)
	})

	t.Run("a way of before ends it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice, in := recovered(ctx, t, b)
		old := b.opens(ctx, t, identity.NewSession{UserID: alice.id, Proved: openingCode(alice.home)})
		assert.False(t, isHeld(ctx, t, b, old.SID), "only the session that came by the recovery address waits")

		require.NoError(t, b.Revoke(b.calls(ctx, alice.id, old.SID), in.SID))

		_, err := b.Renew(ctx, Renewal{Token: in.RefreshToken})
		openingRefused(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
		require.NoError(t, b.Used(ctx, old.SID, ""))
	})

	t.Run("once the hold is over", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOpeningBench(t)
		alice, in := recovered(ctx, t, b)
		caller := b.calls(ctx, alice.id, in.SID)

		b.clock.Store(heldUntil)

		assert.False(t, isHeld(ctx, t, b, in.SID))
		missing, err := b.Own(ctx, in.SID, false)
		require.NoError(t, err)
		assert.Empty(t, missing, "no new proof is asked for")
		renewed, err := b.Renew(ctx, Renewal{Token: in.RefreshToken})
		require.NoError(t, err)
		assert.Equal(t, identity.OpensAccount, renewed.Opens)

		// The recovery address only gets the account back, so a company still wants one of the ways it takes, and nobody
		// makes a session elsewhere with it.
		_, err = b.Enter(caller, in.SID, alice.acme)
		var shut *NotEntered
		require.ErrorAs(t, err, &shut)
		assert.Equal(t, door.MoreProofNeeded, shut.Door)
		openingRefused(t, approves(ctx, caller, t, b), connect.CodeFailedPrecondition, refusal.MoreProofNeeded)

		require.NoError(t, b.d.Proofs.Insert(ctx, []identity.SessionProof{{
			ProjectID: identity.ProjectOf(ctx).ID, SID: in.SID, AttemptID: identity.NewID(), IdentifierID: alice.home,
			Way: identity.WayEmailCode, ProvedAtMs: b.clock.Load(),
		}}))
		require.NoError(t, approves(ctx, caller, t, b), "once she showed again who she is")
		_, err = b.Enter(caller, in.SID, alice.acme)
		require.NoError(t, err)
	})
}
