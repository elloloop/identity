package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
)

// accept takes up an invitation of the console's list in one transaction, as the area of members does: the list lets it
// through, the account is set up, the invitation is spent, and the projects are the account's.
func (w *ownersWorld) accept(ctx context.Context, inv store.UserInvitation) error {
	return w.db.InTx(ctx, func(ctx context.Context) error {
		invited, err := w.owners.Invited(ctx, inv)
		if err != nil {
			return err
		}
		if !invited {
			return errors.New("the invitation is not one of the console's")
		}
		nowMs := time.Now().UnixMilli()
		if _, ok, err := store.NewUsers(w.db).SetUp(ctx, inv.UserID, "Alice", "", 0, nowMs); err != nil || !ok {
			return errors.Join(errors.New("the account does not wait to be set up"), err)
		}
		if ok, err := store.NewUserInvitations(w.db).Accept(ctx, inv.ProjectID, inv.ID, inv.TokenHash, nowMs); err != nil || !ok {
			return errors.Join(errors.New("the invitation is not open"), err)
		}
		return w.owners.Redeem(ctx, inv.UserID)
	})
}

// ownersUsed wants the refusal an app is told for an invitation that nobody can take up any more.
func ownersUsed(t *testing.T, err error, msgAndArgs ...any) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused, msgAndArgs...)
	assert.Equal(t, refusal.InvitationNotOpen, refused.Reason, msgAndArgs...)
	assert.Contains(t, refused.Say, service.ErrInvitationUsed.Error(), msgAndArgs...)
}

// status is where an account of the console's project stands.
func (w *ownersWorld) status(t *testing.T, userID string) string {
	t.Helper()
	user, err := store.NewUsers(w.db).Get(w.in(t, wiringDeveloperProject), userID)
	require.NoError(t, err)
	require.NotNil(t, user)
	return user.Status
}

func TestOwnerInvitationsFromTheConsole(t *testing.T) {
	t.Parallel()
	w := newOwnersWorld(t)
	inAnHour := time.Now().Add(time.Hour)

	t.Run("an address of the list is owner of its project", func(t *testing.T) {
		t.Parallel()
		const address = "alice@acme.example"
		alice := w.account(t, address)
		inv := w.invite(t, alice, address, "acme", inAnHour)

		// Before the transaction is over nobody else sees an account without its project, or a project with an owner who
		// waits to be set up.
		undone := errors.New("undone")
		require.ErrorIs(t, w.db.InTx(w.in(t, wiringDeveloperProject), func(ctx context.Context) error {
			if err := w.accept(ctx, inv); err != nil {
				return err
			}
			assert.Equal(t, identity.StatusInvited, w.status(t, alice))
			assert.Empty(t, w.owned(t, alice))
			return undone
		}), undone)
		assert.Equal(t, identity.StatusInvited, w.status(t, alice))
		assert.Empty(t, w.owned(t, alice))
		assert.Equal(t, []string{"acme"}, w.listed(t, address))

		require.NoError(t, w.accept(w.in(t, wiringDeveloperProject), inv))
		assert.Equal(t, identity.StatusActive, w.status(t, alice))
		assert.Equal(t, []string{"acme"}, w.owned(t, alice))
		assert.Empty(t, w.listed(t, address))

		ownersUsed(t, w.accept(w.in(t, wiringDeveloperProject), inv), "a second time")
	})

	t.Run("taken off the list between the two", func(t *testing.T) {
		t.Parallel()
		const address = "carol@acme.example"
		carol := w.account(t, address)
		inv := w.invite(t, carol, address, "acme", inAnHour)
		w.uninvite(t, address, "acme")

		ownersUsed(t, w.accept(w.in(t, wiringDeveloperProject), inv))
		assert.Equal(t, identity.StatusInvited, w.status(t, carol), "no account is made")
		assert.Empty(t, w.owned(t, carol))
		kept, err := store.NewUserInvitations(w.db).ByToken(w.in(t, wiringDeveloperProject), inv.ProjectID, inv.TokenHash)
		require.NoError(t, err)
		require.NotNil(t, kept)
		assert.Zero(t, kept.AcceptedAtMs)
	})

	t.Run("taken off it after it was let through", func(t *testing.T) {
		t.Parallel()
		const address = "dave@acme.example"
		dave := w.account(t, address)
		inv := w.invite(t, dave, address, "acme", inAnHour)
		err := w.db.InTx(w.in(t, wiringDeveloperProject), func(ctx context.Context) error {
			invited, err := w.owners.Invited(ctx, inv)
			if err != nil {
				return err
			}
			assert.True(t, invited)
			w.uninvite(t, address, "acme") // on a connection of its own
			if _, _, err := store.NewUsers(w.db).SetUp(ctx, dave, "Dave", "", 0, time.Now().UnixMilli()); err != nil {
				return err
			}
			return w.owners.Redeem(ctx, dave)
		})
		ownersUsed(t, err)
		assert.Equal(t, identity.StatusInvited, w.status(t, dave), "what the acceptance had set up is undone")
		assert.Empty(t, w.owned(t, dave))
	})
}
