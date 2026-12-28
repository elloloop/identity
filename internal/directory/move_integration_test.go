package directory

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// movePassword is what is kept of the password of the account in these tests.
const movePassword = "the-hash-of-a-password"

// moveEnters says whether that password opens an account by an address: somebody has it, it signs in, and theirs is
// the account the password is of.
func moveEnters(ctx context.Context, t *testing.T, w *leavingWorld, address string) bool {
	t.Helper()
	name, err := w.names.Typed(ctx, identity.KindEmail, address)
	require.NoError(t, err)
	holder, err := w.accounts.Holder(ctx, name)
	require.NoError(t, err)
	if holder == nil || holder.State != identity.IdentifierActive {
		return false
	}
	var still bool
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		still, err = store.NewUsers(w.db).PasswordStill(ctx, holder.UserID, movePassword, w.clock.Load())
		return err
	}))
	return still
}

func TestAMovedAddressMovesTheWholeHuman(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	users, token := leavingAt(w.acme)+"/Users/", w.secrets[w.acme]
	work := w.gives(ctx, t, w.addAccount(ctx, t, w.acme), moveOld)
	w.seats(ctx, t, w.acme, work, identity.RoleAdmin)
	w.seats(ctx, t, w.beta, work, identity.RoleGuest)
	alice := w.sends(ctx, t, w.acme, moveOld, leavingIs(work))
	require.NoError(t, store.NewUsers(w.db).SetPassword(ctx, alice.UserID, movePassword, false, 1))
	code := moveCode(ctx, t, w, moveOld)
	require.True(t, moveEnters(ctx, t, w, moveOld))
	require.True(t, moveOpens(ctx, t, w, code))

	answer := w.asks(ctx, http.MethodPut, users+alice.ID, token, answerSent(moveNew))
	require.Equal(t, http.StatusOK, answer.Code, answer.Body.String())
	now := w.humanNow(ctx, t, alice.ID)
	assert.Equal(t, alice.UserID, now.UserID, "the account stays")
	assert.Equal(t, moveNew, now.Address)
	assert.True(t, moveEnters(ctx, t, w, moveNew))
	assert.False(t, moveEnters(ctx, t, w, moveOld))
	assert.Empty(t, moveHeld(ctx, t, w, moveOld), "the address before is nobody's")
	assert.False(t, moveOpens(ctx, t, w, code), "whoever reads that mailbox next gets in nowhere")
	place, err := w.members.rows.Get(ctx, alice.ProjectID, w.acme, alice.UserID)
	require.NoError(t, err)
	require.NotNil(t, place)
	assert.Equal(t, now.IdentifierID, place.IdentifierID)
	assert.Equal(t, "admin active", w.placeNow(ctx, t, w.acme, alice.UserID))
	assert.Equal(t, "guest paused address_taken_back", w.placeNow(ctx, t, w.beta, alice.UserID))
	assert.Equal(t, []string{moveNew + " active"}, w.addressesNow(ctx, t, alice.UserID))

	// What a directory may not do changes nothing at all.
	w.gives(ctx, t, w.addAccount(ctx, t, ""), "bob@acme.example", leavingProved)
	carol, _ := w.joins(ctx, t, w.acme, "carol@acme.example", identity.RoleMember)
	code = moveCode(ctx, t, w, moveNew)
	before := w.everything(ctx, t)
	for _, c := range []struct {
		name, id, to string
		status       int
	}{
		{"to an address elsewhere", alice.ID, "alice@home.example", http.StatusBadRequest},
		{"to one on a domain of another company", alice.ID, "alice@beta.example", http.StatusBadRequest},
		{"to one that somebody proved", alice.ID, "bob@acme.example", http.StatusConflict},
		{"on an account a person made", carol.ID, "carol.clark@acme.example", http.StatusForbidden},
	} {
		answer := w.asks(ctx, http.MethodPut, users+c.id, token, answerSent(c.to))
		assert.Equal(t, c.status, answer.Code, c.name)
		assert.Equal(t, before, w.everything(ctx, t), c.name)
	}
	assert.True(t, moveEnters(ctx, t, w, moveNew))
	assert.True(t, moveOpens(ctx, t, w, code), "nor does a code end that was on its way")
}
