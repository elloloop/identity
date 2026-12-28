package account

import (
	"context"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// resetsAll takes every passkey of an account away as a guardian does: in a transaction that holds the account.
func (w *passkeysWorld) resetsAll(ctx context.Context, userID string) (removed int, err error) {
	err = w.db.InTx(ctx, func(ctx context.Context) (err error) {
		if _, err = w.s.Lock(ctx, userID); err == nil {
			removed, err = w.s.RemovePasskeys(ctx, userID)
		}
		return err
	})
	return removed, err
}

func TestRemovePasskeys(t *testing.T) {
	t.Parallel()

	t.Run("all of them, the last way in as well", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		guardian, _ := w.signsIn(ctx, t, "robin@example.com")
		child, _ := w.child(ctx, t, "alice")
		tablet, phone := newPasskeysDevice(), newPasskeysDevice()
		for at, device := range []*passkeysDevice{tablet, phone} {
			added, err := w.keeps(ctx, passkeysRecord(child, device.credentialID, int64(at+1)))
			require.NoError(t, err)
			require.True(t, added)
		}
		byTablet, byPhone := w.signsInWith(ctx, t, tablet), w.signsInWith(ctx, t, phone)
		theirs, bob := w.signsIn(ctx, t, "bob@example.com")
		bobs := newPasskeysDevice()
		w.add(theirs, t, bobs)
		byBobs := w.signsInWith(ctx, t, bobs)

		removed, err := w.resetsAll(guardian, child)
		require.NoError(t, err)
		assert.Equal(t, 2, removed)
		assert.Empty(t, w.passkeysOf(ctx, t, child))
		assert.False(t, w.goesOn(byTablet, t))
		assert.False(t, w.goesOn(byPhone, t))
		assert.Equal(t, []string{bobs.credentialID}, w.passkeysOf(ctx, t, bob))
		assert.True(t, w.goesOn(byBobs, t))
		assert.True(t, w.goesOn(guardian, t))
		assert.Len(t, w.teller.of(tellWayRemoved, child), 1, "one message, however many there were")

		var gone []string
		for _, line := range w.lines(ctx, t, auditPasskeyRemoved) {
			assert.Equal(t, child, line.Target)
			assert.True(t, line.Success)
			var details map[string]string
			require.NoError(t, json.Unmarshal(line.Details, &details))
			assert.Len(t, details, 1)
			gone = append(gone, details["credential_id"])
		}
		assert.ElementsMatch(t, []string{tablet.credentialID, phone.credentialID}, gone)

		again, err := w.resetsAll(guardian, child)
		require.NoError(t, err)
		assert.Zero(t, again)
		assert.Len(t, w.teller.of(tellWayRemoved, child), 1)
	})

	t.Run("the marks of a company on them go as well", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		w.company(ctx, t, "Acme", "acme.example")
		call, alice := w.signsIn(ctx, t, "alice@acme.example")
		w.add(call, t, newPasskeysDevice())
		require.Len(t, w.marks(ctx, t, alice), 1)

		removed, err := w.resetsAll(ctx, alice)
		require.NoError(t, err)
		assert.Equal(t, 1, removed)
		assert.Empty(t, w.marks(ctx, t, alice))
	})

	t.Run("in another project", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		phone := newPasskeysDevice()
		w.add(call, t, phone)

		removed, err := w.resetsAll(storetest.Project(t, w.db), alice)
		require.NoError(t, err)
		assert.Zero(t, removed)
		assert.Equal(t, []string{phone.credentialID}, w.passkeysOf(ctx, t, alice))
	})
}

// A lost tablet may be in the middle of adding its passkey when the passkeys are taken away.
func TestATicketTakenBackWhileTheAnswerWasChecked(t *testing.T) {
	t.Parallel()
	w, ctx := newPasskeysWorld(t)
	child, ticket := w.child(ctx, t, "alice")
	options, challengeID, err := w.s.BeginPasskey(ctx, ticket)
	require.NoError(t, err)
	w.meanwhile = func() { w.family.takesBack(child) }

	_, err = w.s.CompletePasskey(ctx, challengeID, newPasskeysDevice().answers(t, options), "", ticket)
	requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyTicketInvalid)
	assert.Empty(t, w.passkeysOf(ctx, t, child))
	open, err := storetest.LiveSessions(ctx, w.db, child)
	require.NoError(t, err)
	assert.Empty(t, open)

	w.meanwhile = nil
	_, _, err = w.s.BeginPasskey(ctx, ticket)
	requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyTicketInvalid)
}

// A session of the holder's own is not what a ticket is asked about.
func TestAPasskeyOfTheHoldersOwnAsksNoTicket(t *testing.T) {
	t.Parallel()
	w, ctx := newPasskeysWorld(t)
	call, alice := w.signsIn(ctx, t, "alice@example.com")
	w.family.takesBack(alice)
	phone := newPasskeysDevice()
	assert.Equal(t, phone.credentialID, w.add(call, t, phone).CredentialID)
}
