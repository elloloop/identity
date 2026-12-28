package ways

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// Two requests with one answer are both past their check before either writes. However they meet, the answer changes one
// thing once.
func TestOnePasskeyAnswerServesOnce(t *testing.T) {
	t.Parallel()

	for _, way := range []struct {
		name string
		// answered returns what two requests proved, by one answer where there is a challenge to use up, and a check
		// that all of it was done once.
		answered func(ctx context.Context, t *testing.T, h *passkeyHome) (one, other identity.Proven, once func(t *testing.T))
	}{
		{name: "a new passkey", answered: func(ctx context.Context, t *testing.T, h *passkeyHome) (one, other identity.Proven, once func(t *testing.T)) {
			t.Helper()
			device := newPasskeyDevice(t)
			id, challenge := h.beginsAdd(ctx, t, h.alice)
			answer, key := device.isMade(t, passkeyRight(challenge, h.alice, 0)), NewKey{UserID: h.alice}
			one, err := h.CheckAdd(ctx, id, answer, key)
			require.NoError(t, err)
			other, err = h.CheckAdd(ctx, id, answer, key)
			require.NoError(t, err)
			return one, other, func(t *testing.T) {
				t.Helper()
				have, err := h.table.PasskeysOf(ctx, h.alice)
				require.NoError(t, err)
				require.Len(t, have, 1)
				assert.Equal(t, device.credential(), have[0].CredentialID)
				assert.Nil(t, h.challenge(ctx, t, id))
			}
		}},
		{name: "an approval", answered: func(ctx context.Context, t *testing.T, h *passkeyHome) (one, other identity.Proven, once func(t *testing.T)) {
			t.Helper()
			device := h.has(ctx, t, h.alice, true)
			id, challenge := h.beginsBound(ctx, t, h.alice)
			answer := device.answers(t, passkeyRight(challenge, h.alice, 6))
			one, err := h.CheckBound(ctx, id, answer, h.alice, passkeyBinding)
			require.NoError(t, err)
			other, err = h.CheckBound(ctx, id, answer, h.alice, passkeyBinding)
			require.NoError(t, err)
			return one, other, func(t *testing.T) {
				t.Helper()
				assert.Equal(t, int64(6), h.row(ctx, t, device).SignCount)
				assert.Nil(t, h.challenge(ctx, t, id))
			}
		}},
		{name: "two sign-ins with one count", answered: func(ctx context.Context, t *testing.T, h *passkeyHome) (one, other identity.Proven, once func(t *testing.T)) {
			t.Helper()
			device := h.has(ctx, t, h.alice, false)
			signsIn := func() identity.Proven {
				attempt, challenge := h.asks(ctx, t, "")
				answer := identity.Answer{PasskeyJSON: device.answers(t, passkeyRight(challenge, h.alice, 6))}
				got, err := passkey{h.Service}.Check(ctx, attempt, answer)
				require.NoError(t, err)
				return got
			}
			return signsIn(), signsIn(), func(t *testing.T) {
				t.Helper()
				assert.Equal(t, int64(6), h.row(ctx, t, device).SignCount)
			}
		}},
	} {
		t.Run(way.name, func(t *testing.T) {
			t.Parallel()

			t.Run("both at one moment", func(t *testing.T) {
				h, ctx := newPasskeyHome(t, passkeyConns)
				one, other, once := way.answered(ctx, t, h)
				passkeyOnce(t, h.together(ctx, one.Spend, other.Spend))
				once(t)
			})
			t.Run("the first commits while the second waits", func(t *testing.T) {
				h, ctx := newPasskeyHome(t, passkeyConns)
				one, other, once := way.answered(ctx, t, h)
				passkeyNoGood(t, h.behind(ctx, t, one.Spend, other.Spend, nil))
				once(t)
			})
			t.Run("the first is undone while the second waits", func(t *testing.T) {
				h, ctx := newPasskeyHome(t, passkeyConns)
				one, other, once := way.answered(ctx, t, h)
				require.NoError(t, h.behind(ctx, t, one.Spend, other.Spend, errPasskeyUndone))
				once(t)
			})
		})
	}
}

func TestAPasskeyFromFirstToSecondDevice(t *testing.T) {
	t.Parallel()
	h, ctx := newPasskeyHome(t)
	phone, laptop := newPasskeyDevice(t), newPasskeyDevice(t)
	const synced = passkeySynced | passkeyBackedUp

	// Carol makes an account with a passkey that her phone keeps in its backup.
	id, carol, challenge := h.beginsNew(ctx, t, "carol@acme.example")
	says := passkeyRight(challenge, carol, 0)
	says.flags |= synced
	first, err := h.CheckNew(ctx, id, phone.isMade(t, says), passkeyName("carol@acme.example"), "Phone")
	require.NoError(t, err)
	assert.Equal(t, carol, first.UserID)
	require.NoError(t, h.db.InTx(ctx, func(ctx context.Context) error {
		if err := h.opens(ctx, first.UserID); err != nil {
			return err
		}
		return first.Spend(ctx)
	}))
	row := h.row(ctx, t, phone)
	require.NotNil(t, row)
	assert.True(t, row.BackupEligible)
	assert.True(t, row.BackupState)

	// It signs her in, and it is two steps only where the phone checked who held it.
	for _, holder := range []bool{true, false} {
		attempt, challenge := h.asks(ctx, t, "")
		says := passkeyRight(challenge, carol, 0)
		says.flags |= synced
		if !holder {
			says.flags &^= passkeyHolderSeen
		}
		got, err := passkey{h.Service}.Check(ctx, attempt, identity.Answer{PasskeyJSON: phone.answers(t, says)})
		require.NoError(t, err)
		assert.Equal(t, carol, got.UserID)
		assert.Equal(t, phone.credential(), got.CredentialID)
		assert.Equal(t, holder, got.TwoSteps)
		require.NoError(t, h.spend(ctx, got))
	}

	// She adds her laptop in a session that was proved well enough. The phone is not asked for a second one.
	text, id, err := h.BeginAdd(ctx, NewKey{UserID: carol, Label: "carol@acme.example", Shown: "Carol"})
	require.NoError(t, err)
	options := readPasskeyOptions(t, text)
	assert.Equal(t, passkeyChoices(phone), options.ExcludeCredentials)
	added, err := h.CheckAdd(ctx, id, laptop.isMade(t, passkeyRight(options.Challenge, carol, 1)), NewKey{UserID: carol, Device: "Laptop", Approves: true})
	require.NoError(t, err)
	require.NoError(t, h.spend(ctx, added))

	// The laptop approves an action, once and no other. The phone, which was made before anything was proved, does not.
	text, id, err = h.BeginBound(ctx, carol, passkeyBinding)
	require.NoError(t, err)
	options = readPasskeyOptions(t, text)
	assert.Equal(t, passkeyChoices(laptop), options.AllowCredentials)
	says = passkeyRight(options.Challenge, carol, 0)
	says.flags |= synced
	_, err = h.CheckBound(ctx, id, phone.answers(t, says), carol, passkeyBinding)
	passkeyNoGood(t, err)
	answer := laptop.answers(t, passkeyRight(options.Challenge, carol, 2))
	_, err = h.CheckBound(ctx, id, answer, carol, "another action")
	passkeyNoGood(t, err)
	_, err = h.CheckBound(ctx, id, answer, h.bob, passkeyBinding)
	passkeyNoGood(t, err)
	approval, err := h.CheckBound(ctx, id, answer, carol, passkeyBinding)
	require.NoError(t, err)
	assert.True(t, approval.TwoSteps)
	require.NoError(t, h.spend(ctx, approval))
	_, err = h.CheckBound(ctx, id, answer, carol, passkeyBinding)
	passkeyNoGood(t, err)

	// One that comes too late is refused, and the sweep takes its question away.
	id, challenge = h.beginsBound(ctx, t, carol)
	h.at += passkeyLasts
	_, err = h.CheckBound(ctx, id, laptop.answers(t, passkeyRight(challenge, carol, 3)), carol, passkeyBinding)
	passkeyNoGood(t, err)
	assert.NotNil(t, h.challenge(ctx, t, id))
	swept, err := h.SweepChallenges(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, swept)
	assert.Nil(t, h.challenge(ctx, t, id))
}
