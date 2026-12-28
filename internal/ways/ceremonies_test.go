package ways

import (
	"cmp"
	"context"
	"errors"
	"strings"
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

// passkeyBinding is an action these tests ask an approval for.
const passkeyBinding = "15:account.pin.set3:one"

var errPasskeyUndone = errors.New("the change failed")

// passkeyName is an address as an account names it. Its two forms differ, as they may.
func passkeyName(address string) identity.Name {
	value := strings.ToLower(address)
	return identity.Name{Kind: identity.KindEmail, Value: value, Address: address}
}

// opens writes an account in the transaction of ctx, as whoever makes one does before its passkey is kept.
func (h *passkeyHome) opens(ctx context.Context, userID string) error {
	_, err := h.db.Exec(ctx, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Alice', 1, 1)`,
		userID, identity.ProjectOf(ctx).ID)
	return err
}

// beginsNew asks for the first passkey of a new account and returns its id, that of the question, and the challenge.
func (h *passkeyHome) beginsNew(ctx context.Context, t *testing.T, address string) (id, userID, challenge string) {
	t.Helper()
	id, userID = identity.NewID(), identity.NewID()
	options, err := h.BeginNew(ctx, id, userID, passkeyName(address))
	require.NoError(t, err)
	return id, userID, readPasskeyOptions(t, options).Challenge
}

// beginsAdd asks an account for one more passkey.
func (h *passkeyHome) beginsAdd(ctx context.Context, t *testing.T, userID string) (id, challenge string) {
	t.Helper()
	options, id, err := h.BeginAdd(ctx, NewKey{UserID: userID, Label: "alice@acme.example"})
	require.NoError(t, err)
	return id, readPasskeyOptions(t, options).Challenge
}

// beginsBound asks an account for an approval of passkeyBinding.
func (h *passkeyHome) beginsBound(ctx context.Context, t *testing.T, userID string) (id, challenge string) {
	t.Helper()
	options, id, err := h.BeginBound(ctx, userID, passkeyBinding)
	require.NoError(t, err)
	return id, readPasskeyOptions(t, options).Challenge
}

// beginsNamed asks an account for one passkey of its own.
func (h *passkeyHome) beginsNamed(ctx context.Context, t *testing.T, userID string, d passkeyDevice) (id, challenge string) {
	t.Helper()
	options, id, err := h.BeginNamed(ctx, userID, d.credential())
	require.NoError(t, err)
	return id, readPasskeyOptions(t, options).Challenge
}

func TestBeginNew(t *testing.T) {
	t.Parallel()
	h, ctx := newPasskeyHome(t)

	t.Run("it names the account that will be", func(t *testing.T) {
		id, userID := identity.NewID(), identity.NewID()
		text, err := h.BeginNew(ctx, id, userID, passkeyName("Carol@acme.example"))
		require.NoError(t, err)

		options := readPasskeyOptions(t, text)
		assert.Equal(t, passkeyText([]byte(userID)), options.User.ID)
		assert.Equal(t, "Carol@acme.example", options.User.Name)
		assert.Equal(t, "Carol@acme.example", options.User.DisplayName)
		ch := h.challenge(ctx, t, id)
		require.NotNil(t, ch)
		assert.Equal(t, userID, ch.UserID)
		assert.Equal(t, "carol@acme.example", ch.Email, "in the form an address is kept in")
	})
	t.Run("an address with an account gives the same", func(t *testing.T) {
		h.has(ctx, t, h.alice, true)
		const taken, free = "user1@example.com", "nobody@example.com" // storetest gave the first to alice
		asked := func(address string) string {
			id, userID := identity.NewID(), identity.NewID()
			text, err := h.BeginNew(ctx, id, userID, passkeyName(address))
			require.NoError(t, err)
			challenge := readPasskeyOptions(t, text).Challenge
			return strings.NewReplacer(challenge, "", passkeyText([]byte(userID)), "", address, "").Replace(text)
		}
		assert.Equal(t, asked(free), asked(taken))
	})
	t.Run("twice under one id", func(t *testing.T) {
		id, userID, challenge := h.beginsNew(ctx, t, "carol@acme.example")
		_, err := h.BeginNew(ctx, id, identity.NewID(), passkeyName("mallory@acme.example"))
		require.Error(t, err)
		ch := h.challenge(ctx, t, id)
		require.NotNil(t, ch)
		assert.Equal(t, []string{userID, challenge}, []string{ch.UserID, ch.Challenge}, "the first one stays")
	})
}

func TestCheckNew(t *testing.T) {
	t.Parallel()
	carol := passkeyName("Carol@acme.example")

	t.Run("right", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := newPasskeyDevice(t)
		id, userID, challenge := h.beginsNew(ctx, t, carol.Address)

		got, err := h.CheckNew(ctx, id, device.isMade(t, passkeyRight(challenge, userID, 0)), carol, " Carol's phone\n")
		require.NoError(t, err)
		assert.Equal(t, identity.WayPasskey, got.Way)
		assert.Equal(t, userID, got.UserID)
		assert.Equal(t, device.credential(), got.CredentialID)
		assert.Nil(t, h.row(ctx, t, device), "a check keeps nothing")

		require.NoError(t, h.db.InTx(ctx, func(ctx context.Context) error {
			if err := h.opens(ctx, userID); err != nil {
				return err
			}
			return got.Spend(ctx)
		}))
		row := h.row(ctx, t, device)
		require.NotNil(t, row)
		assert.Equal(t, userID, row.UserID)
		assert.Equal(t, "Carol's phone", row.DeviceName)
		assert.False(t, row.Eligible, "nobody proved the account yet when it was made")
	})
	t.Run("another address", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		id, userID, challenge := h.beginsNew(ctx, t, carol.Address)
		answer := newPasskeyDevice(t).isMade(t, passkeyRight(challenge, userID, 0))
		_, err := h.CheckNew(ctx, id, answer, passkeyName("mallory@acme.example"), "")
		passkeyNoGood(t, err)
	})
	t.Run("an unknown id", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		_, userID, challenge := h.beginsNew(ctx, t, carol.Address)
		_, err := h.CheckNew(ctx, "unknown", newPasskeyDevice(t).isMade(t, passkeyRight(challenge, userID, 0)), carol, "")
		passkeyNoGood(t, err)
	})
	t.Run("run out", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		id, userID, challenge := h.beginsNew(ctx, t, carol.Address)
		h.at += passkeyLasts
		_, err := h.CheckNew(ctx, id, newPasskeyDevice(t).isMade(t, passkeyRight(challenge, userID, 0)), carol, "")
		passkeyNoGood(t, err)
	})
	t.Run("one answer twice at once", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := newPasskeyDevice(t)
		id, userID, challenge := h.beginsNew(ctx, t, carol.Address)
		require.NoError(t, h.opens(ctx, userID))
		answer := device.isMade(t, passkeyRight(challenge, userID, 0))
		one, err := h.CheckNew(ctx, id, answer, carol, "")
		require.NoError(t, err)
		other, err := h.CheckNew(ctx, id, answer, carol, "")
		require.NoError(t, err)

		passkeyOnce(t, h.together(ctx, one.Spend, other.Spend))
		have, err := h.table.PasskeysOf(ctx, userID)
		require.NoError(t, err)
		assert.Len(t, have, 1)
	})
}

func TestBeginAdd(t *testing.T) {
	t.Parallel()
	h, ctx := newPasskeyHome(t)
	first, second := h.has(ctx, t, h.alice, false), h.has(ctx, t, h.alice, true)
	h.has(ctx, t, h.bob, true)

	t.Run("devices that have one are left out", func(t *testing.T) {
		text, id, err := h.BeginAdd(ctx, NewKey{UserID: h.alice, Label: "alice@acme.example", Shown: "Alice"})
		require.NoError(t, err)
		options := readPasskeyOptions(t, text)
		assert.ElementsMatch(t, passkeyChoices(first, second), options.ExcludeCredentials)
		assert.Equal(t, "alice@acme.example", options.User.Name)
		assert.Equal(t, "Alice", options.User.DisplayName)
		ch := h.challenge(ctx, t, id)
		require.NotNil(t, ch)
		assert.Equal(t, h.alice, ch.UserID)
		assert.Empty(t, ch.Email, "the account exists")
	})
	t.Run("a child without an address", func(t *testing.T) {
		text, _, err := h.BeginAdd(ctx, NewKey{UserID: h.bob, Label: "robin_beta"})
		require.NoError(t, err)
		options := readPasskeyOptions(t, text)
		assert.Equal(t, "robin_beta", options.User.Name)
		assert.Equal(t, "robin_beta", options.User.DisplayName)
	})
	t.Run("a project without passkeys", func(t *testing.T) {
		other, ctx := newPasskeyHome(t)
		other.sites.set.Source = FromNone
		text, id, err := other.BeginAdd(ctx, NewKey{UserID: other.alice, Label: "alice@acme.example"})
		passkeyRefused(t, err, connect.CodeUnavailable, refusal.PasskeysUnavailable)
		assert.Empty(t, text+id)
	})
}

func TestCheckAdd(t *testing.T) {
	t.Parallel()

	t.Run("right", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := newPasskeyDevice(t)
		id, challenge := h.beginsAdd(ctx, t, h.alice)
		got, err := h.CheckAdd(ctx, id, device.isMade(t, passkeyRight(challenge, h.alice, 0)), NewKey{UserID: h.alice, Device: "Laptop", Approves: true})
		require.NoError(t, err)
		require.NoError(t, h.spend(ctx, got))
		row := h.row(ctx, t, device)
		require.NotNil(t, row)
		assert.Equal(t, h.alice, row.UserID)
		assert.Equal(t, "Laptop", row.DeviceName)
		assert.True(t, row.Eligible)
	})
	t.Run("another account's challenge", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		id, challenge := h.beginsAdd(ctx, t, h.bob)
		_, err := h.CheckAdd(ctx, id, newPasskeyDevice(t).isMade(t, passkeyRight(challenge, h.bob, 0)), NewKey{UserID: h.alice})
		passkeyNoGood(t, err)
	})
	t.Run("a challenge that asked for an approval", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		h.has(ctx, t, h.alice, true)
		id, challenge := h.beginsBound(ctx, t, h.alice)
		_, err := h.CheckAdd(ctx, id, newPasskeyDevice(t).isMade(t, passkeyRight(challenge, h.alice, 0)), NewKey{UserID: h.alice})
		passkeyNoGood(t, err)
	})
	t.Run("nobody named", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		id, challenge := h.beginsAdd(ctx, t, h.alice)
		_, err := h.CheckAdd(ctx, id, newPasskeyDevice(t).isMade(t, passkeyRight(challenge, h.alice, 0)), NewKey{})
		passkeyNoGood(t, err)
		_, level := h.why(t)
		assert.Equal(t, zapcore.WarnLevel, level)
	})
	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		id, challenge := h.beginsAdd(ctx, t, h.alice)
		answer := newPasskeyDevice(t).isMade(t, passkeyRight(challenge, h.alice, 0))
		got, err := h.CheckAdd(ctx, id, answer, NewKey{UserID: h.alice})
		require.NoError(t, err)
		require.NoError(t, h.spend(ctx, got))
		_, err = h.CheckAdd(ctx, id, answer, NewKey{UserID: h.alice})
		passkeyNoGood(t, err)
	})
	t.Run("a passkey the project has already", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := h.has(ctx, t, h.bob, false)
		id, challenge := h.beginsAdd(ctx, t, h.alice)
		got, err := h.CheckAdd(ctx, id, device.isMade(t, passkeyRight(challenge, h.alice, 0)), NewKey{UserID: h.alice})
		require.NoError(t, err)
		passkeyRefused(t, h.spend(ctx, got), connect.CodeAlreadyExists, refusal.PasskeyExists)
		assert.Equal(t, h.bob, h.row(ctx, t, device).UserID)
	})
}

func TestBeginBound(t *testing.T) {
	t.Parallel()
	h, ctx := newPasskeyHome(t)
	h.has(ctx, t, h.alice, false)
	h.has(ctx, t, h.bob, false)

	t.Run("none may approve", func(t *testing.T) {
		_, _, err := h.BeginBound(ctx, h.bob, passkeyBinding)
		passkeyRefused(t, err, connect.CodeFailedPrecondition, refusal.WayNotSetUp)
	})
	t.Run("no passkey at all", func(t *testing.T) {
		_, _, err := h.BeginBound(ctx, "nobody", passkeyBinding)
		passkeyRefused(t, err, connect.CodeFailedPrecondition, refusal.WayNotSetUp)
	})

	may, too := h.has(ctx, t, h.alice, true), h.has(ctx, t, h.alice, true)
	t.Run("the reserved word", func(t *testing.T) {
		_, _, err := h.BeginBound(ctx, h.alice, approving)
		passkeyRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
	})
	assert.Zero(t, h.challenges(ctx, t), "what is refused writes nothing")
	t.Run("only those that may approve", func(t *testing.T) {
		text, id, err := h.BeginBound(ctx, h.alice, passkeyBinding)
		require.NoError(t, err)
		assert.ElementsMatch(t, passkeyChoices(may, too), readPasskeyOptions(t, text).AllowCredentials)
		assert.NotNil(t, h.challenge(ctx, t, id))
	})
}

func TestCheckBound(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		flags   byte
		binding string
		bob     bool // who asks
		why     string
	}{
		{name: "right", flags: passkeyTouched | passkeyHolderSeen, binding: passkeyBinding},
		{name: "another action", flags: passkeyTouched | passkeyHolderSeen, binding: "another", why: "the challenge is for something else"},
		{
			name: "another person", flags: passkeyTouched | passkeyHolderSeen, binding: passkeyBinding, bob: true,
			why: "the challenge is for something else",
		},
		{name: "the holder not checked", flags: passkeyTouched, binding: passkeyBinding, why: "the answer does not hold"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, ctx := newPasskeyHome(t)
			device := h.has(ctx, t, h.alice, true)
			id, challenge := h.beginsBound(ctx, t, h.alice)
			says := passkeyRight(challenge, h.alice, 3)
			says.flags = tc.flags
			asker := h.alice
			if tc.bob {
				asker = h.bob
			}
			got, err := h.CheckBound(ctx, id, device.answers(t, says), asker, tc.binding)
			if tc.why != "" {
				passkeyNoGood(t, err)
				why, _ := h.why(t)
				assert.Equal(t, tc.why, why)
				return
			}
			require.NoError(t, err)
			require.NoError(t, h.spend(ctx, got))
			assert.Equal(t, int64(3), h.row(ctx, t, device).SignCount)
			assert.Nil(t, h.challenge(ctx, t, id))
		})
	}
	t.Run("a passkey that may not approve", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		h.has(ctx, t, h.alice, true)
		device := h.has(ctx, t, h.alice, false)
		id, challenge := h.beginsBound(ctx, t, h.alice)
		_, err := h.CheckBound(ctx, id, device.answers(t, passkeyRight(challenge, h.alice, 3)), h.alice, passkeyBinding)
		passkeyNoGood(t, err)
		why, _ := h.why(t)
		assert.Equal(t, "the passkey may not approve", why)
	})
	t.Run("twice at once", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := h.has(ctx, t, h.alice, true)
		id, challenge := h.beginsBound(ctx, t, h.alice)
		// A device that never counts: only the challenge stops a repeat.
		answer := device.answers(t, passkeyRight(challenge, h.alice, 0))
		one, err := h.CheckBound(ctx, id, answer, h.alice, passkeyBinding)
		require.NoError(t, err)
		other, err := h.CheckBound(ctx, id, answer, h.alice, passkeyBinding)
		require.NoError(t, err)
		passkeyOnce(t, h.together(ctx, one.Spend, other.Spend))
	})
}

func TestBeginNamed(t *testing.T) {
	t.Parallel()
	h, ctx := newPasskeyHome(t)
	hers, bobs := h.has(ctx, t, h.alice, false), h.has(ctx, t, h.bob, true)
	h.has(ctx, t, h.alice, true)

	for name, credentialID := range map[string]string{
		"somebody else's": bobs.credential(),
		"unknown":         newPasskeyDevice(t).credential(),
		"empty":           "",
		"too long":        strings.Repeat("a", longestCredentialID+1),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := h.BeginNamed(ctx, h.alice, credentialID)
			passkeyRefused(t, err, connect.CodeNotFound, refusal.PasskeyNotFound)
		})
	}
	assert.Zero(t, h.challenges(ctx, t), "what is refused writes nothing")
	t.Run("her own", func(t *testing.T) {
		text, id, err := h.BeginNamed(ctx, h.alice, hers.credential())
		require.NoError(t, err)
		assert.Equal(t, passkeyChoices(hers), readPasskeyOptions(t, text).AllowCredentials)
		ch := h.challenge(ctx, t, id)
		require.NotNil(t, ch)
		assert.Equal(t, []string{approving, hers.credential()}, []string{ch.Action, ch.ResourceID})
	})
}

func TestCheckNamed(t *testing.T) {
	t.Parallel()
	h, ctx := newPasskeyHome(t)
	device, second := h.has(ctx, t, h.alice, false), h.has(ctx, t, h.alice, true)

	t.Run("another one of her own", func(t *testing.T) {
		id, challenge := h.beginsNamed(ctx, t, h.alice, device)
		_, err := h.CheckNamed(ctx, id, second.answers(t, passkeyRight(challenge, h.alice, 3)), h.alice, device.credential())
		passkeyNoGood(t, err)
		_, err = h.CheckNamed(ctx, id, second.answers(t, passkeyRight(challenge, h.alice, 3)), h.alice, second.credential())
		passkeyNoGood(t, err)
	})
	t.Run("right, and then again", func(t *testing.T) {
		id, challenge := h.beginsNamed(ctx, t, h.alice, device)
		answer := device.answers(t, passkeyRight(challenge, h.alice, 3))
		got, err := h.CheckNamed(ctx, id, answer, h.alice, device.credential())
		require.NoError(t, err, "it need not be allowed to approve yet")
		assert.Equal(t, device.credential(), got.CredentialID)
		assert.True(t, got.TwoSteps)
		require.NoError(t, h.spend(ctx, got))

		_, err = h.CheckNamed(ctx, id, answer, h.alice, device.credential())
		passkeyNoGood(t, err)
	})
}

func TestBegin(t *testing.T) {
	t.Parallel()

	t.Run("the row holds what the answer must match", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device, id := h.has(ctx, t, h.alice, false), identity.NewID()
		text, err := h.begin(ctx, id, NewKey{UserID: h.alice, Address: "alice@acme.example", Label: "Alice@acme.example", Shown: "Alice"})
		require.NoError(t, err)
		options := readPasskeyOptions(t, text)
		assert.Equal(t, passkeyChoices(device), options.ExcludeCredentials, "one that is there is left out")
		assert.Equal(t, "Alice@acme.example", options.User.Name)
		assert.Equal(t, "Alice", options.User.DisplayName)

		ch := h.challenge(ctx, t, id)
		require.NotNil(t, ch)
		assert.Equal(t, store.PasskeyChallenge{
			ID: id, ProjectID: identity.ProjectOf(ctx).ID, Challenge: options.Challenge, UserID: h.alice,
			Type: store.ChallengeNewKey, Email: "alice@acme.example",
			CreatedAtMs: passkeyNow, ExpiresAtMs: passkeyNow + passkeyLasts,
		}, *ch)
	})
	t.Run("a project without passkeys", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		h.sites.set.Source = FromNone
		_, err := h.begin(ctx, identity.NewID(), NewKey{UserID: h.alice, Label: "alice@acme.example"})
		passkeyRefused(t, err, connect.CodeUnavailable, refusal.PasskeysUnavailable)
		assert.Zero(t, h.challenges(ctx, t))
	})
	t.Run("an account whose passkeys cannot be read", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		h.Credentials = &passkeyBook{err: errPasskeysDown}
		_, err := h.begin(ctx, identity.NewID(), NewKey{UserID: h.alice, Label: "alice@acme.example"})
		require.ErrorIs(t, err, errPasskeysDown)
		assert.Zero(t, h.challenges(ctx, t))
	})
}

func TestLabelled(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "Robin", labelled(NewKey{Label: "robin_beta", Shown: "Robin"}))
	assert.Equal(t, "robin_beta", labelled(NewKey{Label: "robin_beta"}))
}

func TestMade(t *testing.T) {
	t.Parallel()
	const address = "alice@acme.example"

	for _, tc := range []struct {
		name  string
		id    string // instead of the question's
		late  bool
		who   func(*passkeyHome, *NewKey)
		says  func(*passkeySays)
		why   string // empty where the answer holds
		flags byte   // the backup flags the device says it has
	}{
		{name: "right"},
		{name: "a passkey that may be in a backup", flags: passkeySynced},
		{name: "a passkey that is in a backup", flags: passkeySynced | passkeyBackedUp},
		{name: "without the account, whose id the question has", who: func(_ *passkeyHome, k *NewKey) { k.UserID = "" }},
		{name: "run out", late: true, why: "the challenge is not there"},
		{name: "unknown", id: "unknown", why: "the challenge is not there"},
		{name: "another account", who: func(h *passkeyHome, k *NewKey) { k.UserID = h.bob }, why: "the challenge is for something else"},
		{name: "another address", who: func(_ *passkeyHome, k *NewKey) { k.Address = "bob@acme.example" }, why: "the challenge is for something else"},
		{name: "no address", who: func(_ *passkeyHome, k *NewKey) { k.Address = "" }, why: "the challenge is for something else"},
		{
			name: "to another challenge", says: func(s *passkeySays) { s.challenge = passkeyText([]byte("a challenge of another question")) },
			why: "the answer does not hold",
		},
		{name: "another site's page", says: func(s *passkeySays) { s.page = "https://other.example" }, why: "the answer does not hold"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, ctx := newPasskeyHome(t)
			device, question := newPasskeyDevice(t), identity.NewID()
			key := NewKey{UserID: h.alice, Address: address, Label: address, Device: "Phone", Approves: true}
			text, err := h.begin(ctx, question, key)
			require.NoError(t, err)
			says := passkeyRight(readPasskeyOptions(t, text).Challenge, h.alice, 2)
			says.flags |= tc.flags
			if tc.says != nil {
				tc.says(&says)
			}
			if tc.who != nil {
				tc.who(h, &key)
			}
			if tc.late {
				h.at += passkeyLasts
			}

			got, err := h.made(ctx, cmp.Or(tc.id, question), device.isMade(t, says), key)
			if tc.why != "" {
				passkeyNoGood(t, err)
				why, _ := h.why(t)
				assert.Equal(t, tc.why, why)
				assert.NotNil(t, h.challenge(ctx, t, question), "a wrong answer uses nothing up")
				return
			}
			require.NoError(t, err)
			require.NoError(t, h.spend(ctx, got))
			got.Spend = nil
			assert.Equal(t, identity.Proven{Way: identity.WayPasskey, UserID: h.alice, CredentialID: device.credential()}, got)

			row := h.row(ctx, t, device)
			require.NotNil(t, row)
			assert.NotEmpty(t, row.ID)
			assert.Equal(t, identity.PasskeyCredRecord{
				NodeID: row.ID, CredentialID: device.credential(), UserID: h.alice,
				PublicKey: device.record(t, h.alice).PublicKey, ReauthenticationEligible: true, SignCount: 2,
				DeviceName: "Phone", AAGUID: passkeyAAGUID, Transports: "internal,hybrid",
				BackupEligible: tc.flags&passkeySynced != 0, BackupState: tc.flags&passkeyBackedUp != 0,
				CreatedAt: passkeyNow, LastUsedAt: passkeyNow,
			}, passkeyOfRow(*row))
		})
	}

	t.Run("a question for an approval", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		text, id, err := h.ask(ctx, h.alice, []string{newPasskeyDevice(t).credential()}, passkeyBinding, "")
		require.NoError(t, err)
		challenge := readPasskeyOptions(t, text).Challenge
		_, err = h.made(ctx, id, newPasskeyDevice(t).isMade(t, passkeyRight(challenge, h.alice, 0)), NewKey{UserID: h.alice})
		passkeyNoGood(t, err)
	})
}

func TestMadeSpend(t *testing.T) {
	t.Parallel()
	// made returns two answers to one question that were both checked before either was spent.
	made := func(ctx context.Context, t *testing.T, h *passkeyHome, d passkeyDevice) (id string, one, other identity.Proven) {
		t.Helper()
		id, challenge := h.beginsAdd(ctx, t, h.alice)
		answer := d.isMade(t, passkeyRight(challenge, h.alice, 0))
		one, err := h.made(ctx, id, answer, NewKey{UserID: h.alice})
		require.NoError(t, err)
		other, err = h.made(ctx, id, answer, NewKey{UserID: h.alice})
		require.NoError(t, err)
		return id, one, other
	}

	t.Run("the challenge goes and the passkey is there", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := newPasskeyDevice(t)
		id, one, _ := made(ctx, t, h, device)
		require.NoError(t, h.spend(ctx, one))
		assert.Nil(t, h.challenge(ctx, t, id))
		assert.NotNil(t, h.row(ctx, t, device))
	})
	t.Run("the passkey cannot be kept", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := newPasskeyDevice(t)
		id, one, other := made(ctx, t, h, device)
		h.table.addErr = errPasskeysDown
		require.ErrorIs(t, h.spend(ctx, one), errPasskeysDown)
		assert.NotNil(t, h.challenge(ctx, t, id), "it may be answered again")
		h.table.addErr = nil
		require.NoError(t, h.spend(ctx, other))
	})
	t.Run("twice at once", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := newPasskeyDevice(t)
		_, one, other := made(ctx, t, h, device)
		passkeyOnce(t, h.together(ctx, one.Spend, other.Spend))
		assert.NotNil(t, h.row(ctx, t, device))
	})
	t.Run("the project has it already", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := h.has(ctx, t, h.alice, false)
		id, one, _ := made(ctx, t, h, device)
		passkeyRefused(t, h.spend(ctx, one), connect.CodeAlreadyExists, refusal.PasskeyExists)
		assert.NotNil(t, h.challenge(ctx, t, id))
	})
}

func TestDeviceName(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, typed, want string }{
		{name: "as it was typed", typed: "Alice's phone", want: "Alice's phone"},
		{name: "space around it", typed: "  Phone \n", want: "Phone"},
		{name: "control characters", typed: "Pho\x00ne\u0085\r\n of\talice", want: "Phone ofalice"},
		{name: "characters and not bytes", typed: strings.Repeat("é", 64), want: strings.Repeat("é", 64)},
		{name: "too long", typed: strings.Repeat("é", 65), want: strings.Repeat("é", 64)},
		{name: "too long with a space at the cut", typed: strings.Repeat("a", 63) + " phone", want: strings.Repeat("a", 63)},
		{name: "nothing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, deviceName(tc.typed))
		})
	}
}

func TestAskApproval(t *testing.T) {
	t.Parallel()
	h, ctx := newPasskeyHome(t)
	first, second := newPasskeyDevice(t), newPasskeyDevice(t)

	text, id, err := h.ask(ctx, h.alice, []string{first.credential(), second.credential()}, passkeyBinding, "resource-1")
	require.NoError(t, err)
	options := readPasskeyOptions(t, text)
	assert.Equal(t, passkeyChoices(first, second), options.AllowCredentials)
	assert.Equal(t, "required", options.UserVerification)
	ch := h.challenge(ctx, t, id)
	require.NotNil(t, ch)
	assert.Equal(t, store.PasskeyChallenge{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, Challenge: options.Challenge, UserID: h.alice,
		Type: store.ChallengeAnswer, Action: passkeyBinding, ResourceID: "resource-1",
		CreatedAtMs: passkeyNow, ExpiresAtMs: passkeyNow + passkeyLasts,
	}, *ch)

	h.sites.set.Source = FromNone
	_, _, err = h.ask(ctx, h.alice, []string{first.credential()}, passkeyBinding, "")
	passkeyRefused(t, err, connect.CodeUnavailable, refusal.PasskeysUnavailable)
	assert.Equal(t, 1, h.challenges(ctx, t), "a project without passkeys writes nothing")
}

func TestApproved(t *testing.T) {
	t.Parallel()

	// asked is what an answer is held to. The question was for alice, passkeyBinding and no passkey by name.
	type asked struct{ id, userID, binding, credentialID string }
	for _, tc := range []struct {
		name     string
		change   func(*passkeyHome, *asked)
		late     bool
		eligible bool
		why      string // empty where it is approved
	}{
		{name: "right", eligible: true},
		{name: "another question", change: func(_ *passkeyHome, a *asked) { a.id = "unknown" }, eligible: true, why: "the challenge is not there"},
		{name: "another person", change: func(h *passkeyHome, a *asked) { a.userID = h.bob }, eligible: true, why: "the challenge is for something else"},
		{name: "another action", change: func(_ *passkeyHome, a *asked) { a.binding = "another" }, eligible: true, why: "the challenge is for something else"},
		{name: "a passkey by name", change: func(_ *passkeyHome, a *asked) { a.credentialID = "YWxpY2U" }, eligible: true, why: "the challenge is for something else"},
		{name: "run out", late: true, eligible: true, why: "the challenge is not there"},
		{name: "it may not approve", why: "the passkey may not approve"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, ctx := newPasskeyHome(t)
			device := h.has(ctx, t, h.alice, tc.eligible)
			text, id, err := h.ask(ctx, h.alice, []string{device.credential()}, passkeyBinding, "")
			require.NoError(t, err)
			answer := device.answers(t, passkeyRight(readPasskeyOptions(t, text).Challenge, h.alice, 4))
			a := asked{id: id, userID: h.alice, binding: passkeyBinding}
			if tc.change != nil {
				tc.change(h, &a)
			}
			if tc.late {
				h.at += passkeyLasts
			}

			got, err := h.approved(ctx, a.id, answer, a.userID, a.binding, a.credentialID)
			if tc.why != "" {
				passkeyNoGood(t, err)
				why, _ := h.why(t)
				assert.Equal(t, tc.why, why)
				assert.Zero(t, h.row(ctx, t, device).SignCount)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, h.challenge(ctx, t, id), "a check uses nothing up")
			require.NoError(t, h.spend(ctx, got))
			assert.Nil(t, h.challenge(ctx, t, id))
			assert.Equal(t, int64(4), h.row(ctx, t, device).SignCount)
			got.Spend = nil
			assert.Equal(t, identity.Proven{Way: identity.WayPasskey, UserID: h.alice, CredentialID: device.credential(), TwoSteps: true}, got)
		})
	}

	t.Run("a question for a new passkey", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := h.has(ctx, t, h.alice, true)
		id, challenge := h.beginsAdd(ctx, t, h.alice)
		_, err := h.approved(ctx, id, device.answers(t, passkeyRight(challenge, h.alice, 4)), h.alice, "", "")
		passkeyNoGood(t, err)
	})
	t.Run("another one than was named", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		named, other := h.has(ctx, t, h.alice, true), h.has(ctx, t, h.alice, true)
		id, challenge := h.beginsNamed(ctx, t, h.alice, named)
		_, err := h.approved(ctx, id, other.answers(t, passkeyRight(challenge, h.alice, 4)), h.alice, approving, named.credential())
		passkeyNoGood(t, err)
		why, _ := h.why(t)
		assert.Equal(t, "another passkey answered than was asked", why)
	})
	t.Run("the counter cannot be written", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		device := h.has(ctx, t, h.alice, true)
		id, challenge := h.beginsBound(ctx, t, h.alice)
		got, err := h.approved(ctx, id, device.answers(t, passkeyRight(challenge, h.alice, 4)), h.alice, passkeyBinding, "")
		require.NoError(t, err)
		h.table.usedErr = errPasskeysDown
		require.ErrorIs(t, h.spend(ctx, got), errPasskeysDown)
		assert.NotNil(t, h.challenge(ctx, t, id), "nothing is spent")
		assert.Zero(t, h.row(ctx, t, device).SignCount)
	})
}

func TestSpent(t *testing.T) {
	t.Parallel()
	h, ctx := newPasskeyHome(t, passkeyConns)
	device := h.has(ctx, t, h.alice, true)
	// question returns one that was read, and a way to use it up.
	question := func(t *testing.T) (string, func(context.Context) error) {
		t.Helper()
		id, _ := h.beginsNamed(ctx, t, h.alice, device)
		ch := h.challenge(ctx, t, id)
		require.NotNil(t, ch)
		return id, func(ctx context.Context) error { return h.spent(ctx, *ch) }
	}

	t.Run("once and not twice", func(t *testing.T) {
		id, spend := question(t)
		require.NoError(t, spend(ctx))
		assert.Nil(t, h.challenge(ctx, t, id))
		passkeyNoGood(t, spend(ctx))
		why, _ := h.why(t)
		assert.Equal(t, "the challenge was used or ran out", why)
	})
	t.Run("two at once and the first is undone", func(t *testing.T) {
		id, spend := question(t)
		require.NoError(t, h.behind(ctx, t, spend, spend, errPasskeyUndone), "the other one gets it")
		assert.Nil(t, h.challenge(ctx, t, id))
	})
	t.Run("two at once and the first commits", func(t *testing.T) {
		_, spend := question(t)
		passkeyNoGood(t, h.behind(ctx, t, spend, spend, nil))
	})
	t.Run("it ran out between the check and here", func(t *testing.T) {
		_, spend := question(t)
		h.at += passkeyLasts
		passkeyNoGood(t, spend(ctx))
	})
}

func TestSweepChallenges(t *testing.T) {
	t.Parallel()
	// ranOut adds n challenges that ran out before now.
	ranOut := func(ctx context.Context, t *testing.T, h *passkeyHome, n int) {
		t.Helper()
		_, err := h.db.Exec(ctx, `
			INSERT INTO passkey_challenges (id, project_id, challenge, challenge_type, expires_at_ms, created_at_ms)
			SELECT $1::text || '-' || n, $1::text, 'challenge', $4::text, $2::bigint - n, 1 FROM generate_series(1, $3::bigint) AS n`,
			identity.ProjectOf(ctx).ID, passkeyNow, n, store.ChallengeAnswer)
		require.NoError(t, err)
	}

	t.Run("run out and not", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		id, _ := h.beginsAdd(ctx, t, h.alice)
		ranOut(ctx, t, h, 2)
		swept, err := h.SweepChallenges(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, swept)
		assert.NotNil(t, h.challenge(ctx, t, id))
		assert.Equal(t, 1, h.challenges(ctx, t))
	})
	t.Run("more than one round", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		ranOut(ctx, t, h, sweptAtOnce+1)
		swept, err := h.SweepChallenges(ctx)
		require.NoError(t, err)
		assert.Equal(t, sweptAtOnce+1, swept)
		assert.Zero(t, h.challenges(ctx, t))
	})
	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		elsewhere := passkeyProject(storetest.Project(t, h.db))
		ranOut(elsewhere, t, h, 1)
		swept, err := h.SweepChallenges(ctx)
		require.NoError(t, err)
		assert.Zero(t, swept)
		assert.Equal(t, 1, h.challenges(elsewhere, t))
	})
	t.Run("nothing to do", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		swept, err := h.SweepChallenges(ctx)
		require.NoError(t, err)
		assert.Zero(t, swept)
	})
	t.Run("the database is away", func(t *testing.T) {
		t.Parallel()
		h, ctx := newPasskeyHome(t)
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		_, err := h.SweepChallenges(ctx)
		require.ErrorIs(t, err, context.Canceled)
	})
}
