package account

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestBeginPasskey(t *testing.T) {
	t.Parallel()

	t.Run("for somebody who is signed in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")

		options, challengeID, err := w.s.BeginPasskey(call, "")
		require.NoError(t, err)
		asks := passkeysAsksOf(t, options)
		assert.Equal(t, "alice@example.com", asks.Label)
		assert.Equal(t, "alice@example.com", asks.Shown, "an account without a person's name is shown by what it is known by")
		ch, err := w.challenges.Live(ctx, identity.ProjectOf(ctx).ID, challengeID, w.clock.Load())
		require.NoError(t, err)
		require.NotNil(t, ch)
		assert.Equal(t, alice, ch.UserID)
	})

	t.Run("a child with only a username, by a ticket", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		child, ticket := w.child(ctx, t, "alice")

		options, challengeID, err := w.s.BeginPasskey(ctx, ticket)
		require.NoError(t, err)
		asks := passkeysAsksOf(t, options)
		assert.Equal(t, "alice", asks.Label)
		assert.Equal(t, "Alice", asks.Shown)
		ch, err := w.challenges.Live(ctx, identity.ProjectOf(ctx).ID, challengeID, w.clock.Load())
		require.NoError(t, err)
		require.NotNil(t, ch)
		assert.Equal(t, child, ch.UserID)
	})

	for name, test := range map[string]struct {
		begin  func(ctx context.Context, t *testing.T, w *passkeysWorld) error
		code   connect.Code
		reason refusal.Reason
	}{
		"a ticket nobody made": {
			begin: func(ctx context.Context, t *testing.T, w *passkeysWorld) error {
				t.Helper()
				_, _, err := w.s.BeginPasskey(ctx, "a ticket")
				return err
			},
			code: connect.CodeUnauthenticated, reason: refusal.PasskeyTicketInvalid,
		},
		"a ticket beside a session": {
			begin: func(ctx context.Context, t *testing.T, w *passkeysWorld) error {
				t.Helper()
				call, _ := w.signsIn(ctx, t, "alice@example.com")
				_, ticket := w.child(ctx, t, "alice")
				_, _, err := w.s.BeginPasskey(call, ticket)
				return err
			},
			code: connect.CodeInvalidArgument, reason: refusal.PasskeyTicketInvalid,
		},
		"an account without a name": {
			begin: func(ctx context.Context, t *testing.T, w *passkeysWorld) error {
				t.Helper()
				userID := w.person(ctx, t, identity.User{IsAnonymous: true})
				_, _, err := w.s.BeginPasskey(w.session(ctx, t, userID), "")
				return err
			},
			code: connect.CodeFailedPrecondition, reason: refusal.PasskeyNotForCaller,
		},
		"an account that was switched off": {
			begin: func(ctx context.Context, t *testing.T, w *passkeysWorld) error {
				t.Helper()
				call, alice := w.signsIn(ctx, t, "alice@example.com")
				w.status(ctx, t, alice, identity.StatusDeactivated)
				_, _, err := w.s.BeginPasskey(call, "")
				return err
			},
			code: connect.CodeFailedPrecondition, reason: refusal.AccountStateUnsuited,
		},
	} {
		t.Run(name+" asks no device", func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasskeysWorld(t)
			requireProfileRefusal(t, test.begin(ctx, t, w), test.code, test.reason)
			assert.Zero(t, w.asked(ctx, t))
		})
	}
}

func TestCompletePasskey(t *testing.T) {
	t.Parallel()

	t.Run("signed in, it may approve", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		options, challengeID, err := w.s.BeginPasskey(call, "")
		require.NoError(t, err)
		phone := newPasskeysDevice()

		added, err := w.s.CompletePasskey(call, challengeID, phone.answers(t, options), "Alice's phone", "")
		require.NoError(t, err)
		assert.Nil(t, added.SignedIn, "whoever has a session gets no second one")
		assert.Equal(t, phone.credentialID, added.Passkey.CredentialID)
		assert.Equal(t, "Alice's phone", added.Passkey.DeviceName)
		assert.True(t, added.Passkey.ReauthenticationEligible)
		assert.Empty(t, added.Passkey.UnderTenantID)

		assert.Equal(t, []string{phone.credentialID}, w.passkeysOf(ctx, t, alice))
		assert.Zero(t, w.asked(ctx, t))
		assert.Len(t, w.teller.of(tellWayAdded, alice), 1)
		assert.Len(t, w.lines(ctx, t, auditPasskeyAdded), 1)
		logged := w.logs.FilterMessage("passkey_added").All()
		require.Len(t, logged, 1)
		assert.Equal(t, map[string]any{"user_id": alice, "by_ticket": false}, logged[0].ContextMap())
	})

	t.Run("with a ticket, it opens a session and may not approve", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		child, ticket := w.child(ctx, t, "alice")
		options, challengeID, err := w.s.BeginPasskey(ctx, ticket)
		require.NoError(t, err)
		tablet := newPasskeysDevice()

		added, err := w.s.CompletePasskey(ctx, challengeID, tablet.answers(t, options), "", ticket)
		require.NoError(t, err)
		assert.False(t, added.Passkey.ReauthenticationEligible)
		require.NotNil(t, added.SignedIn)
		assert.Equal(t, child, added.SignedIn.UserID)
		assert.NotEmpty(t, added.SignedIn.AccessToken)
		assert.NotEmpty(t, added.SignedIn.RefreshToken)

		assert.True(t, w.goesOn(passkeysCall(ctx, *added.SignedIn), t))
		proofs, err := w.s.d.Proved.Of(ctx, added.SignedIn.SID)
		require.NoError(t, err)
		require.Len(t, proofs, 1)
		assert.Equal(t, identity.WayPasskey, proofs[0].Way)
		assert.Equal(t, tablet.credentialID, proofs[0].CredentialID)
		assert.Equal(t, w.clock.Load(), proofs[0].ProvedAtMs)
		assert.Empty(t, w.teller.of(tellWayAdded, child))
	})

	t.Run("two devices with one ticket", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		child, ticket := w.child(ctx, t, "alice")
		var credentials, sessions []string
		for range 2 {
			device := newPasskeysDevice()
			options, challengeID, err := w.s.BeginPasskey(ctx, ticket)
			require.NoError(t, err)
			added, err := w.s.CompletePasskey(ctx, challengeID, device.answers(t, options), "", ticket)
			require.NoError(t, err)
			require.NotNil(t, added.SignedIn)
			credentials = append(credentials, device.credentialID)
			sessions = append(sessions, added.SignedIn.SID)
		}
		assert.ElementsMatch(t, credentials, w.passkeysOf(ctx, t, child))
		assert.NotEqual(t, sessions[0], sessions[1])
	})

	t.Run("twice with one answer", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		options, challengeID, err := w.s.BeginPasskey(call, "")
		require.NoError(t, err)
		phone := newPasskeysDevice()
		answer := phone.answers(t, options)
		_, err = w.s.CompletePasskey(call, challengeID, answer, "", "")
		require.NoError(t, err)

		_, err = w.s.CompletePasskey(call, challengeID, answer, "", "")
		requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyWrong)
		assert.Equal(t, []string{phone.credentialID}, w.passkeysOf(ctx, t, alice))
	})

	t.Run("two at once with one answer", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		options, challengeID, err := w.s.BeginPasskey(call, "")
		require.NoError(t, err)
		answer := newPasskeysDevice().answers(t, options)

		errs := profileAtOnce(2, func(int) error {
			_, err := w.s.CompletePasskey(call, challengeID, answer, "", "")
			return err
		})
		passkeysOneRefused(t, errs, connect.CodeUnauthenticated, refusal.PasskeyWrong)
		assert.Len(t, w.passkeysOf(ctx, t, alice), 1)
		assert.Len(t, w.teller.of(tellWayAdded, alice), 1)
	})

	t.Run("a passkey the project has", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		phone := newPasskeysDevice()
		w.add(call, t, phone)
		theirs, bob := w.signsIn(ctx, t, "bob@example.com")
		options, challengeID, err := w.s.BeginPasskey(theirs, "")
		require.NoError(t, err)

		_, err = w.s.CompletePasskey(theirs, challengeID, phone.answers(t, options), "", "")
		requireProfileRefusal(t, err, connect.CodeAlreadyExists, refusal.PasskeyExists)
		assert.Empty(t, w.passkeysOf(ctx, t, bob))
		assert.Empty(t, w.teller.of(tellWayAdded, bob))
	})

	t.Run("a challenge that was somebody else's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		options, challengeID, err := w.s.BeginPasskey(call, "")
		require.NoError(t, err)
		theirs, bob := w.signsIn(ctx, t, "bob@example.com")

		_, err = w.s.CompletePasskey(theirs, challengeID, newPasskeysDevice().answers(t, options), "", "")
		requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyWrong)
		assert.Empty(t, w.passkeysOf(ctx, t, bob))
	})

	t.Run("switched off between the two calls", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		options, challengeID, err := w.s.BeginPasskey(call, "")
		require.NoError(t, err)
		w.status(ctx, t, alice, identity.StatusDeactivated)

		_, err = w.s.CompletePasskey(call, challengeID, newPasskeysDevice().answers(t, options), "", "")
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited)
		assert.Empty(t, w.passkeysOf(ctx, t, alice))
	})

	t.Run("switched off while the answer was checked", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		child, ticket := w.child(ctx, t, "alice")
		options, challengeID, err := w.s.BeginPasskey(ctx, ticket)
		require.NoError(t, err)
		w.meanwhile = func() { w.status(ctx, t, child, identity.StatusDeactivated) }

		_, err = w.s.CompletePasskey(ctx, challengeID, newPasskeysDevice().answers(t, options), "", ticket)
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited)
		assert.Empty(t, w.passkeysOf(ctx, t, child))
		open, err := storetest.LiveSessions(ctx, w.db, child)
		require.NoError(t, err)
		assert.Empty(t, open)
	})

	t.Run("without a challenge or an answer", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		_, err := w.s.CompletePasskey(call, "", "{}", "", "")
		requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.PasskeyRequestInvalid)
		_, err = w.s.CompletePasskey(call, "a challenge", "", "", "")
		requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.PasskeyRequestInvalid)
	})
}

// passkeysOneRefused checks that of two calls at once one went through and the other was refused for this reason.
func passkeysOneRefused(t *testing.T, errs []error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	refused := slices.DeleteFunc(slices.Clone(errs), func(err error) bool { return err == nil })
	require.Len(t, refused, 1)
	requireProfileRefusal(t, refused[0], code, reason)
}

func TestCompletePasskeyUnderACompany(t *testing.T) {
	t.Parallel()

	t.Run("only the company's ways open the account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		call, alice := w.signsIn(ctx, t, "alice@acme.example")
		phone := newPasskeysDevice()

		assert.Equal(t, acme, w.add(call, t, phone).UnderTenantID)
		assert.Equal(t, map[string]string{phone.credentialID: acme}, w.marks(ctx, t, alice))
	})

	t.Run("the account has a way of the person's own", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		w.company(ctx, t, "Acme", "acme.example")
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		w.gives(ctx, t, alice, profileEmail("alice@acme.example"))

		assert.Empty(t, w.add(call, t, newPasskeysDevice()).UnderTenantID)
		assert.Empty(t, w.marks(ctx, t, alice))
	})
}

func TestForPasskey(t *testing.T) {
	t.Parallel()

	t.Run("by a session", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		u, carried, byTicket, err := w.s.forPasskey(call, "")
		require.NoError(t, err)
		assert.Empty(t, carried)
		assert.Equal(t, alice, u.ID)
		assert.Equal(t, "alice@example.com", u.Email)
		assert.False(t, byTicket)
	})

	t.Run("by a ticket", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		child, ticket := w.child(ctx, t, "alice")
		u, carried, byTicket, err := w.s.forPasskey(ctx, ticket)
		require.NoError(t, err)
		assert.JSONEq(t, `"`+child+`"`, string(carried))
		assert.Equal(t, child, u.ID)
		assert.Equal(t, "alice", u.Username)
		assert.True(t, byTicket)
	})

	t.Run("by both", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		_, ticket := w.child(ctx, t, "alice")
		_, _, _, err := w.s.forPasskey(call, ticket)
		requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.PasskeyTicketInvalid)
	})

	for name, ticketOf := range map[string]func(ctx context.Context, t *testing.T, w *passkeysWorld) string{
		"a ticket for something else": func(ctx context.Context, t *testing.T, w *passkeysWorld) string {
			t.Helper()
			child, _ := w.child(ctx, t, "alice")
			return w.ticket(ctx, t, "something_else", child)
		},
		"a ticket that ran out": func(ctx context.Context, t *testing.T, w *passkeysWorld) string {
			t.Helper()
			_, ticket := w.child(ctx, t, "alice")
			w.passes(60 * passkeysMinute)
			return ticket
		},
		"a ticket that was taken back": func(ctx context.Context, t *testing.T, w *passkeysWorld) string {
			t.Helper()
			child, ticket := w.child(ctx, t, "alice")
			w.family.takesBack(child)
			return ticket
		},
		"a ticket for an account that is gone": func(ctx context.Context, t *testing.T, w *passkeysWorld) string {
			t.Helper()
			return w.ticket(ctx, t, ticketEnrolment, identity.NewID())
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasskeysWorld(t)
			_, _, _, err := w.s.forPasskey(ctx, ticketOf(ctx, t, w))
			requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyTicketInvalid)
		})
	}

	t.Run("a ticket for an account that was switched off", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		child, ticket := w.child(ctx, t, "alice")
		w.status(ctx, t, child, identity.StatusDeactivated)
		_, _, _, err := w.s.forPasskey(ctx, ticket)
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited)
	})
}

func TestMayPasskey(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		u      identity.User
		reason refusal.Reason // Empty where it may have one.
	}{
		"active":                       {u: identity.User{Status: identity.StatusActive}},
		"about to be deleted":          {u: identity.User{Status: identity.StatusPendingDeletion}},
		"without a name":               {u: identity.User{Status: identity.StatusActive, IsAnonymous: true}, reason: refusal.PasskeyNotForCaller},
		"of a machine":                 {u: identity.User{Status: identity.StatusActive, Kind: identity.UserKindNonHuman}, reason: refusal.PasskeyNotForCaller},
		"switched off":                 {u: identity.User{Status: identity.StatusDeactivated}, reason: refusal.AccountStateUnsuited},
		"suspended":                    {u: identity.User{Status: "suspended"}, reason: refusal.AccountStateUnsuited},
		"invited and not yet there":    {u: identity.User{Status: identity.StatusInvited}, reason: refusal.AccountStateUnsuited},
		"waiting for a parent's word":  {u: identity.User{Status: identity.StatusPendingParentalConsent}, reason: refusal.AccountStateUnsuited},
		"in a state nobody knows here": {u: identity.User{Status: "elsewhere"}, reason: refusal.AccountStateUnsuited},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := mayPasskey(test.u)
			if test.reason == "" {
				require.NoError(t, err)
				return
			}
			requireProfileRefusal(t, err, connect.CodeFailedPrecondition, test.reason)
		})
	}
}

// keeps adds a passkey as whoever checked it does: in a transaction that holds the account.
func (w *passkeysWorld) keeps(ctx context.Context, p identity.PasskeyCredRecord) (added bool, err error) {
	err = w.db.InTx(ctx, func(ctx context.Context) (err error) {
		if _, err = w.s.Lock(ctx, p.UserID); err == nil {
			added, err = w.s.AddPasskey(ctx, p)
		}
		return err
	})
	return added, err
}

func TestAddPasskey(t *testing.T) {
	t.Parallel()

	t.Run("kept as it came, and its holder is told", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		p := identity.PasskeyCredRecord{
			NodeID: identity.NewID(), CredentialID: "a credential", UserID: alice, PublicKey: "its key",
			ReauthenticationEligible: true, SignCount: 7, DeviceName: "a phone", AAGUID: "a model",
			Transports: "internal,hybrid", BackupEligible: true, BackupState: true, CreatedAt: 11, LastUsedAt: 12,
		}

		added, err := w.keeps(call, p)
		require.NoError(t, err)
		assert.True(t, added)
		kept, err := w.s.Passkey(ctx, "a credential")
		require.NoError(t, err)
		require.NotNil(t, kept)
		assert.Equal(t, p, *kept)
		assert.Equal(t, []identity.Told{{
			ProjectID: identity.ProjectOf(ctx).ID, EventID: p.NodeID, UserID: alice, Fields: map[string]string{"what": "passkey"},
		}}, w.teller.of(tellWayAdded, alice))
		lines := w.lines(ctx, t, auditPasskeyAdded)
		require.Len(t, lines, 1)
		assert.Equal(t, alice, lines[0].Target)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"credential_id":"a credential"}`, string(lines[0].Details))
	})

	t.Run("the project has it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		w.company(ctx, t, "Acme", "acme.example")
		_, bob := w.signsIn(ctx, t, "bob@example.com")
		_, alice := w.signsIn(ctx, t, "alice@acme.example")
		added, err := w.keeps(ctx, passkeysRecord(bob, "a credential", 1))
		require.NoError(t, err)
		require.True(t, added)

		added, err = w.keeps(ctx, passkeysRecord(alice, "a credential", 1))
		require.NoError(t, err)
		assert.False(t, added)
		assert.Equal(t, []string{"a credential"}, w.passkeysOf(ctx, t, bob))
		assert.Empty(t, w.passkeysOf(ctx, t, alice))
		assert.Empty(t, w.marks(ctx, t, alice))
		assert.Empty(t, w.teller.of(tellWayAdded, alice))
		assert.Len(t, w.lines(ctx, t, auditPasskeyAdded), 1)
	})

	t.Run("marked where only a company's ways open the account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		_, alice := w.signsIn(ctx, t, "alice@acme.example")
		for _, credential := range []string{"one", "two"} {
			added, err := w.keeps(ctx, passkeysRecord(alice, credential, 1))
			require.NoError(t, err)
			require.True(t, added)
		}
		assert.Equal(t, map[string]string{"one": acme, "two": acme}, w.marks(ctx, t, alice),
			"the first one is no way of the person's own that the second could be added from")
	})

	t.Run("nobody is told of the first one of a new account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		child, _ := w.child(ctx, t, "alice")
		added, err := w.keeps(ctx, passkeysRecord(child, "a credential", 1))
		require.NoError(t, err)
		require.True(t, added)
		assert.Empty(t, w.teller.of(tellWayAdded, child))
		assert.Empty(t, w.marks(ctx, t, child))
		assert.Len(t, w.lines(ctx, t, auditPasskeyAdded), 1)
	})

	t.Run("one that cannot be written leaves nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		w.company(ctx, t, "Acme", "acme.example")
		_, alice := w.signsIn(ctx, t, "alice@acme.example")
		p := passkeysRecord(alice, "a credential", 1)
		p.PublicKey = "\x00" // No text the database keeps.

		_, err := w.keeps(ctx, p)
		authenticatorFault(t, err)
		assert.Empty(t, w.passkeysOf(ctx, t, alice))
		assert.Empty(t, w.marks(ctx, t, alice))
		assert.Empty(t, w.teller.of(tellWayAdded, alice))
	})
}

func TestPasskey(t *testing.T) {
	t.Parallel()
	w, ctx := newPasskeysWorld(t)
	call, alice := w.signsIn(ctx, t, "alice@example.com")
	phone := newPasskeysDevice()
	w.add(call, t, phone)

	found, err := w.s.Passkey(ctx, phone.credentialID)
	require.NoError(t, err)
	require.NotNil(t, found)
	assert.Equal(t, alice, found.UserID)

	unknown, err := w.s.Passkey(ctx, "nobody's")
	require.NoError(t, err)
	assert.Nil(t, unknown)

	elsewhere, err := w.s.Passkey(storetest.Project(t, w.db), phone.credentialID)
	require.NoError(t, err)
	assert.Nil(t, elsewhere, "it is a passkey of another project")
}

func TestPasskeysOf(t *testing.T) {
	t.Parallel()
	w, ctx := newPasskeysWorld(t)
	call, alice := w.signsIn(ctx, t, "alice@example.com")
	theirs, bob := w.signsIn(ctx, t, "bob@example.com")
	assert.Empty(t, w.passkeysOf(ctx, t, alice))

	phone, laptop, bobs := newPasskeysDevice(), newPasskeysDevice(), newPasskeysDevice()
	w.add(call, t, phone)
	w.passes(passkeysMinute)
	w.add(theirs, t, bobs)
	w.passes(passkeysMinute)
	w.add(call, t, laptop)

	assert.Equal(t, []string{laptop.credentialID, phone.credentialID}, w.passkeysOf(ctx, t, alice), "the newest first")
	assert.Equal(t, []string{bobs.credentialID}, w.passkeysOf(ctx, t, bob))
	assert.Empty(t, w.passkeysOf(storetest.Project(t, w.db), t, alice))
}

func TestPasskeyUsed(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		had, says int64
		want      bool
	}{
		"a higher count":                       {had: 4, says: 5, want: true},
		"the same count":                       {had: 4, says: 4},
		"a lower count":                        {had: 4, says: 3},
		"none after some":                      {had: 4, says: 0},
		"the first count":                      {had: 0, says: 1, want: true},
		"both none, as some devices count not": {had: 0, says: 0, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasskeysWorld(t)
			_, alice := w.signsIn(ctx, t, "alice@example.com")
			p := passkeysRecord(alice, "a credential", 1)
			p.SignCount, p.BackupEligible = test.had, true
			added, err := w.keeps(ctx, p)
			require.NoError(t, err)
			require.True(t, added)

			used, err := w.s.PasskeyUsed(ctx, "a credential", test.says, true)
			require.NoError(t, err)
			assert.Equal(t, test.want, used)
			if test.want {
				p.SignCount, p.BackupState, p.LastUsedAt = test.says, true, w.clock.Load()
			}
			kept, err := w.s.Passkey(ctx, "a credential")
			require.NoError(t, err)
			require.NotNil(t, kept)
			assert.Equal(t, p, *kept)
		})
	}

	t.Run("two at once with one count", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		_, alice := w.signsIn(ctx, t, "alice@example.com")
		added, err := w.keeps(ctx, passkeysRecord(alice, "a credential", 1))
		require.NoError(t, err)
		require.True(t, added)

		errCopy := errors.New("the count did not go on")
		errs := profileAtOnce(2, func(int) error {
			used, err := w.s.PasskeyUsed(ctx, "a credential", 1, false)
			if err == nil && !used {
				return errCopy
			}
			return err
		})
		assert.ElementsMatch(t, []error{nil, errCopy}, errs)
	})
}

func TestHasPasskey(t *testing.T) {
	t.Parallel()
	w, ctx := newPasskeysWorld(t)
	_, alice := w.signsIn(ctx, t, "alice@example.com")

	for _, step := range []struct {
		adds string
		may  bool
		want bool
		why  string
	}{
		{why: "none"},
		{adds: "one that may not", why: "only one that may not"},
		{adds: "one that may", may: true, want: true, why: "one that may beside it"},
	} {
		if step.adds != "" {
			p := passkeysRecord(alice, step.adds, 1)
			p.ReauthenticationEligible = step.may
			added, err := w.keeps(ctx, p)
			require.NoError(t, err)
			require.True(t, added)
		}
		has, err := w.s.HasPasskey(ctx, alice)
		require.NoError(t, err)
		assert.Equal(t, step.want, has, step.why)
	}
}

func TestPasskeys(t *testing.T) {
	t.Parallel()
	w, ctx := newPasskeysWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")
	call, alice := w.signsIn(ctx, t, "alice@acme.example")
	none, err := w.s.Passkeys(call)
	require.NoError(t, err)
	assert.Empty(t, none)

	phone, laptop := newPasskeysDevice(), newPasskeysDevice()
	w.add(call, t, phone)
	w.gives(ctx, t, alice, profileEmail("alice@example.com"))
	w.passes(passkeysMinute)
	w.add(call, t, laptop)
	assert.Equal(t, []passkeysUnder{{laptop.credentialID, ""}, {phone.credentialID, acme}}, w.listed(call, t))

	require.NoError(t, w.s.DeletePasskey(call, phone.credentialID))
	w.passes(passkeysMinute)
	w.add(call, t, phone)
	assert.Equal(t, []passkeysUnder{{phone.credentialID, ""}, {laptop.credentialID, ""}}, w.listed(call, t),
		"added again from an account with a way of their own, it is theirs")
}

// passkeysUnder is a passkey as it is listed, and the company it counts as a way of.
type passkeysUnder struct{ credentialID, tenantID string }

func (w *passkeysWorld) listed(call context.Context, t *testing.T) []passkeysUnder {
	t.Helper()
	have, err := w.s.Passkeys(call)
	require.NoError(t, err)
	listed := make([]passkeysUnder, len(have))
	for i, p := range have {
		listed[i] = passkeysUnder{credentialID: p.CredentialID, tenantID: p.UnderTenantID}
	}
	return listed
}

func TestDeletePasskey(t *testing.T) {
	t.Parallel()

	t.Run("gone, and what only it opened is over", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		phone := newPasskeysDevice()
		p := w.add(call, t, phone)
		byPassword := w.session(ctx, t, alice, identity.SessionProof{Way: identity.WayPassword, ProvedAtMs: w.clock.Load()})
		byBoth := w.session(ctx, t, alice,
			identity.SessionProof{CredentialID: phone.credentialID, Way: identity.WayPasskey, ProvedAtMs: w.clock.Load()},
			identity.SessionProof{Way: identity.WayPassword, ProvedAtMs: w.clock.Load()})
		byPasskey := w.signsInWith(ctx, t, phone)

		require.NoError(t, w.s.DeletePasskey(call, phone.credentialID))
		assert.Empty(t, w.passkeysOf(ctx, t, alice))
		assert.False(t, w.goesOn(byPasskey, t))
		assert.True(t, w.goesOn(byPassword, t))
		assert.True(t, w.goesOn(byBoth, t))
		assert.True(t, w.goesOn(call, t))
		ended, err := w.opened.Get(ctx, identity.CallerOf(byPasskey).SID)
		require.NoError(t, err)
		require.NotNil(t, ended)
		assert.Equal(t, whyWaysChanged, ended.EndedWhy)

		assert.Equal(t, []string{"alice@example.com"}, w.ended.read(&w.ended.proofs))
		assert.Equal(t, []identity.Told{{
			ProjectID: identity.ProjectOf(ctx).ID, EventID: p.NodeID, UserID: alice, Fields: map[string]string{"what": "passkey"},
		}}, w.teller.of(tellWayRemoved, alice))
		lines := w.lines(ctx, t, auditPasskeyRemoved)
		require.Len(t, lines, 1)
		assert.Equal(t, alice, lines[0].Target)
		assert.JSONEq(t, `{"credential_id":"`+phone.credentialID+`"}`, string(lines[0].Details))
		assert.Equal(t, 1, w.logs.FilterMessage("passkey_removed").Len())
	})

	t.Run("the last way in stays, and one of two may go", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		child, _ := w.child(ctx, t, "alice")
		tablet, phone := newPasskeysDevice(), newPasskeysDevice()
		added, err := w.keeps(ctx, passkeysRecord(child, tablet.credentialID, 1))
		require.NoError(t, err)
		require.True(t, added)
		call := w.signsInWith(ctx, t, tablet)

		requireProfileRefusal(t, w.s.DeletePasskey(call, tablet.credentialID), connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
		assert.Equal(t, []string{tablet.credentialID}, w.passkeysOf(ctx, t, child))
		assert.True(t, w.goesOn(call, t))
		assert.Empty(t, w.teller.of(tellWayRemoved, child))

		w.passes(passkeysMinute)
		w.add(call, t, phone)
		require.NoError(t, w.s.DeletePasskey(call, tablet.credentialID))
		assert.Equal(t, []string{phone.credentialID}, w.passkeysOf(ctx, t, child))
	})

	t.Run("in a child's account, by the child", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		child, _ := w.child(ctx, t, "alice")
		w.family.cares(child)
		tablet, phone := newPasskeysDevice(), newPasskeysDevice()
		for _, device := range []*passkeysDevice{tablet, phone} {
			added, err := w.keeps(ctx, passkeysRecord(child, device.credentialID, 1))
			require.NoError(t, err)
			require.True(t, added)
		}

		require.NoError(t, w.s.DeletePasskey(w.signsInWith(ctx, t, tablet), phone.credentialID))
		assert.Equal(t, []string{tablet.credentialID}, w.passkeysOf(ctx, t, child))
	})

	t.Run("somebody else's reads as one that never was", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		theirs, bob := w.signsIn(ctx, t, "bob@example.com")
		bobs := newPasskeysDevice()
		w.add(theirs, t, bobs)

		others, unknown := w.s.DeletePasskey(call, bobs.credentialID), w.s.DeletePasskey(call, "nobody's")
		requireProfileRefusal(t, others, connect.CodeNotFound, refusal.PasskeyUnknown)
		assert.Equal(t, unknown, others)
		assert.Equal(t, []string{bobs.credentialID}, w.passkeysOf(ctx, t, bob))
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		phone := newPasskeysDevice()
		w.add(call, t, phone)
		require.NoError(t, w.s.DeletePasskey(call, phone.credentialID))
		requireProfileRefusal(t, w.s.DeletePasskey(call, phone.credentialID), connect.CodeNotFound, refusal.PasskeyUnknown)
		assert.Len(t, w.teller.of(tellWayRemoved, alice), 1)
	})

	t.Run("two at once leave one way", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		child, _ := w.child(ctx, t, "alice")
		devices := []*passkeysDevice{newPasskeysDevice(), newPasskeysDevice()}
		calls := make([]context.Context, len(devices))
		for i, device := range devices {
			added, err := w.keeps(ctx, passkeysRecord(child, device.credentialID, 1))
			require.NoError(t, err)
			require.True(t, added)
			calls[i] = w.signsInWith(ctx, t, device)
		}

		errs := profileAtOnce(2, func(n int) error { return w.s.DeletePasskey(calls[n], devices[n].credentialID) })
		passkeysOneRefused(t, errs, connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
		assert.Len(t, w.passkeysOf(ctx, t, child), 1)
	})

	t.Run("what is no id", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		for _, id := range []string{"", strings.Repeat("a", credentialIDMost+1)} {
			requireProfileRefusal(t, w.s.DeletePasskey(call, id), connect.CodeInvalidArgument, refusal.PasskeyRequestInvalid)
		}
	})
}

func TestBeginApproving(t *testing.T) {
	t.Parallel()

	t.Run("asked for the one passkey", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		phone := newPasskeysDevice()
		w.add(call, t, phone)
		w.add(call, t, newPasskeysDevice())

		options, challengeID, err := w.s.BeginApproving(call, phone.credentialID)
		require.NoError(t, err)
		assert.Equal(t, phone.credentialID, passkeysAsksOf(t, options).Only)
		ch, err := w.challenges.Live(ctx, identity.ProjectOf(ctx).ID, challengeID, w.clock.Load())
		require.NoError(t, err)
		require.NotNil(t, ch)
		assert.Equal(t, alice, ch.UserID)
		assert.Equal(t, store.ChallengeAnswer, ch.Type)
	})

	t.Run("somebody else's, and one that never was", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		theirs, _ := w.signsIn(ctx, t, "bob@example.com")
		bobs := newPasskeysDevice()
		w.add(theirs, t, bobs)

		for _, id := range []string{bobs.credentialID, "nobody's"} {
			_, _, err := w.s.BeginApproving(call, id)
			requireProfileRefusal(t, err, connect.CodePermissionDenied, refusal.PasskeyUnknown)
		}
		assert.Zero(t, w.asked(ctx, t))
	})

	t.Run("what is no id", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		for _, id := range []string{"", strings.Repeat("a", credentialIDMost+1)} {
			_, _, err := w.s.BeginApproving(call, id)
			requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.PasskeyRequestInvalid)
		}
	})

	t.Run("nothing but a passkey was proved", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		phone := newPasskeysDevice()
		w.add(call, t, phone)

		_, _, err := w.s.BeginApproving(w.signsInWith(ctx, t, phone), phone.credentialID)
		requireProfileRefusal(t, err, connect.CodePermissionDenied, refusal.PasskeyNeedsAnotherProof)
		assert.Zero(t, w.asked(ctx, t))
	})
}

// withoutApproving adds a passkey to the caller's account that may approve nothing yet, and begins to let it.
func (w *passkeysWorld) withoutApproving(call context.Context, t *testing.T, d *passkeysDevice) (options, challengeID string) {
	t.Helper()
	added, err := w.keeps(call, passkeysRecord(identity.CallerOf(call).UserID, d.credentialID, w.clock.Load()))
	require.NoError(t, err)
	require.True(t, added)
	options, challengeID, err = w.s.BeginApproving(call, d.credentialID)
	require.NoError(t, err)
	return options, challengeID
}

func (w *passkeysWorld) approves(ctx context.Context, t *testing.T, d *passkeysDevice) bool {
	t.Helper()
	p, err := w.s.Passkey(ctx, d.credentialID)
	require.NoError(t, err)
	require.NotNil(t, p)
	return p.ReauthenticationEligible
}

func TestCompleteApproving(t *testing.T) {
	t.Parallel()

	t.Run("it may approve, and signs in as before", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, alice := w.signsIn(ctx, t, "alice@example.com")
		phone := newPasskeysDevice()
		options, challengeID := w.withoutApproving(call, t, phone)
		before := w.signsInWith(ctx, t, phone)
		told := len(w.teller.of(tellWayAdded, alice))

		p, err := w.s.CompleteApproving(call, phone.credentialID, challengeID, phone.answers(t, options))
		require.NoError(t, err)
		assert.Equal(t, phone.credentialID, p.CredentialID)
		assert.True(t, p.ReauthenticationEligible)
		assert.True(t, w.approves(ctx, t, phone))
		assert.True(t, w.goesOn(call, t))
		assert.True(t, w.goesOn(before, t))
		assert.True(t, w.goesOn(w.signsInWith(ctx, t, phone), t))
		assert.Len(t, w.teller.of(tellWayAdded, alice), told, "it is no new way in")
		lines := w.lines(ctx, t, auditPasskeyApproves)
		require.Len(t, lines, 1)
		assert.Equal(t, alice, lines[0].Target)
		assert.JSONEq(t, `{"credential_id":"`+phone.credentialID+`"}`, string(lines[0].Details))
		assert.Equal(t, 1, w.logs.FilterMessage("passkey_approves").Len())
	})

	t.Run("another passkey answered", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		phone, laptop := newPasskeysDevice(), newPasskeysDevice()
		w.add(call, t, laptop)
		options, challengeID := w.withoutApproving(call, t, phone)

		_, err := w.s.CompleteApproving(call, phone.credentialID, challengeID, laptop.answers(t, options))
		requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyWrong)
		assert.False(t, w.approves(ctx, t, phone))
	})

	t.Run("without a check of who holds it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		key := newPasskeysDevice()
		key.checksHolder = false
		options, challengeID := w.withoutApproving(call, t, key)

		_, err := w.s.CompleteApproving(call, key.credentialID, challengeID, key.answers(t, options))
		requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyWrong)
		assert.False(t, w.approves(ctx, t, key))
	})

	t.Run("removed while the answer was checked", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		phone := newPasskeysDevice()
		options, challengeID := w.withoutApproving(call, t, phone)
		w.meanwhile = func() { assert.NoError(t, w.s.DeletePasskey(call, phone.credentialID)) }

		_, err := w.s.CompleteApproving(call, phone.credentialID, challengeID, phone.answers(t, options))
		requireProfileRefusal(t, err, connect.CodePermissionDenied, refusal.PasskeyUnknown)
		assert.Empty(t, w.lines(ctx, t, auditPasskeyApproves))
	})

	t.Run("twice with one answer", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeysWorld(t)
		call, _ := w.signsIn(ctx, t, "alice@example.com")
		phone := newPasskeysDevice()
		options, challengeID := w.withoutApproving(call, t, phone)
		answer := phone.answers(t, options)
		_, err := w.s.CompleteApproving(call, phone.credentialID, challengeID, answer)
		require.NoError(t, err)

		_, err = w.s.CompleteApproving(call, phone.credentialID, challengeID, answer)
		requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyWrong)
		assert.Len(t, w.lines(ctx, t, auditPasskeyApproves), 1)
	})
}

func TestVouched(t *testing.T) {
	t.Parallel()
	const password, code, passkey, earlier = identity.WayPassword, identity.WayEmailCode, identity.WayPasskey, identity.WayEarlier

	for name, test := range map[string]struct {
		address string
		proved  map[string]int64 // By which way, and how many minutes ago.
		vouched bool
	}{
		"a code just now":                       {proved: map[string]int64{code: 0}, vouched: true},
		"a code as long ago as still counts":    {proved: map[string]int64{code: 15}, vouched: true},
		"a code long ago":                       {proved: map[string]int64{code: 16}},
		"only a passkey":                        {proved: map[string]int64{passkey: 0}},
		"a passkey and a password":              {proved: map[string]int64{passkey: 0, password: 1}, vouched: true},
		"a passkey now and a password long ago": {proved: map[string]int64{passkey: 0, password: 16}},
		"only a company's way":                  {address: "alice@acme.example", proved: map[string]int64{code: 0}},
		"from before ways were kept":            {proved: map[string]int64{earlier: 0}},
		"nothing":                               {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasskeysWorld(t)
			w.company(ctx, t, "Acme", "acme.example")
			// Only the person's own account has a password: for one of Acme's it would be a way of their own.
			u, address := identity.User{PasswordHash: "a digest"}, "alice@example.com"
			if test.address != "" {
				u, address = identity.User{}, test.address
			}
			alice := w.person(ctx, t, u)
			addressID := w.gives(ctx, t, alice, profileEmail(address))
			added, err := w.keeps(ctx, passkeysRecord(alice, "a credential", 1))
			require.NoError(t, err)
			require.True(t, added)

			var proved []identity.SessionProof
			for way, minutes := range test.proved {
				proof := identity.SessionProof{Way: way, ProvedAtMs: w.clock.Load() - minutes*passkeysMinute}
				switch way {
				case code:
					proof.IdentifierID = addressID
				case passkey:
					proof.CredentialID = "a credential"
				}
				proved = append(proved, proof)
			}

			err = w.s.vouched(w.session(ctx, t, alice, proved...))
			if test.vouched {
				require.NoError(t, err)
				return
			}
			requireProfileRefusal(t, err, connect.CodePermissionDenied, refusal.PasskeyNeedsAnotherProof)
		})
	}
}
