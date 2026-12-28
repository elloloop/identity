package account

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/pquerna/otp"
	apptotp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/secretcrypto"
	"github.com/elloloop/identity/pkg/totp"
)

// issued adds an account with a username and a password that somebody else chose for it, so it must be changed.
func (w *passwordsWorld) issued(ctx context.Context, t *testing.T, username string) identity.User {
	t.Helper()
	userID := w.person(ctx, t, "", identity.Identifier{Kind: identity.KindUsername, Value: username})
	require.NoError(t, w.d.Users.SetPassword(ctx, userID, passwordsHashed(t, passwordsFirst), true, 1))
	return w.user(ctx, t, userID)
}

// passwordsProved is what somebody proved who typed their password a moment ago.
func passwordsProved() []identity.SessionProof {
	return []identity.SessionProof{{Way: identity.WayPassword, ProvedAtMs: passwordsStart - 1000}}
}

// ticketFor returns the ticket somebody gets who signs in with a password that must be changed.
func (w *passwordsWorld) ticketFor(ctx context.Context, t *testing.T, u identity.User, secondStep bool) string {
	t.Helper()
	ticket, err := w.ChangeTicket(ctx, &u, passwordsProved(), secondStep)
	require.NoError(t, err)
	return ticket
}

// twoSteps gives an account an authenticator and two recovery codes, and has it ask for them.
func (w *passwordsWorld) twoSteps(ctx context.Context, t *testing.T, userID string) (secret string, codes []string) {
	t.Helper()
	secret, err := totp.GenerateSecret()
	require.NoError(t, err)
	sealed, err := secretcrypto.Encrypt(secret, []byte(passwordsKey))
	require.NoError(t, err)
	id := identity.NewID()
	require.NoError(t, w.d.Authenticators.Begin(ctx, store.TotpSecret{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, SecretEncrypted: sealed, CreatedAtMs: 1,
	}))
	finished, err := w.d.Authenticators.Finish(ctx, userID, id, 1)
	require.NoError(t, err)
	require.True(t, finished)

	codes = totp.GenerateRecoveryCodes(2)
	digests := make([]string, len(codes))
	for i, code := range codes {
		digests[i] = totp.HashRecoveryCode(code, []byte(passwordsPepper))
	}
	require.NoError(t, w.d.RecoveryCodes.Replace(ctx, userID, digests, 1))
	require.NoError(t, w.d.Users.SetTwoSteps(ctx, userID, true, 1))
	return secret, codes
}

// codesLeft says how many recovery codes of an account still work.
func (w *passwordsWorld) codesLeft(ctx context.Context, t *testing.T, userID string) int {
	t.Helper()
	left, err := w.d.RecoveryCodes.Left(ctx, userID)
	require.NoError(t, err)
	return left
}

// code is what an app with this secret shows now.
func (w *passwordsWorld) code(t *testing.T, secret string) string {
	t.Helper()
	code, err := apptotp.GenerateCodeCustom(secret, time.UnixMilli(w.now()), apptotp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	return code
}

// wrongCode is six digits that an app with this secret does not show now.
func (w *passwordsWorld) wrongCode(t *testing.T, secret string) string {
	t.Helper()
	for _, code := range []string{"000000", "111111", "222222", "333333"} {
		if _, right := totp.StepOf(secret, code, time.UnixMilli(w.now())); !right {
			return code
		}
	}
	t.Fatal("each of four codes is right, and only three can be")
	return ""
}

func TestChangePassword(t *testing.T) {
	t.Parallel()

	t.Run("every session is out, and the new one signs in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		w.open[alice] = 2 // The caller's own is one of them.
		require.NoError(t, w.ChangePassword(w.mine(ctx, alice), passwordsFirst, passwordsNext))

		assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
		assert.False(t, w.opensWith(ctx, t, alice, passwordsFirst))
		assert.Equal(t, []passwordsEnded{{
			projectID: identity.ProjectOf(ctx).ID, userID: alice,
			end: identity.End{Why: whyPasswordChanged, By: alice}, sessions: 2,
		}}, w.ended)
		assert.Empty(t, w.opened)
		assert.Equal(t, []string{"alice@example.com"}, w.voided, "what the old one proved and nobody used is worth nothing")
		assert.Len(t, w.mails(tellWayAdded), 1)
		lines := w.audited(auditPasswordChanged, alice)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"sessions_revoked":2}`, string(lines[0].Details))
		assert.Equal(t, alice, lines[0].Actor)
		assert.True(t, lines[0].Success)
	})
	t.Run("the present one is wrong, and that counts", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		err := w.ChangePassword(w.mine(ctx, alice), passwordsWrong, passwordsNext)
		passwordsRefused(t, err, connect.CodePermissionDenied, refusal.PasswordWrong)
		assert.Equal(t, 1, w.user(ctx, t, alice).FailedLoginCount)
		assert.True(t, w.opensWith(ctx, t, alice, passwordsFirst))
		assert.Empty(t, w.ended)
	})
	t.Run("the account is locked", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		w.lock(ctx, t, alice)
		err := w.ChangePassword(w.mine(ctx, alice), passwordsFirst, passwordsNext)
		passwordsRefused(t, err, connect.CodePermissionDenied, refusal.PasswordWrong)
		assert.Empty(t, w.ended)
	})
	t.Run("none is set", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, "", passwordsAddress("alice@example.com"))
		err := w.ChangePassword(w.mine(ctx, alice), passwordsFirst, passwordsNext)
		passwordsRefused(t, err, connect.CodeFailedPrecondition, refusal.PasswordUnset)
		assert.Empty(t, w.user(ctx, t, alice).PasswordHash)
	})
	t.Run("what the request alone shows is said before the present one is looked at", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		mine := w.mine(ctx, alice)
		passwordsRefused(t, w.ChangePassword(mine, "", passwordsNext), connect.CodeInvalidArgument, refusal.PasswordMissing)
		passwordsRefused(t, w.ChangePassword(mine, passwordsWrong, ""), connect.CodeInvalidArgument, refusal.PasswordMissing)
		passwordsRefused(t, w.ChangePassword(mine, passwordsWrong, "weak"), connect.CodeInvalidArgument, refusal.PasswordTooWeak)
		assert.Zero(t, w.user(ctx, t, alice).FailedLoginCount)
	})
	t.Run("two at the same moment change it once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		wanted := []string{passwordsNext, "Green Lantern 90!"}
		told := passwordsAtOnce(2, func(caller int) error {
			return w.ChangePassword(w.mine(ctx, alice), passwordsFirst, wanted[caller])
		})
		won := 0
		if told[0] != nil {
			won = 1
		}
		require.NoError(t, told[won])
		passwordsRefused(t, told[1-won], connect.CodePermissionDenied, refusal.PasswordWrong)
		assert.True(t, w.opensWith(ctx, t, alice, wanted[won]))
		assert.Len(t, w.audited(auditPasswordChanged, alice), 1)
	})
	t.Run("of an account a company holds", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		acme := w.company(ctx, t, "acme.example", int32(len(passwordsNext)))
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@acme.example"))
		w.markFor(ctx, t, alice, acme)

		short := passwordsNext[1:]
		err := w.ChangePassword(w.mine(ctx, alice), passwordsFirst, short)
		passwordsRefused(t, err, connect.CodeInvalidArgument, refusal.PasswordTooWeak)
		require.NoError(t, w.ChangePassword(w.mine(ctx, alice), passwordsFirst, passwordsNext))
		assert.Equal(t, acme, w.marked(ctx, t, alice), "the new one is no way of the person's own either")
	})
	t.Run("where something fails it stays as it was", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.down["ending"] = true
		alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
		require.ErrorIs(t, w.ChangePassword(w.mine(ctx, alice), passwordsFirst, passwordsNext), errPasswordsDown)
		assert.True(t, w.opensWith(ctx, t, alice, passwordsFirst))
		assert.Empty(t, w.mails(tellWayAdded))
	})
}

func TestMainName(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	alice := w.person(ctx, t, "", passwordsAddress("alice@example.com"), identity.Identifier{Kind: identity.KindUsername, Value: "alice"})
	n, err := w.mainName(ctx, alice)
	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", n.Value)
	assert.Equal(t, "example.com", n.Domain)

	n, err = w.mainName(ctx, w.person(ctx, t, ""))
	require.NoError(t, err)
	assert.Equal(t, identity.Name{}, n, "an account may have no name at all")
}

func TestChangeTicket(t *testing.T) {
	t.Parallel()

	t.Run("what it carries is read back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.issued(ctx, t, "alice")
		for _, secondStep := range []bool{false, true} {
			u, carried, err := w.readTicket(ctx, w.ticketFor(ctx, t, alice, secondStep))
			require.NoError(t, err)
			assert.Equal(t, alice.ID, u.ID)
			assert.Equal(t, passwordsProved(), carried.Proved)
			assert.Equal(t, secondStep, carried.SecondStep)
		}
	})
	t.Run("the password that was issued cannot be guessed from it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.issued(ctx, t, "alice")
		carried := string(w.tickets[w.ticketFor(ctx, t, alice, false)].carried)
		assert.NotContains(t, carried, alice.PasswordHash)
		assert.NotContains(t, carried, passwordsFirst)
	})
	t.Run("it is for ten minutes", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		ticket := w.ticketFor(ctx, t, w.issued(ctx, t, "alice"), false)
		w.clock.Add(ticketPasswordLasts.Milliseconds() - 1)
		_, _, err := w.readTicket(ctx, ticket)
		require.NoError(t, err)
		w.clock.Add(1)
		_, _, err = w.readTicket(ctx, ticket)
		passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordTicketInvalid)
	})
	t.Run("it cannot be signed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.down["mint"] = true
		alice := w.issued(ctx, t, "alice")
		ticket, err := w.ChangeTicket(ctx, &alice, passwordsProved(), false)
		require.ErrorIs(t, err, errPasswordsDown)
		assert.Empty(t, ticket)
	})
	t.Run("nothing was proved", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.issued(ctx, t, "alice")
		ticket, err := w.ChangeTicket(ctx, &alice, nil, false)
		passwordsFault(t, err)
		assert.Empty(t, ticket)
		assert.Empty(t, w.tickets)
	})
}

func TestStands(t *testing.T) {
	t.Parallel()
	const hash = "the hash of the one that was issued"
	carried := toChange{Binding: bindingOf(hash), Proved: passwordsProved()}
	for name, c := range map[string]struct {
		carried toChange
		of      identity.User
		want    bool
	}{
		"the one that was issued":    {carried, identity.User{PasswordHash: hash, PasswordChangeRequired: true}, true},
		"another one":                {carried, identity.User{PasswordHash: "another", PasswordChangeRequired: true}, false},
		"it need not be changed now": {carried, identity.User{PasswordHash: hash}, false},
		"nothing was proved":         {toChange{Binding: carried.Binding}, identity.User{PasswordHash: hash, PasswordChangeRequired: true}, false},
		"without a binding":          {toChange{Proved: carried.Proved}, identity.User{PasswordChangeRequired: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, c.carried.stands(c.of))
		})
	}
}

func TestCompleteRequiredPasswordChange(t *testing.T) {
	t.Parallel()

	t.Run("signs in, and the sessions before are out", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.issued(ctx, t, "alice")
		w.open[alice.ID] = 3
		in, err := w.CompleteRequiredPasswordChange(ctx, w.ticketFor(ctx, t, alice, false), passwordsNext, "")
		require.NoError(t, err)
		assert.Equal(t, alice.ID, in.UserID)
		assert.NotEmpty(t, in.AccessToken)
		assert.Equal(t, []identity.NewSession{{UserID: alice.ID, Proved: passwordsProved()}}, w.opened)
		assert.Equal(t, 1, w.open[alice.ID], "the new one is not ended with those before it")

		assert.False(t, w.user(ctx, t, alice.ID).PasswordChangeRequired)
		assert.True(t, w.opensWith(ctx, t, alice.ID, passwordsNext))
		assert.False(t, w.opensWith(ctx, t, alice.ID, passwordsFirst))
		lines := w.audited(auditPasswordChanged, alice.ID)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"reason":"password_change_required","sessions_revoked":3}`, string(lines[0].Details))
	})

	for name, c := range map[string]struct {
		door, account bool // who asks for a second step
		recovery      bool
	}{
		"with a code the account asks for": {account: true},
		"with a code the door asks for":    {door: true},
		"with a recovery code":             {account: true, recovery: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasswordsWorld(t)
			alice := w.issued(ctx, t, "alice")
			secret, codes := w.twoSteps(ctx, t, alice.ID)
			require.NoError(t, w.d.Users.SetTwoSteps(ctx, alice.ID, c.account, 1))
			code, way, left := w.code(t, secret), identity.WayAuthenticator, 2
			if c.recovery {
				code, way, left = codes[0], identity.WayRecoveryCode, 1
			}
			_, err := w.CompleteRequiredPasswordChange(ctx, w.ticketFor(ctx, t, alice, c.door), passwordsNext, code)
			require.NoError(t, err)
			require.Len(t, w.opened, 1)
			// It is as fresh as the password was, and no fresher.
			second := identity.SessionProof{Way: way, ProvedAtMs: passwordsProved()[0].ProvedAtMs}
			assert.Equal(t, append(passwordsProved(), second), w.opened[0].Proved)
			assert.Equal(t, left, w.codesLeft(ctx, t, alice.ID))
		})
	}

	t.Run("one ticket works once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.issued(ctx, t, "alice")
		ticket := w.ticketFor(ctx, t, alice, false)
		told := passwordsAtOnce(2, func(int) error {
			_, err := w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, "")
			return err
		})
		won := 0
		if told[0] != nil {
			won = 1
		}
		require.NoError(t, told[won])
		passwordsRefused(t, told[1-won], connect.CodeUnauthenticated, refusal.PasswordTicketInvalid)
		assert.Len(t, w.opened, 1)

		_, err := w.CompleteRequiredPasswordChange(ctx, ticket, "Green Lantern 90!", "")
		passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordTicketInvalid)
		assert.True(t, w.opensWith(ctx, t, alice.ID, passwordsNext))
	})

	for name, c := range map[string]struct {
		password string
		change   bool
	}{
		"another password was issued since": {passwordsWrong, true},
		"it need not be changed any more":   {passwordsFirst, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasswordsWorld(t)
			alice := w.issued(ctx, t, "alice")
			ticket := w.ticketFor(ctx, t, alice, false)
			hash := alice.PasswordHash
			if c.password != passwordsFirst {
				hash = passwordsHashed(t, c.password)
			}
			require.NoError(t, w.d.Users.SetPassword(ctx, alice.ID, hash, c.change, 1))
			_, err := w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, "")
			passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordTicketInvalid)
			assert.True(t, w.opensWith(ctx, t, alice.ID, c.password))
			assert.Empty(t, w.opened)
		})
	}

	t.Run("where no session can be opened all is as before", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.down["open"] = true
		alice := w.issued(ctx, t, "alice")
		_, codes := w.twoSteps(ctx, t, alice.ID)
		ticket := w.ticketFor(ctx, t, alice, false)
		in, err := w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, codes[0])
		require.ErrorIs(t, err, errPasswordsDown)
		assert.Equal(t, identity.SignedIn{}, in)
		assert.Equal(t, 2, w.codesLeft(ctx, t, alice.ID))

		w.down["open"] = false
		_, err = w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, codes[0])
		require.NoError(t, err, "the same ticket and the same code still work")
	})
}

func TestCompleteRequiredPasswordChangeIsRefused(t *testing.T) {
	t.Parallel()

	// Each request is also wrong in every way that stands below it, so the table is the order the reasons come in.
	const (
		noCode    = "none"
		wrongCode = "wrong"
		rightCode = "a recovery code"
	)
	for _, c := range []struct {
		name     string
		noTicket bool
		password string
		code     string
		noApp    bool // the account has nothing to make a code with
		locked   bool
		reason   refusal.Reason
		is       connect.Code
	}{
		{"no such ticket", true, "", noCode, true, true, refusal.PasswordTicketInvalid, connect.CodeUnauthenticated},
		{"no password", false, "", noCode, true, true, refusal.PasswordMissing, connect.CodeInvalidArgument},
		{"no code", false, "weak", noCode, true, true, refusal.PasswordSecondStepMissing, connect.CodeInvalidArgument},
		{"too weak", false, "weak", rightCode, true, true, refusal.PasswordTooWeak, connect.CodeInvalidArgument},
		{"the one that was issued", false, passwordsFirst, rightCode, true, true, refusal.PasswordSame, connect.CodeInvalidArgument},
		{"nothing makes codes", false, passwordsNext, rightCode, true, true, refusal.PasswordSecondStepUnset, connect.CodeFailedPrecondition},
		{"locked", false, passwordsNext, rightCode, false, true, refusal.PasswordWrong, connect.CodePermissionDenied},
		{"a wrong code", false, passwordsNext, wrongCode, false, false, refusal.PasswordSecondStepWrong, connect.CodePermissionDenied},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasswordsWorld(t)
			alice := w.issued(ctx, t, "alice")
			secret, codes := w.twoSteps(ctx, t, alice.ID)
			ticket := w.ticketFor(ctx, t, alice, true)
			if c.noTicket {
				ticket = "ticket-nobody-minted"
			}
			code := map[string]string{noCode: "", wrongCode: w.wrongCode(t, secret), rightCode: codes[0]}[c.code]
			if c.noApp {
				_, err := w.d.Authenticators.Delete(ctx, alice.ID)
				require.NoError(t, err)
			}
			if c.locked {
				w.lock(ctx, t, alice.ID)
			}
			before := w.user(ctx, t, alice.ID)

			in, err := w.CompleteRequiredPasswordChange(ctx, ticket, c.password, code)
			passwordsRefused(t, err, c.is, c.reason)
			assert.Equal(t, identity.SignedIn{}, in)
			assert.Empty(t, w.opened)
			assert.Empty(t, w.ended)
			assert.Equal(t, 2, w.codesLeft(ctx, t, alice.ID), "it costs no recovery code")
			after := w.user(ctx, t, alice.ID)
			assert.Equal(t, before.PasswordHash, after.PasswordHash)
			assert.True(t, after.PasswordChangeRequired)
			counted := before.FailedLoginCount
			if c.code == wrongCode {
				counted++
			}
			assert.Equal(t, counted, after.FailedLoginCount)

			for _, hidden := range []string{passwordsFirst, passwordsNext, ticket, codes[0], secret} {
				assert.NotContains(t, err.Error(), hidden)
				assert.NotContains(t, w.written(), hidden)
			}
		})
	}

	t.Run("wrong codes lock", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		w.policy.LockMs = 60_000 // It is over while the ticket still works.
		alice := w.issued(ctx, t, "alice")
		secret, _ := w.twoSteps(ctx, t, alice.ID)
		ticket := w.ticketFor(ctx, t, alice, false)
		for range w.policy.WrongMost {
			_, err := w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, w.wrongCode(t, secret))
			passwordsRefused(t, err, connect.CodePermissionDenied, refusal.PasswordSecondStepWrong)
		}
		assert.Len(t, w.audited(auditLocked, alice.ID), 1)
		_, err := w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, w.code(t, secret))
		passwordsRefused(t, err, connect.CodePermissionDenied, refusal.PasswordWrong)

		w.clock.Add(w.policy.LockMs)
		_, err = w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, w.code(t, secret))
		require.NoError(t, err, "its time is over")
	})

	t.Run("a ticket that cannot be read is a fault without its text", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.issued(ctx, t, "alice")
		ticket := w.ticketFor(ctx, t, alice, false)
		w.tickets[ticket] = passwordsTicket{
			purpose: ticketPassword, userID: alice.ID, carried: json.RawMessage(`{"binding":7}`), untilMs: passwordsStart + 1,
		}
		_, err := w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, "")
		passwordsFault(t, err)
		assert.NotContains(t, err.Error(), ticket)

		w.down["read"] = true
		_, err = w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, "")
		require.ErrorIs(t, err, errPasswordsDown)
		assert.NotContains(t, err.Error(), ticket)
	})
	t.Run("a ticket for another call", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordsWorld(t)
		alice := w.issued(ctx, t, "alice")
		carried := w.tickets[w.ticketFor(ctx, t, alice, false)].carried
		ticket, err := passwordsTickets{w: w}.Mint(ctx, "something_else", alice.ID, carried, ticketPasswordLasts)
		require.NoError(t, err)
		_, err = w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, "")
		passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordTicketInvalid)
	})
}

func TestBindingOf(t *testing.T) {
	t.Parallel()
	hash, again := passwordsHashed(t, passwordsFirst), passwordsHashed(t, passwordsFirst)
	assert.Equal(t, bindingOf(hash), bindingOf(hash))
	assert.NotEqual(t, bindingOf(hash), bindingOf(again), "the same password that is issued twice is two")
	assert.Len(t, bindingOf(hash), 32)
	assert.Len(t, bindingOf(""), 32, "no password is told from every other as well")
}
