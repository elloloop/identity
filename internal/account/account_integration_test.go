package account

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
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

func TestAnAuthenticatorFromStartToEnd(t *testing.T) {
	t.Parallel()
	w, ctx := newAuthenticatorWorld(t)
	call, alice := w.alice(ctx, t)
	oneStep := []string{identity.WayPassword}

	shown, err := w.BeginAuthenticator(call)
	require.NoError(t, err)
	assert.Equal(t, oneStep, w.asked(ctx, t, alice), "a sign-in asks for one step until it is finished")

	first := w.code(t, shown.Secret)
	require.NoError(t, w.FinishAuthenticator(call, first))
	has, err := w.CheckPassword(ctx, alice, authenticatorPassword)
	require.NoError(t, err)
	assert.True(t, has)
	assert.Contains(t, w.asked(ctx, t, alice), identity.WayAuthenticator, "the password alone is not enough any more")
	assert.True(t, w.user(ctx, t, alice).TotpRequired)
	assert.Empty(t, w.opens(ctx, t, alice, first), "the code that finished it signs nobody in")

	w.at += authenticatorHalfMinute
	next := w.code(t, shown.Secret)
	assert.Equal(t, 1, authenticatorAtOnce(t, 20, func() (bool, error) {
		way, err := w.second(ctx, alice, next)
		return way == identity.WayAuthenticator, err
	}), "of twenty with one code one gets in")

	for _, code := range shown.RecoveryCodes[1:] {
		assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, code))
		assert.Empty(t, w.opens(ctx, t, alice, code), "each works once")
	}
	unused := shown.RecoveryCodes[0]
	made, err := w.NewRecoveryCodes(call, authenticatorPassword)
	require.NoError(t, err)
	assert.Empty(t, w.opens(ctx, t, alice, unused), "new ones end the old")
	assert.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, made[0]))

	require.NoError(t, w.StopAuthenticator(call, authenticatorPassword))
	assert.Equal(t, oneStep, w.asked(ctx, t, alice))
	assert.False(t, w.user(ctx, t, alice).TotpRequired)
	assert.Empty(t, w.kept(ctx, t, alice))
}

func TestTheSecretIsNeverInTheClear(t *testing.T) {
	t.Parallel()
	w, ctx := newAuthenticatorWorld(t)
	call, alice := w.alice(ctx, t)
	shown, err := w.BeginAuthenticator(call)
	require.NoError(t, err)
	require.Error(t, w.FinishAuthenticator(call, w.wrongCode(t, shown.Secret)))
	require.NoError(t, w.FinishAuthenticator(call, w.code(t, shown.Secret)))
	require.Equal(t, identity.WayRecoveryCode, w.opens(ctx, t, alice, shown.RecoveryCodes[0]))
	made, err := w.NewRecoveryCodes(call, authenticatorPassword)
	require.NoError(t, err)

	written := append(w.kept(ctx, t, alice), w.logged()...)
	for _, line := range w.lines {
		text, err := json.Marshal(line)
		require.NoError(t, err)
		written = append(written, string(text))
	}
	for _, told := range w.told {
		written = append(written, fmt.Sprintf("%+v", told))
	}
	authenticatorHidden(t, shown, written)
	authenticatorHidden(t, Authenticating{Secret: shown.Secret, RecoveryCodes: made}, written)

	w.at += authenticatorHalfMinute
	w.d.SecretKey = authenticatorOtherKey
	_, err = w.second(ctx, alice, w.code(t, shown.Secret))
	authenticatorFault(t, err)
	authenticatorHidden(t, shown, []string{err.Error()})
}

func TestPasskeysOfAnAccount(t *testing.T) {
	t.Parallel()
	w, ctx := newPasskeysWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")
	call, alice := w.signsIn(ctx, t, "alice@example.com")
	phone, laptop := newPasskeysDevice(), newPasskeysDevice()
	w.add(call, t, phone)
	w.passes(passkeysMinute)
	w.add(call, t, laptop)
	assert.Equal(t, []passkeysUnder{{laptop.credentialID, ""}, {phone.credentialID, ""}}, w.listed(call, t))

	byPhone, byLaptop := w.signsInWith(ctx, t, phone), w.signsInWith(ctx, t, laptop)
	require.NoError(t, w.s.DeletePasskey(call, phone.credentialID))
	assert.False(t, w.goesOn(byPhone, t))
	assert.True(t, w.goesOn(byLaptop, t))
	assert.Equal(t, []string{laptop.credentialID}, w.passkeysOf(ctx, t, alice))

	// Bob is at Acme, and has nothing that Acme did not give.
	atAcme, bob := w.signsIn(ctx, t, "bob@acme.example")
	for _, adds := range []context.Context{call, atAcme} {
		options, challengeID, err := w.s.BeginPasskey(adds, "")
		require.NoError(t, err)
		_, err = w.s.CompletePasskey(adds, challengeID, laptop.answers(t, options), "", "")
		requireProfileRefusal(t, err, connect.CodeAlreadyExists, refusal.PasskeyExists)
	}
	assert.Empty(t, w.marks(ctx, t, bob))

	planted, own := newPasskeysDevice(), newPasskeysDevice()
	w.add(atAcme, t, planted)
	w.gives(ctx, t, bob, profileEmail("bob@example.com"))
	w.passes(passkeysMinute)
	w.add(atAcme, t, own)
	assert.Equal(t, []passkeysUnder{{own.credentialID, ""}, {planted.credentialID, acme}}, w.listed(atAcme, t))

	byPlanted, byOwn := w.signsInWith(ctx, t, planted), w.signsInWith(ctx, t, own)
	address := w.names(ctx, t, bob)["bob@acme.example"].Name()
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := w.s.Lock(ctx, bob); err != nil {
			return err
		}
		if _, err := w.s.TakeBack(ctx, address, acme, takenByAddress); err != nil {
			return err
		}
		_, err := w.s.DropUnder(ctx, bob, acme)
		return err
	}))
	assert.Equal(t, []passkeysUnder{{own.credentialID, ""}}, w.listed(byOwn, t))
	assert.False(t, w.goesOn(byPlanted, t))
	assert.True(t, w.goesOn(byOwn, t))

	// A child has a username, which opens nothing without its passkey.
	child, ticket := w.child(ctx, t, "alice")
	tablet := newPasskeysDevice()
	options, challengeID, err := w.s.BeginPasskey(ctx, ticket)
	require.NoError(t, err)
	made, err := w.s.CompletePasskey(ctx, challengeID, tablet.answers(t, options), "", ticket)
	require.NoError(t, err)
	require.NotNil(t, made.SignedIn)
	err = w.s.DeletePasskey(passkeysCall(ctx, *made.SignedIn), tablet.credentialID)
	requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
	assert.Equal(t, []string{tablet.credentialID}, w.passkeysOf(ctx, t, child))
}

func TestAPasskeyByTicket(t *testing.T) {
	t.Parallel()
	w, ctx := newPasskeysWorld(t)
	child, ticket := w.child(ctx, t, "alice")
	tablet := newPasskeysDevice()
	options, challengeID, err := w.s.BeginPasskey(ctx, ticket)
	require.NoError(t, err)
	answer := tablet.answers(t, options)
	made, err := w.s.CompletePasskey(ctx, challengeID, answer, "Alice's tablet", ticket)
	require.NoError(t, err)
	require.NotNil(t, made.SignedIn)
	assert.Equal(t, child, made.SignedIn.UserID)
	call := passkeysCall(ctx, *made.SignedIn)
	assert.True(t, w.goesOn(call, t))
	assert.Equal(t, []passkeysUnder{{tablet.credentialID, ""}}, w.listed(call, t))

	_, err = w.s.CompletePasskey(ctx, challengeID, answer, "", ticket)
	requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyWrong)

	another, elsewhere := w.ticket(ctx, t, "something_else", child), passkeysTimes(storetest.Project(t, w.db))
	_, _, err = w.s.BeginPasskey(ctx, another)
	requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyTicketInvalid)
	_, _, err = w.s.BeginPasskey(elsewhere, ticket)
	requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyTicketInvalid)

	// It was good when the device was asked, and is not any more when the device answers.
	options, challengeID, err = w.s.BeginPasskey(ctx, ticket)
	require.NoError(t, err)
	w.tickets[ticket] = passkeysTicket{purpose: ticketEnrolment, projectID: identity.ProjectOf(ctx).ID, userID: child, endsAtMs: w.clock.Load()}
	_, err = w.s.CompletePasskey(ctx, challengeID, newPasskeysDevice().answers(t, options), "", ticket)
	requireProfileRefusal(t, err, connect.CodeUnauthenticated, refusal.PasskeyTicketInvalid)

	assert.Equal(t, []string{tablet.credentialID}, w.passkeysOf(ctx, t, child))
	assert.Zero(t, profileRead[int](elsewhere, t, w.db, `SELECT count(*) FROM passkeys WHERE project_id = $1`, identity.ProjectOf(elsewhere).ID))
}

func TestAnAccountIsReadWithItsMainNames(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	w, ctx := newUsersWorld(t, cut.Into)
	alice := w.add(ctx, t, identity.User{},
		usersEmail("alice@acme.example"), usersEmail("alice@mail.example"), usersPhone("+15550101"), usersUsername("alice"))
	bob := w.add(ctx, t, identity.User{}, usersPhone("+15550102"))
	carol := w.add(ctx, t, identity.User{Name: "Carol"})

	type names struct{ email, phone, username string }
	shown := func(users []identity.User) map[string]names {
		byID := make(map[string]names, len(users))
		for _, u := range users {
			byID[u.ID] = names{u.Email, u.PhoneNumber, u.Username}
		}
		return byID
	}
	threeWays := func(t *testing.T, want map[string]names) {
		t.Helper()
		alone := []identity.User{w.account(ctx, t, alice), w.account(ctx, t, bob), w.account(ctx, t, carol)}
		assert.Equal(t, want, shown(alone))
		some, err := w.Some(ctx, alice, bob, carol)
		require.NoError(t, err)
		assert.Equal(t, want, shown(some))
		list, err := w.d.Users.List(ctx, store.UserFilter{}, 0, "", 10)
		require.NoError(t, err)
		assert.Equal(t, want, shown(list))
	}

	threeWays(t, map[string]names{alice: {"alice@acme.example", "+15550101", "alice"}, bob: {phone: "+15550102"}, carol: {}})
	rows := w.names(ctx, t, alice)
	other := slices.IndexFunc(rows, func(row identity.Identifier) bool { return row.Address == "alice@mail.example" })
	require.NotEqual(t, -1, other)
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		return w.d.Identifiers.MakeMain(ctx, alice, rows[other].ID)
	}))
	threeWays(t, map[string]names{alice: {"alice@mail.example", "+15550101", "alice"}, bob: {phone: "+15550102"}, carol: {}})

	for n := range 50 {
		w.add(ctx, t, identity.User{}, usersEmail("person"+strconv.Itoa(n)+"@acme.example"))
	}
	statements := 0
	cut.When(func(sql string) storetest.Fate {
		if strings.Contains(sql, "FROM users") || strings.Contains(sql, "FROM identifiers") {
			statements++
		}
		return storetest.Answered
	})
	list, err := w.d.Users.List(ctx, store.UserFilter{}, 0, "", 50)
	cut.When(nil)
	require.NoError(t, err)
	assert.Len(t, list, 50)
	assert.Equal(t, 1, statements, "the names of a page come with its accounts")

	elsewhere, err := w.User(storetest.Project(t, w.db), alice)
	require.NoError(t, err)
	assert.Nil(t, elsewhere)
}

func TestAccountsAreLockedInOneOrder(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t, usersConnections)
	alice, bob := w.add(ctx, t, identity.User{}), w.add(ctx, t, identity.User{})
	const pairs = 200
	calls := make([]func() error, 0, 2*pairs)
	for n := range 2 * pairs {
		both := []string{alice, bob}
		if n%2 == 1 {
			both = []string{bob, alice}
		}
		calls = append(calls, func() error {
			return w.db.InTx(ctx, func(ctx context.Context) error {
				if _, err := w.Lock(ctx, both...); err != nil {
					return err
				}
				for _, id := range both {
					if _, err := w.d.Users.Change(ctx, id, store.UserChange{Name: new("caller " + strconv.Itoa(n))}, usersNow); err != nil {
						return err
					}
				}
				return nil
			})
		})
	}
	for _, err := range usersAtOnce(calls...) {
		require.NoError(t, err, "a deadlock is one the database ends with an error")
	}
	last := w.account(ctx, t, alice).Name
	assert.Contains(t, last, "caller ")
	assert.Equal(t, last, w.account(ctx, t, bob).Name)
}

func TestIssuedAddressesStayUnique(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t)
	ids := make([]string, issuedMost)
	calls := make([]func() error, issuedMost)
	for n := range ids {
		ids[n] = w.add(ctx, t, identity.User{}, usersUsername("alice@company"+strconv.Itoa(n)+".example"))
		calls[n] = func() error { return w.issueTo(ctx, ids[n], issuedDomain, false) }
	}
	for _, err := range usersAtOnce(calls...) {
		require.NoError(t, err)
	}
	want, issued := []string{"alice@id.example.com"}, make([]string, 0, issuedMost)
	for n := 2; n <= issuedMost; n++ {
		want = append(want, "alice-"+strconv.Itoa(n)+"@id.example.com")
	}
	for _, id := range ids {
		issued = append(issued, w.account(ctx, t, id).AccountAddress)
	}
	assert.ElementsMatch(t, want, issued)

	closing := w.add(ctx, t, identity.User{}, usersUsername("bob@company1.example"))
	require.Equal(t, "bob@id.example.com", w.issued(ctx, t, closing, issuedDomain, false))
	waits, err := w.d.Users.SetDeletion(ctx, closing, usersNow, usersNow)
	require.NoError(t, err)
	require.True(t, waits)
	next := w.add(ctx, t, identity.User{}, usersUsername("bob@company2.example"))
	assert.Equal(t, "bob-2@id.example.com", w.issued(ctx, t, next, issuedDomain, false), "the row of the other still has it")
	gone, err := w.sweepOne(ctx, closing)
	require.NoError(t, err)
	require.True(t, gone)
	last := w.add(ctx, t, identity.User{}, usersUsername("bob@company3.example"))
	assert.Equal(t, "bob@id.example.com", w.issued(ctx, t, last, issuedDomain, false))
}

func TestAPasswordIsReset(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
	w.open[alice] = 2
	older := w.asks(ctx, t, Reset{Email: "alice@example.com"})
	token := w.asks(ctx, t, Reset{Email: "alice@example.com"})
	require.NoError(t, w.ConfirmPasswordReset(ctx, token, passwordsNext))
	assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
	assert.False(t, w.opensWith(ctx, t, alice, passwordsFirst))
	assert.Zero(t, w.open[alice])
	for _, link := range []string{token, older} {
		err := w.ConfirmPasswordReset(ctx, link, "Green Lantern 90!")
		passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
	}
	assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))

	// Bob has a link from before Acme verified the domain of the address it went to.
	bob := w.person(ctx, t, passwordsFirst, passwordsAddress("bob@acme.example"))
	out := w.asks(ctx, t, Reset{Email: "bob@acme.example"})
	require.NotEmpty(t, out)
	acme := w.company(ctx, t, "acme.example", 0)
	w.name(ctx, t, alice, passwordsAddress("alice@acme.example"))
	kept := func() int {
		return profileRead[int](ctx, t, w.db, `SELECT count(*) FROM password_reset_tokens WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
	}
	before := kept()
	assert.Empty(t, w.asks(ctx, t, Reset{Email: "alice@acme.example"}), "Acme reads what is mailed there")
	assert.Empty(t, w.asks(ctx, t, Reset{Email: "nobody@example.com"}))

	address, err := w.Typed(ctx, identity.KindEmail, "bob@acme.example")
	require.NoError(t, err)
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := w.Lock(ctx, bob); err != nil {
			return err
		}
		_, err := w.TakeBack(ctx, address, acme, takenByAddress)
		return err
	}))
	had, err := w.Once(ctx, address)
	require.NoError(t, err)
	assert.Equal(t, bob, had, "the old address and the password still lead to the account")
	assert.Empty(t, w.asks(ctx, t, Reset{Email: "bob@acme.example"}))
	err = w.ConfirmPasswordReset(ctx, out, passwordsNext)
	passwordsRefused(t, err, connect.CodeUnauthenticated, refusal.PasswordResetInvalid)
	assert.True(t, w.opensWith(ctx, t, bob, passwordsFirst))
	assert.Equal(t, before, kept())
}

func TestWrongPasswordsLock(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	alice := w.person(ctx, t, passwordsFirst, passwordsAddress("alice@example.com"))
	require.Equal(t, 5, w.policy.WrongMost)
	tries := func(password string) error {
		_, err := w.CheckPassword(ctx, alice, password)
		return err
	}
	for _, err := range passwordsAtOnce(50, func(int) error { return tries(passwordsWrong) }) {
		passwordsRefused(t, err, connect.CodePermissionDenied, refusal.PasswordWrong)
	}
	locked := w.user(ctx, t, alice)
	assert.GreaterOrEqual(t, locked.FailedLoginCount, w.policy.WrongMost)
	assert.Equal(t, w.now()+w.policy.LockMs, locked.LockedUntil)
	assert.Len(t, w.audited(auditLocked, alice), 1)

	assert.Equal(t, tries(passwordsWrong), tries(passwordsFirst), "a right one is told nothing else")
	w.clock.Store(locked.LockedUntil - 1)
	assert.False(t, w.opensWith(ctx, t, alice, passwordsFirst))
	w.clock.Add(1)
	assert.True(t, w.opensWith(ctx, t, alice, passwordsFirst))
	assert.Zero(t, w.user(ctx, t, alice).FailedLoginCount)
	assert.Len(t, w.audited(auditLocked, alice), 1)
}

func TestAPasswordThatMustBeChanged(t *testing.T) {
	t.Parallel()
	w, ctx := newPasswordsWorld(t)
	admin := w.mine(ctx, w.person(ctx, t, passwordsFirst, passwordsAddress("carol@example.com")))

	// makes returns an account the admin made, after its holder signed in with the password they were handed.
	makes := func(username string) (userID, ticket string) {
		made, password, err := w.CreateUser(admin, NewUser{Username: username})
		require.NoError(t, err)
		require.True(t, w.opensWith(ctx, t, made.ID, password))
		require.True(t, w.user(ctx, t, made.ID).PasswordChangeRequired)
		assert.NotContains(t, w.written(), password)
		return made.ID, w.ticketFor(ctx, t, w.user(ctx, t, made.ID), false)
	}
	completes := func(ticket, code string) error {
		_, err := w.CompleteRequiredPasswordChange(ctx, ticket, passwordsNext, code)
		return err
	}
	alice, hers := makes("alice")
	bob, ofBob := makes("bob")
	assert.Empty(t, w.opened, "nobody has a session yet")

	swapped := w.tickets[hers]
	swapped.userID = bob
	w.tickets["swapped"] = swapped
	passwordsRefused(t, completes("swapped", ""), connect.CodeUnauthenticated, refusal.PasswordTicketInvalid)

	require.NoError(t, completes(hers, ""))
	assert.Equal(t, []identity.NewSession{{UserID: alice, Proved: passwordsProved()}}, w.opened)
	assert.True(t, w.opensWith(ctx, t, alice, passwordsNext))
	assert.False(t, w.user(ctx, t, alice).PasswordChangeRequired)
	passwordsRefused(t, completes(hers, ""), connect.CodeUnauthenticated, refusal.PasswordTicketInvalid)

	require.NoError(t, w.d.Users.SetPassword(ctx, bob, passwordsHashed(t, passwordsFirst), true, w.now()))
	passwordsRefused(t, completes(ofBob, ""), connect.CodeUnauthenticated, refusal.PasswordTicketInvalid)

	secret, _ := w.twoSteps(ctx, t, bob)
	again := w.ticketFor(ctx, t, w.user(ctx, t, bob), false)
	passwordsRefused(t, completes(again, ""), connect.CodeInvalidArgument, refusal.PasswordSecondStepMissing)
	assert.Len(t, w.opened, 1)
	require.NoError(t, completes(again, w.code(t, secret)))
	assert.True(t, w.opensWith(ctx, t, bob, passwordsNext))
}

func TestAnAdminLooksAfterAccounts(t *testing.T) {
	t.Parallel()

	t.Run("two accounts from their first day to their last", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		// opens says whether somebody gets into an account with a password, and has the role in it.
		opens := func(userID, password string) bool {
			has, err := w.s.CheckPassword(w.ctx, userID, password)
			if err != nil || !has {
				return false
			}
			_, err = w.s.Standing(w.ctx, userID)
			return err == nil
		}

		alice, none, err := w.s.CreateUser(w.ctx, NewUser{Email: "alice@example.com", Name: "Alice"})
		require.NoError(t, err)
		assert.Empty(t, none, "whoever opens the mail chooses the password")
		assert.Equal(t, identity.StatusInvited, w.now(alice.ID).Status)
		assert.Equal(t, []string{"alice@example.com"}, w.invite.mailed)

		bob, password, err := w.s.CreateUser(w.ctx, NewUser{Username: "bob"})
		require.NoError(t, err)
		require.NotEmpty(t, password)
		assert.True(t, opens(bob.ID, password))
		assert.True(t, w.now(bob.ID).PasswordChangeRequired)
		lines := w.events.of(auditInvited, bob.ID)
		require.Len(t, lines, 1)
		assert.NotContains(t, string(lines[0].Details), password, "it was in one answer and is nowhere else")

		changed, err := w.s.UpdateUser(w.ctx, bob.ID, UserPatch{Name: "Bob", Role: roleAdmin})
		require.NoError(t, err)
		assert.Equal(t, []string{"Bob", roleAdmin}, []string{changed.Name, changed.Role})
		require.NoError(t, w.s.SetUserQuota(w.ctx, bob.ID, 1<<30))
		assert.Equal(t, int64(1<<30), w.now(bob.ID).QuotaBytes)

		require.NoError(t, w.s.DeactivateUser(w.ctx, bob.ID, ""))
		assert.False(t, opens(bob.ID, password))
		assert.Len(t, w.ended.of(bob.ID), 1, "and whatever was open is closed")
		require.NoError(t, w.s.ReactivateUser(w.ctx, bob.ID))
		assert.True(t, opens(bob.ID, password))

		require.NoError(t, w.s.DeleteUser(w.ctx, bob.ID))
		assert.False(t, opens(bob.ID, password))
		_, err = w.s.UserOf(w.ctx, bob.ID)
		adminRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
		again, _, err := w.s.CreateUser(w.ctx, NewUser{Username: "bob"})
		require.NoError(t, err, "the username is free")
		assert.NotEqual(t, bob.ID, again.ID)
	})

	t.Run("nobody does it to their own account", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		w.address(w.admin.ID, "ada@example.com", true)
		before := w.now(w.admin.ID)
		for name, err := range map[string]error{
			"out of use": w.s.DeactivateUser(w.ctx, w.admin.ID, ""),
			"deleted":    w.s.DeleteUser(w.ctx, w.admin.ID),
			"a link":     w.s.ResetUserPassword(w.ctx, w.admin.ID, false),
		} {
			t.Run(name, func(t *testing.T) { adminRefused(t, err, connect.CodePermissionDenied, refusal.AccountIsCaller) })
		}
		assert.Equal(t, before, w.now(w.admin.ID))
		assert.Empty(t, w.mail.resets())
	})

	t.Run("an account a company made gets a quota, and nothing else", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		made := w.ofCompany()
		w.address(made.ID, "alice@acme.example", true)
		before := w.now(made.ID)
		update := func(p UserPatch) error {
			_, err := w.s.UpdateUser(w.ctx, made.ID, p)
			return err
		}
		for name, err := range map[string]error{
			"a name":     update(UserPatch{Name: "Somebody"}),
			"a picture":  update(UserPatch{AvatarURL: "https://example.com/a.png"}),
			"a role":     update(UserPatch{Role: roleAdmin}),
			"out of use": w.s.DeactivateUser(w.ctx, made.ID, ""),
			"back":       w.s.ReactivateUser(w.ctx, made.ID),
			"deleted":    w.s.DeleteUser(w.ctx, made.ID),
			"a link":     w.s.ResetUserPassword(w.ctx, made.ID, false),
		} {
			t.Run(name, func(t *testing.T) { adminRefused(t, err, connect.CodePermissionDenied, refusal.AccountOfCompany) })
		}
		assert.Equal(t, before, w.now(made.ID))
		assert.Empty(t, w.events.types(made.ID))
		assert.Empty(t, w.mail.resets())

		require.NoError(t, w.s.SetUserQuota(w.ctx, made.ID, 7))
		assert.Equal(t, int64(7), w.now(made.ID).QuotaBytes)
	})

	t.Run("300 accounts are listed once each while others are made", func(t *testing.T) {
		t.Parallel()
		w := adminWorldOf(t)
		const there, later = 300, 40
		storetest.Accounts(w.ctx, t, w.db, there)
		times := map[string]int{}
		list := func() error {
			q := UserQuery{Limit: 7}
			for {
				page, err := w.s.Users(w.ctx, q)
				if err != nil {
					return err
				}
				for _, id := range adminIDs(page.Users) {
					times[id]++
				}
				if page.Next == "" {
					return nil
				}
				q.Cursor = page.Next
			}
		}
		makes := func() error {
			for n := range later {
				if _, _, err := w.s.CreateUser(w.ctx, NewUser{Username: "later" + strconv.Itoa(n)}); err != nil {
					return err
				}
			}
			return nil
		}
		for _, err := range usersAtOnce(list, makes) {
			require.NoError(t, err)
		}
		for n := range there {
			assert.Contains(t, times, storetest.AccountID(w.ctx, n+1), "none is left out")
		}
		for id, n := range times {
			assert.Equal(t, 1, n, "%s comes once", id)
		}
		assert.Equal(t, there+later+1, w.people())
	})
}

func TestAnOwnerWorksInTheConsole(t *testing.T) {
	t.Parallel()
	w := consoleWorldOf(t, ownerSendsReset, ownerDeactivates)
	child := consoleChild(w)
	alice := w.known("alice@example.com")

	page, err := w.s.ProjectUsers(w.ctx, "", "", 0)
	require.NoError(t, err)
	assert.Equal(t, []string{"send_password_reset", "deactivate"}, page.Allowed)
	require.Equal(t, []string{alice.ID, child.ID, w.admin.ID}, consoleIDs(page))
	assert.Equal(t, ProjectUser{Child: true, User: identity.User{
		ID: child.ID, Username: "kiddo", Role: roleMember, Status: identity.StatusActive, CreatedAt: child.CreatedAt,
	}}, page.Users[1], "five things of a child, and that it is one")

	require.NoError(t, w.s.SendProjectUserPasswordReset(w.ctx, alice.ID))
	sent := w.mail.resets()
	require.Len(t, sent, 1)
	assert.Equal(t, "alice@example.com", sent[0].about.Typed, "the person has the link, and the owner has nothing")
	assert.NotEmpty(t, sent[0].secret["link"])

	require.NoError(t, w.s.DeactivateProjectUser(w.ctx, alice.ID, ""))
	assert.Equal(t, identity.StatusDeactivated, w.now(alice.ID).Status)

	err = w.s.DeleteProjectUser(w.ctx, alice.ID)
	adminRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountActionOff)
	assert.NotNil(t, w.now(alice.ID))

	elsewhere, there := w.elsewhere()
	_, err = w.s.ProjectUserOf(w.ctx, elsewhere.ID)
	adminRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	for _, err := range []error{
		w.s.DeactivateProjectUser(w.ctx, elsewhere.ID, ""),
		w.s.SendProjectUserPasswordReset(w.ctx, elsewhere.ID),
	} {
		adminRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	}
	still, err := w.s.User(there, elsewhere.ID)
	require.NoError(t, err)
	require.NotNil(t, still)
	assert.Equal(t, identity.StatusActive, still.Status)
}

func TestARoleTakenIsGoneAtOnce(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	bob := w.person(func(u *identity.User) { u.Name, u.Role = "Bob", roleAdmin })
	w.apps.onlyAdmins[bob.ID] = 2
	call := w.as(bob)
	is, err := w.s.Standing(w.ctx, bob.ID)
	require.NoError(t, err)
	require.Equal(t, roleAdmin, is.Role)

	_, err = w.s.UpdateUser(w.ctx, bob.ID, UserPatch{Role: roleMember})
	require.NoError(t, err)

	assert.Equal(t, roleAdmin, identity.CallerOf(call).Claims.Role, "the token of before still says it")
	is, err = w.s.Standing(call, bob.ID)
	require.NoError(t, err)
	assert.Empty(t, is.Role, "and nobody goes by the token")
	assert.Equal(t, []adminLooked{{w.project, bob.ID, whyRoleChanged}}, w.apps.looked)
	assert.Zero(t, w.apps.onlyAdmins[bob.ID], "both apps were asked whether Bob may still be there")
	assert.Empty(t, w.ended.of(bob.ID), "nobody is signed out")
	assert.Equal(t, []string{eventUpdated}, w.events.types(bob.ID))
}
