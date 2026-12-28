package member

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestAnAccountIsMadeSetUpAndStartedAgain(t *testing.T) {
	t.Parallel()
	b, ctx, acme, _ := newMadeCompany(t)
	beta := b.company(ctx, t, "Beta")

	// Made: an account that waits, its place, one link, and no event of a new account.
	userID, first := b.madeAlice(ctx, t, acme.ID)
	assert.Equal(t, identity.StatusInvited, b.account(ctx, t, userID).Status)
	assert.Equal(t, identity.PlaceActive, b.place(ctx, t, acme.ID, userID).Status)
	assert.Len(t, b.openSetups(ctx, t, acme.ID, userID), 1)
	assert.Zero(t, b.made(userID))

	// Asked for again: another link for the same account, and the first one is dead.
	again, second := b.madeAlice(ctx, t, acme.ID)
	assert.Equal(t, userID, again)
	assert.NotEqual(t, first, second)
	assert.Equal(t, 1, b.madeCount(ctx, t, acme.ID))
	assert.Len(t, b.openSetups(ctx, t, acme.ID, userID), 1)
	_, err := b.opensLink(ctx, t, first, madeSecret)
	madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.SetupNotOpen)
	assert.Empty(t, b.account(ctx, t, userID).PasswordHash)

	// Set up: active, one event of a new account, and a session for the company.
	in, err := b.opensLink(ctx, t, second, madeSecret)
	require.NoError(t, err)
	assert.Equal(t, userID, in.User.ID)
	assert.Equal(t, identity.StatusActive, b.account(ctx, t, userID).Status)
	assert.Equal(t, 1, b.made(userID))
	require.Len(t, b.sessions(), 1)
	assert.Equal(t, acme.ID, b.sessions()[0].TenantID)
	assert.True(t, b.sessions()[0].NewAccount)
	_, err = b.opensLink(ctx, t, second, madeSecret)
	madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.SetupNotOpen)

	// The person adds an address and becomes a guest of another company. Then their own starts the account again.
	b.gives(ctx, t, userID, identity.KindEmail, "alice@mail.example", func(*identity.Identifier) {})
	b.joins(ctx, t, beta.ID, userID, identity.RoleGuest)
	b.passes(madeHour)
	reset, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "alice@mail.example"})
	require.NoError(t, err)
	assert.Equal(t, MailSent, reset.Mail)
	u := b.account(ctx, t, userID)
	assert.Equal(t, identity.StatusInvited, u.Status)
	assert.Empty(t, u.PasswordHash)
	assert.Equal(t, []string{"email alice@acme.example", "username alice@acme.example"}, b.values(ctx, t, userID))
	assert.Equal(t, []string{accountReset}, b.noted("sessions", userID))
	assert.Equal(t, []string{userID}, b.noted("attached"))
	assert.Len(t, b.noted("app_passwords"), 3)
	assert.Nil(t, b.place(ctx, t, beta.ID, userID))
	assert.Equal(t, identity.PlaceActive, b.place(ctx, t, acme.ID, userID).Status)
	assert.Len(t, b.mails(accountReset), 1, "one message, which goes to every address the account had")

	// Set up again: nobody is told of a new account a second time.
	in, err = b.opensLink(ctx, t, b.lastLink(t, setUpMail), "another secret of theirs")
	require.NoError(t, err)
	assert.Equal(t, userID, in.User.ID)
	assert.Equal(t, "hash of another secret of theirs", b.account(ctx, t, userID).PasswordHash)
	assert.Equal(t, 1, b.made(userID))
	require.Len(t, b.sessions(), 2)
	assert.False(t, b.sessions()[1].NewAccount)
}

func TestACodeIsGuessedAt(t *testing.T) {
	t.Parallel()
	const name = "alice@acme.example"

	t.Run("five wrong ones end it, and a new code is typed as it is read", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, code := b.handedCode(ctx, t, acme.ID)
		_, wrong := b.typesCode(ctx, name, madeWrong)
		madeRefusedFor(t, wrong, connect.CodeUnauthenticated, refusal.SetupCodeWrong)
		for range codeWrongEnds - 1 {
			_, err := b.typesCode(ctx, name, madeWrong)
			assert.Equal(t, wrong, err)
		}

		_, err := b.typesCode(ctx, name, code)

		assert.Equal(t, wrong, err, "nobody learns that the sixth was the right one")
		assert.Equal(t, identity.StatusInvited, b.account(ctx, t, userID).Status)
		assert.Empty(t, b.sessions())
		assert.NotContains(t, err.Error(), code)

		next := strings.ToLower(b.nextCode(ctx, t, acme.ID, userID))
		in, err := b.typesCode(ctx, name, next[:4]+" "+next[4:8]+" "+next[8:])
		require.NoError(t, err)
		assert.Equal(t, userID, in.User.ID)
		assert.Equal(t, acme.ID, b.sessions()[0].TenantID)
	})

	t.Run("ten at once count ten", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, code := b.handedCode(ctx, t, acme.ID)

		errs := madeAtOnce(10, func(int) error {
			_, err := b.typesCode(ctx, name, madeWrong)
			return err
		})

		for _, err := range errs {
			madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SetupCodeWrong)
		}
		assert.Len(t, b.noted("wrong", userID), 10)
		_, err := b.typesCode(ctx, name, code)
		madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SetupCodeWrong)
	})

	t.Run("a wrong name is answered like a wrong code", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		_, code := b.handedCode(ctx, t, acme.ID)
		bob := madeFor(acme.ID) // Made, and never handed a code.
		bob.Username = "bob"
		_, err := b.s.makeAccount(ctx, bob)
		require.NoError(t, err)
		_, wrong := b.typesCode(ctx, name, madeWrong)

		for of, typed := range map[string]string{
			"nobody": "nobody@acme.example", "a person": "olive@acme.example", "an account without a code": "bob@acme.example",
		} {
			_, err := b.typesCode(ctx, typed, code)
			assert.Equal(t, wrong, err, of)
		}

		_, err = b.typesCode(ctx, name, code)
		require.NoError(t, err)
	})

	t.Run("after its hour the right one is wrong", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, code := b.handedCode(ctx, t, acme.ID)
		b.passes(madeHour)

		_, err := b.typesCode(ctx, name, code)

		madeRefusedFor(t, err, connect.CodeUnauthenticated, refusal.SetupCodeWrong)
		assert.Equal(t, identity.StatusInvited, b.account(ctx, t, userID).Status)
	})

	t.Run("used twice at once it opens one session", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID, code := b.handedCode(ctx, t, acme.ID)

		errs := madeAtOnce(2, func(int) error {
			_, err := b.typesCode(ctx, name, code)
			return err
		})

		won := 0
		if errs[0] != nil {
			won = 1
		}
		require.NoError(t, errs[won])
		// Which of the two it reads depends on whether the code was used up before the other one was compared.
		assert.True(t, refusedFor(errs[1-won], refusal.SetupCodeWrong) || refusedFor(errs[1-won], refusal.SetupNotOpen), errs[1-won])
		assert.Len(t, b.sessions(), 1)
		assert.Equal(t, 1, b.made(userID))
	})
}

func TestWhatACompanyLearnsOfAName(t *testing.T) {
	t.Parallel()
	b, ctx, acme, _ := newMadeCompany(t)
	beta := b.company(ctx, t, "Beta", "beta.example")
	b.aliceIn(ctx, t, acme.ID)
	b.person(ctx, t, "Bob", "bob@acme.example")
	carol := b.person(ctx, t, "Carol", "carol@mail.example")
	b.gives(ctx, t, carol, identity.KindEmail, "carol@acme.example", func(i *identity.Identifier) { i.Use = identity.ForRecovery })
	dave := b.person(ctx, t, "Dave", "dave@acme.example")
	b.write(ctx, t, `UPDATE users SET managed_by_tenant_id = $2 WHERE project_id = $1 AND id = $3`, beta.ID, dave)

	const taken = identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_ADDRESS_UNAVAILABLE
	names := []struct {
		what   string
		name   Wanted
		status string
		why    identitypb.ManagedAccountRefusal
	}{
		{
			what: "its own", name: Wanted{Username: "alice", Domain: "acme.example"}, status: NameOurs,
			why: identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT,
		},
		{what: "a person's", name: Wanted{Username: "bob", Domain: "acme.example"}, status: NameUnavailable, why: taken},
		{what: "one that only gets an account back", name: Wanted{Username: "carol", Domain: "acme.example"}, status: NameUnavailable, why: taken},
		{what: "another company's", name: Wanted{Username: "dave", Domain: "acme.example"}, status: NameUnavailable, why: taken},
		{
			what: "on a domain of another", name: Wanted{Username: "zoe", Domain: "beta.example"}, status: NameUnverified,
			why: identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED,
		},
		{
			what: "on a domain of nobody", name: Wanted{Username: "zoe", Domain: "nobody.example"}, status: NameUnverified,
			why: identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED,
		},
	}
	free, none := Wanted{Username: "zoe", Domain: "acme.example"}, Wanted{Username: "a..b", Domain: "acme.example"}
	wanted := []Wanted{free, none}
	for _, one := range names {
		wanted = append(wanted, one.name)
	}

	checked, err := b.s.CheckAddresses(ctx, acme.ID, wanted)

	require.NoError(t, err)
	require.Len(t, checked, len(wanted))
	assert.Equal(t, Checked{Address: "zoe@acme.example", Status: NameFree}, checked[0])
	assert.Equal(t, Checked{Status: NameInvalid}, checked[1])
	for i, one := range names {
		assert.Equal(t, Checked{Address: one.name.Username + "@" + one.name.Domain, Status: one.status}, checked[i+2], one.what)
	}

	// Making each says what asking said, and no more.
	makes := func(name Wanted) error {
		p := madeFor(acme.ID)
		p.Username, p.Domain = name.Username, name.Domain
		_, err := b.s.makeAccount(ctx, p)
		return err
	}
	said := map[identitypb.ManagedAccountRefusal]string{}
	for _, one := range names {
		err := makes(one.name)
		require.Error(t, err, one.what)
		assert.Equal(t, one.why, madeWhy(t, err), one.what)
		if before, ok := said[one.why]; ok {
			assert.Equal(t, before, err.Error(), one.what)
		}
		said[one.why] = err.Error()
	}
	madeRefusedFor(t, makes(none), connect.CodeInvalidArgument, refusal.MadeAccountInvalid)
	require.NoError(t, makes(free))
	checked, err = b.s.CheckAddresses(ctx, acme.ID, []Wanted{free})
	require.NoError(t, err)
	assert.Equal(t, []Checked{{Address: "zoe@acme.example", Status: NameOurs}}, checked)

	// Past its budget a company learns nothing more, also of a name that is free.
	b.namesMost = b.spent("names:" + acme.ID)
	checked, err = b.s.CheckAddresses(ctx, acme.ID, []Wanted{{Username: "yan", Domain: "acme.example"}})
	madeRefusedFor(t, err, connect.CodeResourceExhausted, refusal.RateLimited)
	assert.Empty(t, checked)
}
