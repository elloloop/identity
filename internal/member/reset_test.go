package member

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestResetAccount(t *testing.T) {
	t.Parallel()

	t.Run("by mail", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, ownerID := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)

		reset, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "Alice@acme.example"})

		require.NoError(t, err)
		assert.Equal(t, MailSent, reset.Mail)
		assert.Empty(t, reset.Code)
		inv := reset.Invitation
		assert.Equal(t, userID, inv.UserID)
		assert.Equal(t, "alice@acme.example", inv.Email)
		assert.Equal(t, "alice@acme.example", inv.DeliveryEmail)
		assert.Equal(t, ownerID, inv.InvitedBy)
		assert.Equal(t, identity.RoleMember, inv.Role)
		assert.Equal(t, madeNow+7*madeDay, inv.ExpiresAtMs)
		assert.True(t, inv.TokenOnlyInEmail)
		u := b.account(ctx, t, userID)
		assert.Equal(t, identity.StatusInvited, u.Status)
		assert.Empty(t, u.PasswordHash)
		assert.Equal(t, u.SetupEpoch, inv.SetupEpoch)
		assert.Equal(t, identity.PlaceActive, b.place(ctx, t, acme.ID, userID).Status)
		assert.Equal(t, []string{accountReset}, b.noted("sessions", userID))
		require.Len(t, b.mails(accountReset), 1)
		lines := b.linesOf("member_changed")
		require.NotEmpty(t, lines)
		assert.Equal(t, userID, lines[len(lines)-1].Target)
		assert.Contains(t, string(lines[len(lines)-1].Details), changeReset)
		assert.Equal(t, 1, b.spent("reset:alice@acme.example"))
	})

	t.Run("to where a colleague reads it", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)
		reset, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "olive@acme.example"})
		require.NoError(t, err)
		assert.Equal(t, "olive@acme.example", reset.Invitation.DeliveryEmail)
	})

	t.Run("to a personal address of the account", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)
		b.gives(ctx, t, userID, identity.KindEmail, "alice@mail.example", func(*identity.Identifier) {})

		reset, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "alice@mail.example"})

		require.NoError(t, err)
		assert.Equal(t, "alice@mail.example", reset.Invitation.DeliveryEmail)
		assert.Equal(t, "alice@acme.example", reset.Invitation.Email)
		assert.Equal(t, []string{"email alice@acme.example", "username alice@acme.example"}, b.values(ctx, t, userID))
	})

	t.Run("to a stranger", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)

		_, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "mallory@elsewhere.example"})

		madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.MadeDeliveryElsewhere)
		assert.Equal(t, identity.StatusActive, b.account(ctx, t, userID).Status)
		assert.Empty(t, b.mails(accountReset))
	})

	t.Run("by hand", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)
		mails := len(b.mails(setUpMail))

		reset, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, HandOver: true})

		require.NoError(t, err)
		assert.Len(t, reset.Code, codeLength)
		assert.Empty(t, reset.Mail)
		assert.Len(t, b.mails(setUpMail), mails)
		inv := reset.Invitation
		assert.Equal(t, tokenHash(reset.Code), inv.TokenHash)
		assert.True(t, inv.HandedOver)
		assert.False(t, inv.TokenOnlyInEmail)
		assert.Empty(t, inv.DeliveryEmail)
		assert.Equal(t, madeNow+madeHour, inv.ExpiresAtMs)
		assert.Equal(t, identity.StatusInvited, b.account(ctx, t, userID).Status)
	})

	t.Run("by hand, where all they proved opens with this login", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)
		b.domain(ctx, t, acme.ID, "boxes.example", madeBehindLogin)
		b.gives(ctx, t, userID, identity.KindEmail, "alice@boxes.example", func(i *identity.Identifier) { i.Domain = "boxes.example" })

		reset, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, HandOver: true})

		require.NoError(t, err)
		assert.Len(t, reset.Code, codeLength)
		assert.Equal(t, identity.StatusInvited, b.account(ctx, t, userID).Status)
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)
		p := ToReset{TenantID: acme.ID, UserID: userID, Delivery: "alice@acme.example"}
		_, err := b.s.ResetAccount(ctx, p)
		require.NoError(t, err)
		first := b.lastLink(t, setUpMail)

		second, err := b.s.ResetAccount(ctx, p)

		require.NoError(t, err)
		open := b.openSetups(ctx, t, acme.ID, userID)
		require.Len(t, open, 1)
		assert.Equal(t, second.Invitation.ID, open[0].ID)
		_, err = b.opensLink(ctx, t, first, madeSecret)
		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.SetupNotOpen)
	})

	t.Run("somebody who is suspended", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)
		_, err := b.s.SuspendMember(ctx, acme.ID, userID)
		require.NoError(t, err)

		_, err = b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "alice@acme.example"})

		require.NoError(t, err)
		assert.Equal(t, identity.PlaceSuspended, b.place(ctx, t, acme.ID, userID).Status)
	})

	t.Run("somebody who is a guest elsewhere", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		beta := b.company(ctx, t, "Beta")
		userID := b.aliceIn(ctx, t, acme.ID)
		b.joins(ctx, t, beta.ID, userID, identity.RoleGuest)

		_, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "alice@acme.example"})

		require.NoError(t, err)
		assert.Nil(t, b.place(ctx, t, beta.ID, userID))
		assert.NotNil(t, b.place(ctx, t, acme.ID, userID))
	})

	t.Run("the relay refuses the mail", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)
		b.refuses["now"] = errors.New("the relay is down")

		reset, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "alice@acme.example"})

		require.NoError(t, err)
		assert.Equal(t, MailFailed, reset.Mail)
		assert.Equal(t, identity.StatusInvited, b.account(ctx, t, userID).Status)
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		userID := b.aliceIn(ctx, t, acme.ID)

		errs := madeAtOnce(2, func(int) error {
			_, err := b.s.ResetAccount(ctx, ToReset{TenantID: acme.ID, UserID: userID, Delivery: "alice@acme.example"})
			return err
		})

		require.NoError(t, errors.Join(errs...))
		assert.Len(t, b.openSetups(ctx, t, acme.ID, userID), 1)
	})
}

func TestResetAccountIsRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change func(ctx context.Context, t *testing.T, b *madeBench, p *ToReset)
		code   connect.Code
		reason refusal.Reason
	}{
		"themself": {
			change: func(ctx context.Context, _ *testing.T, _ *madeBench, p *ToReset) {
				p.UserID = identity.CallerOf(ctx).UserID
			},
			code: connect.CodeInvalidArgument, reason: refusal.MemberIsCaller,
		},
		"a link and a code": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, p *ToReset) { p.HandOver = true },
			code:   connect.CodeInvalidArgument, reason: refusal.MadeDeliveryElsewhere,
		},
		"neither": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, p *ToReset) { p.Delivery = "" },
			code:   connect.CodeInvalidArgument, reason: refusal.MadeDeliveryElsewhere,
		},
		"to no address": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, p *ToReset) { p.Delivery = "nowhere" },
			code:   connect.CodeInvalidArgument, reason: refusal.MadeDeliveryElsewhere,
		},
		"to an address the company keeps for nobody": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, p *ToReset) {
				t.Helper()
				b.keepsForNobody(ctx, t, p.TenantID, "info@acme.example")
				p.Delivery = "info@acme.example"
			},
			code: connect.CodeFailedPrecondition, reason: refusal.AddressKept,
		},
		"nobody": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, p *ToReset) { p.UserID = "" },
			code:   connect.CodeNotFound, reason: refusal.MadeAccountUnknown,
		},
		"an account a person made": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, p *ToReset) {
				t.Helper()
				p.UserID = b.person(ctx, t, "Bob", "bob@acme.example")
				b.joins(ctx, t, p.TenantID, p.UserID, identity.RoleMember)
			},
			code: connect.CodeNotFound, reason: refusal.MadeAccountUnknown,
		},
		"an account of another company": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, p *ToReset) {
				t.Helper()
				beta := b.company(ctx, t, "Beta")
				b.write(ctx, t, `UPDATE users SET managed_by_tenant_id = $2 WHERE project_id = $1 AND id = $3`, beta.ID, p.UserID)
			},
			code: connect.CodeNotFound, reason: refusal.MadeAccountUnknown,
		},
		"removed": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, p *ToReset) {
				t.Helper()
				require.NoError(t, b.s.End(ctx, p.TenantID, p.UserID))
			},
			code: connect.CodeNotFound, reason: refusal.MadeAccountUnknown,
		},
		"a place that never began": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, p *ToReset) {
				t.Helper()
				b.placed(ctx, t, p.TenantID, p.UserID, identity.PlacePending)
			},
			code: connect.CodeNotFound, reason: refusal.MadeAccountUnknown,
		},
		"a link to a mailbox that opens with this login": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, p *ToReset) {
				t.Helper()
				b.domain(ctx, t, p.TenantID, "boxes.example", madeBehindLogin)
				p.Delivery = "alice@boxes.example"
			},
			code: connect.CodeInvalidArgument, reason: refusal.MailboxBehindLogin,
		},
		"by hand, where they once proved a number": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, p *ToReset) {
				t.Helper()
				b.gives(ctx, t, p.UserID, identity.KindPhone, "+15550100", func(*identity.Identifier) {})
				p.Delivery, p.HandOver = "", true
			},
			code: connect.CodeFailedPrecondition, reason: refusal.MadeCodeForProved,
		},
		"no mail": {
			change: func(_ context.Context, _ *testing.T, b *madeBench, _ *ToReset) { b.noMail = true },
			code:   connect.CodeFailedPrecondition, reason: refusal.MailNotSetUp,
		},
		"too many went there": {
			change: func(_ context.Context, _ *testing.T, b *madeBench, _ *ToReset) {
				b.namesMost = 1
				b.asked["reset:alice@acme.example"] = 1
			},
			code: connect.CodeResourceExhausted, reason: refusal.RateLimited,
		},
		"such accounts are not admitted any more": {
			change: func(_ context.Context, _ *testing.T, b *madeBench, _ *ToReset) { b.notAdmitted = true },
			code:   connect.CodeFailedPrecondition, reason: refusal.MadeAccountsNotAdmitted,
		},
		"the company let its domain go": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, p *ToReset) {
				t.Helper()
				gone, err := b.domains.Delete(ctx, p.TenantID+"-acme.example")
				require.NoError(t, err)
				require.True(t, gone)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.MadeAccountRefused,
		},
		"the last owner of another company": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, p *ToReset) {
				t.Helper()
				b.joins(ctx, t, b.company(ctx, t, "Beta").ID, p.UserID, identity.RoleOwner)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.MemberLastOwner,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, _ := newMadeCompany(t)
			userID := b.aliceIn(ctx, t, acme.ID)
			p := ToReset{TenantID: acme.ID, UserID: userID, Delivery: "alice@acme.example"}
			tt.change(ctx, t, b, &p)

			_, err := b.s.ResetAccount(ctx, p)

			madeRefusedFor(t, err, tt.code, tt.reason)
			assert.Equal(t, "hash of "+madeSecret, b.account(ctx, t, userID).PasswordHash)
			assert.Empty(t, b.mails(accountReset))
			assert.Empty(t, b.noted("sessions", userID, accountReset))
		})
	}
}

func TestClearAccount(t *testing.T) {
	t.Parallel()

	t.Run("all that signs in goes", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, ownerID := newMadeCompany(t)
		beta := b.company(ctx, t, "Beta")
		userID := b.aliceIn(ctx, t, acme.ID)
		b.gives(ctx, t, userID, identity.KindEmail, "alice@mail.example", func(*identity.Identifier) {})
		b.gives(ctx, t, userID, identity.KindPhone, "+15550100", func(*identity.Identifier) {})
		b.gives(ctx, t, userID, identity.KindProvider, "subject-1", func(i *identity.Identifier) { i.Source = "provider.example" })
		b.joins(ctx, t, beta.ID, userID, identity.RoleGuest)

		err := b.db.InTx(madeAs(ctx, ownerID), func(ctx context.Context) error {
			return b.s.clear(ctx, b.account(ctx, t, userID), acme.ID, ownerID)
		})

		require.NoError(t, err)
		assert.Equal(t, []string{"email alice@acme.example", "username alice@acme.example"}, b.values(ctx, t, userID))
		u := b.account(ctx, t, userID)
		assert.Equal(t, identity.StatusInvited, u.Status)
		assert.Empty(t, u.PasswordHash)
		assert.Nil(t, b.place(ctx, t, beta.ID, userID))
		assert.Equal(t, identity.PlaceActive, b.place(ctx, t, acme.ID, userID).Status)
		assert.Equal(t, []string{accountReset}, b.noted("sessions", userID))
		assert.Equal(t, []string{userID}, b.noted("attached"), "what is attached for any company goes")
		assert.Equal(t, []string{userID}, b.noted("keys", beta.ID), "the keys they added at the other company go")
		assert.Empty(t, b.noted("keys", acme.ID))
		assert.Equal(t, []string{"system"}, b.noted("signed", beta.ID), "the other company does not read whose admin did it")
		assert.Len(t, b.noted("app_passwords"), 5)
		assert.Len(t, b.noted("void"), 5)
		mails := b.mails(accountReset)
		require.Len(t, mails, 1)
		assert.Equal(t, userID, mails[0].about.UserID)
		assert.Equal(t, acme.ID, mails[0].about.TenantID)
	})

	t.Run("the last owner of another company", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, ownerID := newMadeCompany(t)
		beta := b.company(ctx, t, "Beta")
		userID := b.aliceIn(ctx, t, acme.ID)
		b.joins(ctx, t, beta.ID, userID, identity.RoleOwner)
		b.write(ctx, t, `UPDATE tenants SET name = 'Beta of nobody else' WHERE project_id = $1 AND id = $2`, beta.ID)

		err := b.db.InTx(ctx, func(ctx context.Context) error {
			return b.s.clear(ctx, b.account(ctx, t, userID), acme.ID, ownerID)
		})

		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.NotContains(t, err.Error(), "Beta", "the admin here may not know of the other company")
		assert.Equal(t, identity.StatusActive, b.account(ctx, t, userID).Status)
		assert.Empty(t, b.noted("sessions", userID, accountReset))
	})

	t.Run("something fails on the way", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, ownerID := newMadeCompany(t)
		beta := b.company(ctx, t, "Beta")
		userID := b.aliceIn(ctx, t, acme.ID)
		b.joins(ctx, t, beta.ID, userID, identity.RoleGuest)
		for _, step := range []string{"tell", "left", "start_again"} {
			broken := errors.New("it cannot be written")
			b.refuses[step] = broken
			err := b.db.InTx(ctx, func(ctx context.Context) error {
				return b.s.clear(ctx, b.account(ctx, t, userID), acme.ID, ownerID)
			})
			require.ErrorIs(t, err, broken, step)
			delete(b.refuses, step)
		}
		assert.Equal(t, identity.StatusActive, b.account(ctx, t, userID).Status)
	})
}

func TestAddressAtWork(t *testing.T) {
	t.Parallel()
	domains := []identity.Domain{
		{ID: "1", Domain: "acme.example", Status: "verified"},
		{ID: "2", Domain: "waits.example", Status: "pending"},
	}
	email := func(address string, main bool) identity.Identifier {
		return identity.Identifier{Kind: identity.KindEmail, Address: address, IsMain: main}
	}
	for name, tt := range map[string]struct {
		ids     []identity.Identifier
		address string
	}{
		"its only one":    {[]identity.Identifier{email("alice@mail.example", true), email("alice@acme.example", false)}, "alice@acme.example"},
		"the main of two": {[]identity.Identifier{email("a.ames@acme.example", false), email("alice@acme.example", true)}, "alice@acme.example"},
		"the first of two": {
			[]identity.Identifier{email("a.ames@acme.example", false), email("alice@acme.example", false)}, "a.ames@acme.example",
		},
		"not verified": {[]identity.Identifier{email("alice@waits.example", true)}, ""},
		"a username is no address": {
			[]identity.Identifier{{Kind: identity.KindUsername, Address: "alice@acme.example", IsMain: true}}, "",
		},
		"none": {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.address, addressAtWork(tt.ids, domains))
		})
	}
}

func TestDeliverable(t *testing.T) {
	t.Parallel()
	domains := []identity.Domain{
		{ID: "1", Domain: "acme.example", Status: "verified"},
		{ID: "2", Domain: "acme.test", Status: "verified", AliasOfDomainID: "1"},
		{ID: "3", Domain: "waits.example", Status: "pending"},
	}
	ids := []identity.Identifier{
		{Kind: identity.KindEmail, Address: "alice@mail.example", ProvedAtMs: madeNow},
		{Kind: identity.KindEmail, Address: "alice@other.example"},
		{Kind: identity.KindProvider, Address: "alice@provider.example", ProvedAtMs: madeNow},
	}
	for name, tt := range map[string]struct {
		address string
		may     bool
	}{
		"its own, proved":              {"alice@mail.example", true},
		"its own, with a plus part":    {"alice+work@mail.example", true},
		"one it never proved":          {"alice@other.example", false},
		"one a provider only named":    {"alice@provider.example", false},
		"on the domain":                {"olive@acme.example", true},
		"on another name of it":        {"olive@acme.test", true},
		"on a domain not verified yet": {"olive@waits.example", false},
		"anywhere else":                {"mallory@elsewhere.example", false},
		"nowhere":                      {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.may, deliverable(tt.address, ids, domains))
		})
	}
}

func TestUnreached(t *testing.T) {
	t.Parallel()
	domains := []identity.Domain{
		{Domain: "acme.example", Status: domainVerified},
		{Domain: "boxes.example", Status: domainVerified, MailboxesHere: true},
		{Domain: "waits.example", Status: "pending", MailboxesHere: true},
	}
	address := func(domain string) identity.Identifier {
		return identity.Identifier{Kind: identity.KindEmail, Domain: domain, ProvedAtMs: 1}
	}
	boxes, phone := address("boxes.example"), identity.Identifier{Kind: identity.KindPhone, ProvedAtMs: 1}
	for name, tt := range map[string]struct {
		ids       []identity.Identifier
		unreached bool
	}{
		"nothing":               {nil, true},
		"a username only":       {[]identity.Identifier{{Kind: identity.KindUsername, ProvedAtMs: madeNow}}, true},
		"an address not proved": {[]identity.Identifier{{Kind: identity.KindEmail}, {Kind: identity.KindUsername}}, true},
		"one of two proved":     {[]identity.Identifier{{Kind: identity.KindEmail}, address("example.com")}, false},
		"a phone":               {[]identity.Identifier{phone}, false},
		"a sign-in at a provider": {
			[]identity.Identifier{{Kind: identity.KindProvider, ProvedAtMs: 1}}, false,
		},
		"on the company's domain":                  {[]identity.Identifier{address("acme.example")}, false},
		"a mailbox that opens with this login":     {[]identity.Identifier{boxes}, true},
		"that, by the company's own sign-in":       {[]identity.Identifier{boxes, {Kind: identity.KindCompany, Domain: "boxes.example", ProvedAtMs: 1}}, true},
		"that, and a phone":                        {[]identity.Identifier{boxes, phone}, false},
		"on a domain that the company has not yet": {[]identity.Identifier{address("waits.example")}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.unreached, unreached(tt.ids, domains))
		})
	}
}
