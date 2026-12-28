package member

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// newMadeCompany is a bench with a company that has verified acme.example, and a call that its owner makes.
func newMadeCompany(t *testing.T) (b *madeBench, ctx context.Context, acme identity.Tenant, ownerID string) {
	t.Helper()
	b, ctx = newMadeBench(t)
	acme = b.company(ctx, t, "Acme", "acme.example")
	ownerID = b.person(ctx, t, "Olive", "olive@acme.example")
	b.joins(ctx, t, acme.ID, ownerID, identity.RoleOwner)
	return b, madeAs(ctx, ownerID), acme, ownerID
}

// madeFor asks for alice@acme.example, with a link that goes to where Alice reads mail now.
func madeFor(tenantID string) ToInvite {
	return ToInvite{
		TenantID: tenantID, Email: "alice@mail.example", Role: identity.RoleMember, DisplayName: "Alice Ames",
		Username: "alice", Domain: "acme.example",
	}
}

// madeCount says how many accounts a company made.
func (b *madeBench) madeCount(ctx context.Context, t *testing.T, tenantID string) int {
	t.Helper()
	var n int
	row := b.db.QueryRow(ctx, `SELECT count(*) FROM users WHERE project_id = $1 AND managed_by_tenant_id = $2`,
		identity.ProjectOf(ctx).ID, tenantID)
	require.NoError(t, row.Scan(&n))
	return n
}

// openSetups returns the open links and codes that set up an account.
func (b *madeBench) openSetups(ctx context.Context, t *testing.T, tenantID, userID string) []identity.TenantInvitation {
	t.Helper()
	all, err := b.d.TenantInvitations.List(ctx, identity.ProjectOf(ctx).ID, tenantID)
	require.NoError(t, err)
	var open []identity.TenantInvitation
	for _, inv := range all {
		if inv.UserID == userID && inv.Status == identity.InvitationPending {
			open = append(open, inv)
		}
	}
	return open
}

// madeWhy returns the contract's word for why an account was not made.
func madeWhy(t *testing.T, err error) identitypb.ManagedAccountRefusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	details, ok := refused.Detail.(*identitypb.ManagedAccountRefusedDetails)
	require.True(t, ok, "the refusal says nothing of why")
	return details.GetReason()
}

// madeLine returns what the last line about an account to make says.
func (b *madeBench) madeLine(t *testing.T, invitationID string) map[string]string {
	t.Helper()
	said := map[string]string{}
	for _, line := range b.linesOf("member_changed") {
		if line.Target == invitationID {
			require.NoError(t, json.Unmarshal(line.Details, &said))
		}
	}
	return said
}

func TestMakeAccount(t *testing.T) {
	t.Parallel()

	t.Run("a free name", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, ownerID := newMadeCompany(t)

		made, err := b.s.makeAccount(ctx, madeFor(acme.ID))

		require.NoError(t, err)
		assert.Equal(t, MailSent, made.Mail)
		assert.Empty(t, made.Token, "the admin is never given the link")
		inv := made.Invitation
		assert.Equal(t, "alice@acme.example", inv.Email)
		assert.Equal(t, "alice@mail.example", inv.DeliveryEmail)
		assert.Equal(t, ownerID, inv.InvitedBy)
		assert.Equal(t, identity.InvitationPending, inv.Status)
		assert.Equal(t, madeNow+7*madeDay, inv.ExpiresAtMs)
		assert.True(t, inv.TokenOnlyInEmail)
		assert.False(t, inv.HandedOver)

		u := b.account(ctx, t, inv.UserID)
		assert.Equal(t, identity.StatusInvited, u.Status)
		assert.Equal(t, acme.ID, u.ManagedByTenantID)
		assert.Equal(t, "Alice Ames", u.Name)
		assert.Zero(t, u.SetUpAtMs)
		assert.Equal(t, u.SetupEpoch, inv.SetupEpoch)
		assert.Equal(t, []string{"email alice@acme.example", "username alice@acme.example"}, b.values(ctx, t, u.ID))

		place := b.place(ctx, t, acme.ID, u.ID)
		require.NotNil(t, place)
		assert.Equal(t, identity.PlaceActive, place.Status)
		assert.Equal(t, identity.RoleMember, place.Role)
		assert.Equal(t, identity.ByAdding, place.Source)

		mails := b.mails(setUpMail)
		require.Len(t, mails, 1)
		assert.Equal(t, "alice@mail.example", mails[0].about.Typed)
		assert.Equal(t, inv.TokenHash, tokenHash(mails[0].secret["link"]))
		line := b.madeLine(t, inv.ID)
		assert.Equal(t, u.ID, line["account"])
		assert.Equal(t, "false", line["again"])
	})

	t.Run("on another name of the domain", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		b.aliases["acme.test"] = "acme.example"
		b.domain(ctx, t, acme.ID, "acme.test", func(d *identity.Domain) { d.AliasOfDomainID = acme.ID + "-acme.example" })
		p := madeFor(acme.ID)
		p.Domain = "acme.test"

		made, err := b.s.makeAccount(ctx, p)

		require.NoError(t, err)
		assert.Equal(t, "alice@acme.test", made.Invitation.Email)
		_, err = b.s.makeAccount(ctx, madeFor(acme.ID))
		require.NoError(t, err)
		assert.Equal(t, 1, b.madeCount(ctx, t, acme.ID), "both names are one account")
	})

	t.Run("again, before it was set up", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		first, err := b.s.makeAccount(ctx, madeFor(acme.ID))
		require.NoError(t, err)
		link := b.lastLink(t, setUpMail)
		p := madeFor(acme.ID)
		p.DisplayName, p.Role = "Another Name", identity.RoleAdmin

		again, err := b.s.makeAccount(ctx, p)

		require.NoError(t, err)
		assert.Equal(t, first.Invitation.UserID, again.Invitation.UserID)
		assert.Equal(t, "Alice Ames", b.account(ctx, t, again.Invitation.UserID).Name)
		assert.Equal(t, identity.RoleMember, b.place(ctx, t, acme.ID, again.Invitation.UserID).Role)
		assert.Equal(t, identity.RoleMember, again.Invitation.Role)
		open := b.openSetups(ctx, t, acme.ID, again.Invitation.UserID)
		require.Len(t, open, 1)
		assert.Equal(t, again.Invitation.ID, open[0].ID)
		_, err = b.s.setUpByLink(ctx, first.Invitation, ToSignUp{Token: link, Password: madeSecret})
		madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.SetupNotOpen)
		line := b.madeLine(t, again.Invitation.ID)
		assert.Equal(t, "true", line["again"])
		assert.Equal(t, "false", line["delivery_changed"])
	})

	t.Run("again, to another mailbox", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		_, err := b.s.makeAccount(ctx, madeFor(acme.ID))
		require.NoError(t, err)
		p := madeFor(acme.ID)
		p.Email = "alice@elsewhere.example"

		again, err := b.s.makeAccount(ctx, p)

		require.NoError(t, err)
		assert.Equal(t, "alice@elsewhere.example", again.Invitation.DeliveryEmail)
		assert.Equal(t, "true", b.madeLine(t, again.Invitation.ID)["delivery_changed"])
	})

	t.Run("again, for somebody who was removed before they set it up", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		first, err := b.s.makeAccount(ctx, madeFor(acme.ID))
		require.NoError(t, err)
		require.NoError(t, b.s.End(ctx, acme.ID, first.Invitation.UserID))

		again, err := b.s.makeAccount(ctx, madeFor(acme.ID))

		require.NoError(t, err)
		assert.Equal(t, first.Invitation.UserID, again.Invitation.UserID)
		place := b.place(ctx, t, acme.ID, again.Invitation.UserID)
		require.NotNil(t, place)
		assert.Equal(t, identity.PlaceActive, place.Status)
	})

	t.Run("again, for an owner", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		first, err := b.s.makeAccount(ctx, madeFor(acme.ID))
		require.NoError(t, err)
		_, err = b.s.SetRole(ctx, acme.ID, first.Invitation.UserID, identity.RoleOwner, nil)
		require.NoError(t, err)
		adminID := b.person(ctx, t, "Adam", "adam@acme.example")
		b.joins(ctx, t, acme.ID, adminID, identity.RoleAdmin)

		_, err = b.s.makeAccount(madeAs(ctx, adminID), madeFor(acme.ID))
		assert.Equal(t, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT, madeWhy(t, err))

		again, err := b.s.makeAccount(ctx, madeFor(acme.ID))
		require.NoError(t, err)
		assert.Equal(t, identity.RoleOwner, again.Invitation.Role)
	})

	t.Run("again, after it was set up", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		made, err := b.s.makeAccount(ctx, madeFor(acme.ID))
		require.NoError(t, err)
		assert.Zero(t, b.made(made.Invitation.UserID), "the product hears of an account once it is set up")
		_, err = b.s.setUpByLink(ctx, made.Invitation, ToSignUp{Password: madeSecret})
		require.NoError(t, err)
		assert.Equal(t, 1, b.made(made.Invitation.UserID))

		_, err = b.s.makeAccount(ctx, madeFor(acme.ID))

		madeRefusedFor(t, err, connect.CodeAlreadyExists, refusal.MadeAccountRefused)
		assert.Equal(t, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT, madeWhy(t, err))
		assert.Len(t, b.mails(setUpMail), 1)
	})

	t.Run("a name somebody else has", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		beta := b.company(ctx, t, "Beta", "beta.example")
		b.person(ctx, t, "Alice", "alice@acme.example")
		bobID := b.person(ctx, t, "Bob", "bob@acme.example")
		b.write(ctx, t, `UPDATE users SET managed_by_tenant_id = $2 WHERE project_id = $1 AND id = $3`, beta.ID, bobID)

		for _, name := range []string{"alice", "bob"} {
			p := madeFor(acme.ID)
			p.Username = name
			_, err := b.s.makeAccount(ctx, p)
			madeRefusedFor(t, err, connect.CodeAlreadyExists, refusal.MadeAccountRefused)
			assert.Equal(t, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_ADDRESS_UNAVAILABLE, madeWhy(t, err), name)
		}
		assert.Empty(t, b.mails(setUpMail))
	})

	t.Run("a name somebody took after it was looked at", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		b.refuses["make"] = identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Another account has this address.")

		_, err := b.s.makeAccount(ctx, madeFor(acme.ID))

		assert.Equal(t, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_ADDRESS_UNAVAILABLE, madeWhy(t, err))
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		adminID := b.person(ctx, t, "Adam", "adam@acme.example")
		b.joins(ctx, t, acme.ID, adminID, identity.RoleAdmin)
		by := []context.Context{ctx, madeAs(ctx, adminID)}
		made := make([]Invited, len(by))

		errs := madeAtOnce(len(by), func(i int) error {
			var err error
			made[i], err = b.s.makeAccount(by[i], madeFor(acme.ID))
			return err
		})

		require.NoError(t, errors.Join(errs...))
		assert.Equal(t, made[0].Invitation.UserID, made[1].Invitation.UserID)
		assert.Equal(t, 1, b.madeCount(ctx, t, acme.ID))
		assert.Len(t, b.openSetups(ctx, t, acme.ID, made[0].Invitation.UserID), 1)
	})

	t.Run("the same call twice", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		p := madeFor(acme.ID)
		p.RequestID, p.Request = "request-1", &identitypb.CreateTenantInvitationRequest{}
		first, err := b.s.makeAccount(ctx, p)
		require.NoError(t, err)

		again, err := b.s.makeAccount(ctx, p)

		require.NoError(t, err)
		assert.Equal(t, first.Invitation.ID, again.Invitation.ID)
		assert.Empty(t, again.Mail)
		assert.Len(t, b.mails(setUpMail), 1)
		assert.Len(t, b.openSetups(ctx, t, acme.ID, first.Invitation.UserID), 1)
	})

	t.Run("the relay refuses the mail", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		b.refuses["now"] = errors.New("the relay is down")

		made, err := b.s.makeAccount(ctx, madeFor(acme.ID))

		require.NoError(t, err)
		assert.Equal(t, MailFailed, made.Mail)
		assert.Len(t, b.openSetups(ctx, t, acme.ID, made.Invitation.UserID), 1, "it can be sent again")
	})
}

func TestMakeAccountIsRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, p *ToInvite)
		code   connect.Code
		reason refusal.Reason
	}{
		"a domain of nobody": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, _ identity.Tenant, p *ToInvite) {
				p.Domain = "beta.example"
			},
			code: connect.CodeFailedPrecondition, reason: refusal.MadeAccountRefused,
		},
		"a domain not verified yet": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, p *ToInvite) {
				t.Helper()
				b.domain(ctx, t, acme.ID, "beta.example", func(d *identity.Domain) { d.Status, d.VerifiedAtMs = "pending", 0 })
				p.Domain = "beta.example"
			},
			code: connect.CodeFailedPrecondition, reason: refusal.MadeAccountRefused,
		},
		"such accounts are not admitted": {
			change: func(_ context.Context, _ *testing.T, b *madeBench, _ identity.Tenant, _ *ToInvite) {
				b.notAdmitted = true
			},
			code: connect.CodeFailedPrecondition, reason: refusal.MadeAccountsNotAdmitted,
		},
		"a company somebody made for themself": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ *ToInvite) {
				t.Helper()
				b.write(ctx, t, `UPDATE tenants SET created_by = 'somebody' WHERE project_id = $1 AND id = $2`, acme.ID)
			},
			code: connect.CodeFailedPrecondition, reason: refusal.MadeAccountsNotAdmitted,
		},
		"no mail": {
			change: func(_ context.Context, _ *testing.T, b *madeBench, _ identity.Tenant, _ *ToInvite) { b.noMail = true },
			code:   connect.CodeFailedPrecondition, reason: refusal.MailNotSetUp,
		},
		"a name that is no username": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, _ identity.Tenant, p *ToInvite) { p.Username = "al" },
			code:   connect.CodeInvalidArgument, reason: refusal.MadeAccountInvalid,
		},
		"a name that makes no address": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, _ identity.Tenant, p *ToInvite) {
				p.Username = "alice+home"
			},
			code: connect.CodeInvalidArgument, reason: refusal.MadeAccountInvalid,
		},
		"a display name of two lines": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, _ identity.Tenant, p *ToInvite) {
				p.DisplayName = "Alice\nAmes"
			},
			code: connect.CodeInvalidArgument, reason: refusal.MadeAccountInvalid,
		},
		"as an owner": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, _ identity.Tenant, p *ToInvite) {
				p.Role = identity.RoleOwner
			},
			code: connect.CodeInvalidArgument, reason: refusal.InvitationRoleInvalid,
		},
		"nowhere to send the link": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, _ identity.Tenant, p *ToInvite) {
				p.Email = "nowhere"
			},
			code: connect.CodeInvalidArgument, reason: refusal.InvitationAddressInvalid,
		},
		"a day on which it ends": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, _ identity.Tenant, p *ToInvite) {
				p.Role, p.EndsAtMs = identity.RoleGuest, madeNow+madeDay
			},
			code: connect.CodeInvalidArgument, reason: refusal.InvitationEndInvalid,
		},
		"a list keeps the address out": {
			change: func(_ context.Context, _ *testing.T, b *madeBench, _ identity.Tenant, _ *ToInvite) {
				b.refuses["given alice@acme.example"] = identity.Refuse(connect.CodePermissionDenied, refusal.IdentifierInvalid, "Not here.")
			},
			code: connect.CodeAlreadyExists, reason: refusal.MadeAccountRefused,
		},
		"a link to a mailbox that opens with this login": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, p *ToInvite) {
				t.Helper()
				b.domain(ctx, t, acme.ID, "boxes.example", madeBehindLogin)
				p.Email = "alice@boxes.example"
			},
			code: connect.CodeInvalidArgument, reason: refusal.MailboxBehindLogin,
		},
		"its reader reported the company": {
			change: func(_ context.Context, _ *testing.T, b *madeBench, _ identity.Tenant, _ *ToInvite) {
				b.refuses["invite alice@mail.example"] = identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationTooMany, "Not now.")
			},
			code: connect.CodeFailedPrecondition, reason: refusal.InvitationTooMany,
		},
		"a limit is reached": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ *ToInvite) {
				t.Helper()
				b.limits.PerTenant = 1
				before := madeFor(acme.ID)
				before.Username = "bob"
				_, err := b.s.makeAccount(ctx, before)
				require.NoError(t, err)
			},
			code: connect.CodeResourceExhausted, reason: refusal.InvitationTooMany,
		},
		"a company that is suspended": {
			change: func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, _ *ToInvite) {
				t.Helper()
				b.turns(ctx, t, acme.ID, "suspended")
			},
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
		"no such company": {
			change: func(_ context.Context, _ *testing.T, _ *madeBench, _ identity.Tenant, p *ToInvite) {
				p.TenantID = "none"
			},
			code: connect.CodePermissionDenied, reason: refusal.TenantNotMember,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, _ := newMadeCompany(t)
			p := madeFor(acme.ID)
			tt.change(ctx, t, b, acme, &p)
			accounts, mails := b.madeCount(ctx, t, acme.ID), len(b.mails(setUpMail))

			_, err := b.s.makeAccount(ctx, p)

			madeRefusedFor(t, err, tt.code, tt.reason)
			assert.Equal(t, accounts, b.madeCount(ctx, t, acme.ID))
			assert.Len(t, b.mails(setUpMail), mails)
		})
	}
}

func TestAdmits(t *testing.T) {
	t.Parallel()
	broken := errors.New("the settings cannot be read")
	for name, tt := range map[string]struct {
		world   *madeWorld
		company identity.Tenant
		why     identitypb.ManagedAccountRefusal
		err     error
	}{
		"admitted": {world: &madeWorld{}, company: identity.Tenant{ID: "acme"}},
		"the project or the host says no": {
			world: &madeWorld{notAdmitted: true}, why: identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_POLICY,
		},
		"a company somebody made for themself": {
			world: &madeWorld{}, company: identity.Tenant{CreatedBy: "somebody"}, why: identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_POLICY,
		},
		"the same, where the project lets them": {
			world: &madeWorld{selfAdmit: true}, company: identity.Tenant{CreatedBy: "somebody"},
		},
		"nobody knows": {world: &madeWorld{refuses: map[string]error{"admits": broken}}, err: broken},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := New(Deps{Access: &madeAccess{madeWorld: tt.world}})
			err := s.admits(t.Context(), tt.company)
			switch {
			case tt.err != nil:
				require.ErrorIs(t, err, tt.err)
			case tt.why != 0:
				madeRefusedFor(t, err, connect.CodeFailedPrecondition, refusal.MadeAccountsNotAdmitted)
				assert.Equal(t, tt.why, madeWhy(t, err))
			default:
				require.NoError(t, err)
			}
		})
	}
}

func TestDirectoryMakes(t *testing.T) {
	t.Parallel()
	b, ctx := newMadeBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	b.write(ctx, t, `UPDATE tenants SET created_by = 'somebody' WHERE project_id = $1 AND id = $2`, beta.ID)

	for name, want := range map[string]bool{acme.ID: true, beta.ID: false, "nobody's": false} {
		makes, err := b.s.DirectoryMakes(ctx, name)
		require.NoError(t, err, name)
		assert.Equal(t, want, makes, name)
	}

	b.refuses["directory_accounts"] = errors.New("the settings cannot be read")
	_, err := b.s.DirectoryMakes(ctx, acme.ID)
	require.ErrorIs(t, err, b.refuses["directory_accounts"])
}

func TestCheckAddresses(t *testing.T) {
	t.Parallel()
	wants := func(names ...string) []Wanted {
		wanted := make([]Wanted, len(names))
		for i, name := range names {
			wanted[i] = Wanted{Username: name, Domain: "acme.example"}
		}
		return wanted
	}

	t.Run("each answer, in the order asked", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		beta := b.company(ctx, t, "Beta")
		_, err := b.s.makeAccount(ctx, madeFor(acme.ID))
		require.NoError(t, err)
		b.person(ctx, t, "Bob", "bob@acme.example")
		carolID := b.person(ctx, t, "Carol", "carol@acme.example")
		b.write(ctx, t, `UPDATE users SET managed_by_tenant_id = $2 WHERE project_id = $1 AND id = $3`, beta.ID, carolID)
		wanted := wants("zoe", "alice", "bob", "carol", "a..b", "Zoe")
		wanted = append(wanted, Wanted{Username: "zoe", Domain: "beta.example"})

		checked, err := b.s.CheckAddresses(ctx, acme.ID, wanted)

		require.NoError(t, err)
		assert.Equal(t, []Checked{
			{Address: "zoe@acme.example", Status: NameFree},
			{Address: "alice@acme.example", Status: NameOurs},
			{Address: "bob@acme.example", Status: NameUnavailable},
			{Address: "carol@acme.example", Status: NameUnavailable},
			{Status: NameInvalid},
			{Address: "zoe@acme.example", Status: NameFree},
			{Address: "zoe@beta.example", Status: NameUnverified},
		}, checked)
		assert.Equal(t, len(wanted), b.spent("names:"+acme.ID))
	})

	t.Run("too many and none", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		hundred := make([]string, checkedMost)
		for i := range hundred {
			hundred[i] = "name" + strings.Repeat("x", i%20)
		}

		checked, err := b.s.CheckAddresses(ctx, acme.ID, wants(hundred...))
		require.NoError(t, err)
		assert.Len(t, checked, checkedMost)

		_, err = b.s.CheckAddresses(ctx, acme.ID, wants(append(hundred, "alice")...))
		madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.MadeAccountInvalid)
		_, err = b.s.CheckAddresses(ctx, acme.ID, nil)
		madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.MadeAccountInvalid)
		assert.Equal(t, checkedMost, b.spent("names:"+acme.ID))
	})

	t.Run("the budget is spent", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		b.namesMost = 3

		_, err := b.s.CheckAddresses(ctx, acme.ID, wants("alice", "bob"))
		require.NoError(t, err)
		checked, err := b.s.CheckAddresses(ctx, acme.ID, wants("carol", "dave"))

		madeRefusedFor(t, err, connect.CodeResourceExhausted, refusal.RateLimited)
		assert.Empty(t, checked)
	})

	t.Run("not admitted", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newMadeCompany(t)
		b.notAdmitted = true

		_, err := b.s.CheckAddresses(ctx, acme.ID, wants("alice"))

		assert.Equal(t, identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_POLICY, madeWhy(t, err))
		assert.Zero(t, b.spent("names:"+acme.ID))
	})

	t.Run("no such company", func(t *testing.T) {
		t.Parallel()
		b, ctx, _, _ := newMadeCompany(t)
		_, err := b.s.CheckAddresses(ctx, "none", wants("alice"))
		madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.TenantNotMember)
	})
}

func TestNameState(t *testing.T) {
	t.Parallel()
	b, ctx, acme, _ := newMadeCompany(t)
	beta := b.company(ctx, t, "Beta", "beta.example")
	b.aliases["acme.test"] = "acme.example"
	b.domain(ctx, t, acme.ID, "acme.test", func(d *identity.Domain) { d.AliasOfDomainID = acme.ID + "-acme.example" })
	b.domain(ctx, t, acme.ID, "waits.example", func(d *identity.Domain) { d.Status, d.VerifiedAtMs = "pending", 0 })
	made, err := b.s.makeAccount(ctx, madeFor(acme.ID))
	require.NoError(t, err)
	theirs := b.person(ctx, t, "Bob", "bob@acme.example")
	b.joins(ctx, t, acme.ID, theirs, identity.RoleMember)
	carolID := b.person(ctx, t, "Carol", "carol@acme.example")
	b.write(ctx, t, `UPDATE users SET managed_by_tenant_id = $2 WHERE project_id = $1 AND id = $3`, beta.ID, carolID)
	daveID := b.person(ctx, t, "Dave", "dave@mail.example")
	b.gives(ctx, t, daveID, identity.KindEmail, "dave@acme.example", func(i *identity.Identifier) { i.Use = identity.ForRecovery })
	b.refuses["sign_up frank@acme.example"] = identity.Refuse(connect.CodePermissionDenied, refusal.DomainOfTheProduct, "Not here.")
	b.refuses["given erin@acme.example"] = identity.Refuse(connect.CodePermissionDenied, refusal.IdentifierInvalid, "Not here.")
	domains, err := b.d.Domains.Of(ctx, acme.ID)
	require.NoError(t, err)

	for name, tt := range map[string]struct {
		address string
		state   string
		holder  string
	}{
		"free":                              {address: "zoe@acme.example", state: NameFree},
		"free under another name":           {address: "zoe@acme.test", state: NameFree},
		"one that nobody signs up with":     {address: "frank@acme.example", state: NameFree},
		"ours, waiting":                     {address: "alice@acme.example", state: NameOurs, holder: made.Invitation.UserID},
		"ours under another name":           {address: "alice@acme.test", state: NameOurs, holder: made.Invitation.UserID},
		"a member the company did not make": {address: "bob@acme.example", state: NameUnavailable},
		"another company's":                 {address: "carol@acme.example", state: NameUnavailable},
		"somebody recovers by it":           {address: "dave@acme.example", state: NameUnavailable},
		"a list keeps it out":               {address: "erin@acme.example", state: NameUnavailable},
		"a domain of another company":       {address: "zoe@beta.example", state: NameUnverified},
		"a person's, on another domain":     {address: "dave@mail.example", state: NameUnverified},
		"a domain not verified yet":         {address: "zoe@waits.example", state: NameUnverified},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			state, holder, err := b.s.nameState(ctx, acme.ID, domains, tt.address)
			require.NoError(t, err)
			assert.Equal(t, tt.state, state)
			if tt.holder == "" {
				assert.Nil(t, holder)
				return
			}
			require.NotNil(t, holder)
			assert.Equal(t, tt.holder, holder.ID)
		})
	}
}

func TestNameStateFails(t *testing.T) {
	t.Parallel()
	b, ctx, acme, _ := newMadeCompany(t)
	broken := errors.New("the lists cannot be read")
	b.refuses["given alice@acme.example"] = broken
	domains, err := b.d.Domains.Of(ctx, acme.ID)
	require.NoError(t, err)

	_, _, err = b.s.nameState(ctx, acme.ID, domains, "alice@acme.example")

	require.ErrorIs(t, err, broken, "what could not be asked is not an answer")
}

func TestWantedAddress(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		wanted  Wanted
		address string
	}{
		"plain":                  {Wanted{"alice", "acme.example"}, "alice@acme.example"},
		"capitals and spaces":    {Wanted{" Alice.Ames ", " ACME.example."}, "alice.ames@acme.example"},
		"a plus part":            {Wanted{"alice+home", "acme.example"}, ""},
		"two dots":               {Wanted{"alice..ames", "acme.example"}, ""},
		"a dot at the end":       {Wanted{"alice.", "acme.example"}, ""},
		"an @ in the name":       {Wanted{"alice@acme.example", "acme.example"}, ""},
		"an @ in the domain":     {Wanted{"alice", "home@acme.example"}, ""},
		"a letter beyond ASCII":  {Wanted{"älice", "acme.example"}, ""},
		"a domain beyond ASCII":  {Wanted{"alice", "bücher.example"}, "alice@xn--bcher-kva.example"},
		"a domain without a dot": {Wanted{"alice", "acme"}, ""},
		"no name":                {Wanted{"", "acme.example"}, ""},
		"no domain":              {Wanted{"alice", ""}, ""},
		"64 characters":          {Wanted{strings.Repeat("a", 64), "acme.example"}, strings.Repeat("a", 64) + "@acme.example"},
		"65 characters":          {Wanted{strings.Repeat("a", 65), "acme.example"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			address, ok := wantedAddress(tt.wanted)
			assert.Equal(t, tt.address, address)
			assert.Equal(t, tt.address != "", ok)
		})
	}
}

func TestMadeRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		why    identitypb.ManagedAccountRefusal
		code   connect.Code
		reason refusal.Reason
	}{
		"ours":                       {identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT, connect.CodeAlreadyExists, refusal.MadeAccountRefused},
		"unavailable":                {identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_ADDRESS_UNAVAILABLE, connect.CodeAlreadyExists, refusal.MadeAccountRefused},
		"a domain that is not there": {identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED, connect.CodeFailedPrecondition, refusal.MadeAccountRefused},
		"not admitted":               {identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_POLICY, connect.CodeFailedPrecondition, refusal.MadeAccountsNotAdmitted},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := madeRefused(tt.why)
			madeRefusedFor(t, err, tt.code, tt.reason)
			assert.Equal(t, tt.why, madeWhy(t, err))
			assert.NotEmpty(t, err.Say)
		})
	}
}

func TestReadAs(t *testing.T) {
	t.Parallel()
	typed := identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationNameInvalid, "This is no name.")

	err := readAs(typed, refusal.MadeAccountInvalid)

	madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.MadeAccountInvalid)
	assert.Contains(t, err.Error(), "This is no name.")
	broken := errors.New("the database is gone")
	assert.Equal(t, broken, readAs(broken, refusal.MadeAccountInvalid))
}

func TestGivenIDs(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"a", "b"}, givenIDs("", "a", "", "b"))
	assert.Empty(t, givenIDs("", ""))
}

func TestMadeNames(t *testing.T) {
	t.Parallel()
	s := New(Deps{People: &madePeople{madeWorld: &madeWorld{}}})

	address, username, ok, err := s.madeNames(t.Context(), Wanted{Username: "Alice", Domain: "acme.example"})
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, identity.KindEmail, address.Kind)
	assert.Equal(t, "alice@acme.example", address.Address)
	assert.Equal(t, identity.KindUsername, username.Kind)
	assert.Equal(t, "alice@acme.example", username.Value)

	for _, wanted := range []Wanted{{Username: "al", Domain: "acme.example"}, {Username: "alice+home", Domain: "acme.example"}} {
		_, _, ok, err = s.madeNames(t.Context(), wanted)
		require.NoError(t, err)
		assert.False(t, ok, wanted.Username)
	}
}

func TestRefusedFor(t *testing.T) {
	t.Parallel()
	held := identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Another account has this name.")
	for name, tt := range map[string]struct {
		err  error
		want bool
	}{
		"for this":       {held, true},
		"wrapped":        {fmt.Errorf("making an account: %w", held), true},
		"for another":    {identity.Refuse(connect.CodeAlreadyExists, refusal.InvitationAddressHeld, "Held."), false},
		"no refusal":     {errors.New(held.Error()), false},
		"nothing failed": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, refusedFor(tt.err, refusal.IdentifierHeld))
		})
	}
}
