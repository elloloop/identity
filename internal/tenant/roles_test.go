package tenant

import (
	"context"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// rolesPlace is what a place lets its holder do, in words.
func rolesPlace(row identity.TenantMembership) string {
	return fmt.Sprintf("%s %s %v", row.Status, row.Role, row.Duties)
}

// rolesStands makes a place one of a role, in some state.
func rolesStands(status, role string, duties ...string) func(*identity.TenantMembership) {
	return func(row *identity.TenantMembership) {
		row.Status, row.Role, row.Duties = status, role, duties
		if status == identity.PlacePaused {
			row.PausedReason = identity.PausedNotTaken
		}
	}
}

// rolesNonHuman makes an account a non-human identity that alice owns, in the words of an UPDATE.
const rolesNonHuman = `identity_kind = 'non_human', owner_user_id = project_id || '-alice'`

// makes changes somebody's account. set is written in the test.
func (b *ruleBench) makes(ctx context.Context, t *testing.T, who ruleHuman, set string) {
	t.Helper()
	b.does(ctx, t, `UPDATE users SET `+set+` WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, who.ID)
}

func TestMayGovern(t *testing.T) {
	t.Parallel()
	for title, test := range map[string]struct {
		account identity.User
		want    bool
	}{
		"a person":                            {want: true},
		"an account a company made":           {account: identity.User{ManagedByTenantID: "acme"}, want: true},
		"an anonymous account":                {account: identity.User{IsAnonymous: true}},
		"a deactivated account":               {account: identity.User{Status: identity.StatusDeactivated}},
		"an account that waits to be deleted": {account: identity.User{Status: identity.StatusPendingDeletion}},
		"an account that was merged":          {account: identity.User{MergedIntoUserID: "bob"}},
		"a non-human identity":                {account: identity.User{Kind: identity.UserKindNonHuman}},
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, mayGovern(test.account))
		})
	}
}

func TestServiceStanding(t *testing.T) {
	t.Parallel()
	given := func(tenantID string) func(*identity.Identifier) {
		return func(row *identity.Identifier) { row.ProvedAtMs, row.OfferedByTenantID = 0, tenantID }
	}
	b, ctx := newRuleBench(t)
	acme := b.company(ctx, t, "acme", "acme.example")
	b.company(ctx, t, "beta", "beta.example")
	b.verified(ctx, t, acme, "acme-old.example", func(d *identity.Domain) {
		main, err := b.d.Domains.Control(ctx, "acme.example")
		require.NoError(t, err)
		d.AliasOfDomainID = main.ID
	})
	for name, test := range map[string]struct {
		address string
		change  func(*identity.Identifier)
		want    bool
	}{
		"proved":                                                   {"a@example.com", func(*identity.Identifier) {}, true},
		"proved, on a company's domain":                            {"b@beta.example", func(*identity.Identifier) {}, true},
		"given by the company that has it":                         {"c@acme.example", given(acme), true},
		"given on another name of it":                              {"d@acme-old.example", given(acme), true},
		"given by a company that has it no more, and another does": {"e@beta.example", given(acme), false},
		"given by a company, and nobody has the domain":            {"f@gone.example", given(acme), false},
		"given and proved, and another has the domain": {"g@beta.example", func(row *identity.Identifier) {
			row.OfferedByTenantID = acme
		}, true},
		"offered and not taken": {"h@acme.example", func(row *identity.Identifier) {
			given(acme)(row)
			row.State = identity.IdentifierOffered
		}, false},
		"that nobody proved or gave": {"i@acme.example", given(""), false},
		"to get the account back by": {"j@example.com", func(row *identity.Identifier) { row.Use = identity.ForRecovery }, false},
		"that is a phone":            {"+15550107", func(row *identity.Identifier) { row.Kind, row.Address = identity.KindPhone, "" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			who := b.human(ctx, t, "holder of "+test.address, "")
			row := b.address(ctx, t, who, test.address, test.change)
			stand, err := b.standing(ctx, who.ID)
			require.NoError(t, err)
			may, err := b.canGovern(ctx, identity.User{ID: who.ID})
			require.NoError(t, err)
			assert.Equal(t, test.want, may, "they can govern where they have an address")
			if !test.want {
				assert.Empty(t, stand)
				return
			}
			require.Len(t, stand, 1)
			assert.Equal(t, row.ID, stand[0].ID)
		})
	}

	t.Run("a fault while reading", func(t *testing.T) {
		who := b.human(ctx, t, "carol", "carol@acme.example")
		gone, cancel := context.WithCancel(ctx)
		cancel()
		stand, err := b.standing(gone, who.ID)
		require.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, stand)
		may, err := b.canGovern(gone, identity.User{ID: who.ID})
		require.ErrorIs(t, err, context.Canceled)
		assert.False(t, may)
	})
}

func TestCheckRole(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		userID, role string
		duties       []string
		says         string
	}{
		"an admin for everything":        {userID: "bob", role: identity.RoleAdmin},
		"an admin with every duty named": {userID: "bob", role: identity.RoleAdmin, duties: []string{"domains", "non_human", "people", "security"}},
		"a member":                       {userID: "bob", role: identity.RoleMember},
		"a guest":                        {userID: "bob", role: identity.RoleGuest},
		"nobody":                         {role: identity.RoleAdmin, says: "user_id is required"},
		"an owner":                       {userID: "bob", role: identity.RoleOwner, says: "hand the company over instead"},
		"no role":                        {userID: "bob", says: "role must be admin, member or guest"},
		"a role there is not":            {userID: "bob", role: "chief", says: "role must be admin, member or guest"},
		"duties for a member":            {userID: "bob", role: identity.RoleMember, duties: []string{"people"}, says: "only an admin has duties"},
		"a duty there is not":            {userID: "bob", role: identity.RoleAdmin, duties: []string{"billing", "people"}, says: "duties must be some of people"},
		"a duty twice":                   {userID: "bob", role: identity.RoleAdmin, duties: []string{"people", "people"}, says: "each named once"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := checkRole(test.userID, test.role, test.duties)
			if test.says == "" {
				assert.NoError(t, err)
				return
			}
			ruleRefused(t, err, connect.CodeInvalidArgument, refusal.TenantRequestInvalid, test.says)
		})
	}
}

func TestCheckFit(t *testing.T) {
	t.Parallel()
	accounts := []identity.User{{ID: "alice"}, {ID: "bob"}}
	onlyBob := func(_ context.Context, account identity.User) (bool, error) { return account.ID == "bob", nil }
	assert.NoError(t, checkFit(t.Context(), accounts, "bob", onlyBob))
	ruleRefused(t, checkFit(t.Context(), accounts, "alice", onlyBob),
		connect.CodeFailedPrecondition, refusal.RoleTargetUnfit, "has a proved address")
	ruleRefused(t, checkFit(t.Context(), accounts, "carol", onlyBob),
		connect.CodeNotFound, refusal.RoleTargetUnknown, "nobody with this user_id")
	fails := func(context.Context, identity.User) (bool, error) { return true, errRuleFault }
	require.ErrorIs(t, checkFit(t.Context(), accounts, "bob", fails), errRuleFault)
}

func TestServiceSetMemberRole(t *testing.T) {
	t.Parallel()
	member := rolesStands(identity.PlaceActive, identity.RoleMember)
	for name, test := range map[string]struct {
		// Alice owns the company, carol is an admin of it, and bob is whoever gets the role. Without place they have none.
		place            func(*identity.TenantMembership)
		noAddress, child bool
		account          string
		nonHumans        bool
		byAdmin          bool
		role             string
		duties           []string
		want             string
		same             bool
		code             connect.Code
		reason           refusal.Reason
		says             string
	}{
		"a member is an admin":        {place: member, role: identity.RoleAdmin, want: "active admin []"},
		"a role as somebody types it": {place: member, role: " Admin", want: "active admin []"},
		"a member is an admin for one part": {
			place: member, role: identity.RoleAdmin, duties: []string{"people"}, want: "active admin [people]",
		},
		"duties in another order": {
			place: member, role: identity.RoleAdmin, duties: []string{"security", "people"}, want: "active admin [people security]",
		},
		"an admin gets another duty": {
			place: rolesStands(identity.PlaceActive, identity.RoleAdmin, "people"), role: identity.RoleAdmin,
			duties: []string{"domains"}, want: "active admin [domains]",
		},
		"an owner names no duty of an admin, which is every one": {
			place: rolesStands(identity.PlaceActive, identity.RoleAdmin, "people"), role: identity.RoleAdmin, want: "active admin []",
		},
		"an admin names no duty of an admin, who keeps theirs": {
			place: rolesStands(identity.PlaceActive, identity.RoleAdmin, "people"), byAdmin: true, role: identity.RoleAdmin,
			want: "active admin [people]", same: true,
		},
		"an admin makes a member one": {place: member, byAdmin: true, role: identity.RoleAdmin, want: "active admin []"},
		"an admin is a member again": {
			place: rolesStands(identity.PlaceActive, identity.RoleAdmin, "people"), role: identity.RoleMember, want: "active member []",
		},
		"a member is a guest": {place: member, role: identity.RoleGuest, want: "active guest []"},
		"a guest is a member": {
			place: rolesStands(identity.PlaceActive, identity.RoleGuest), role: identity.RoleMember, want: "active member []",
		},
		"the role they have": {place: member, role: identity.RoleMember, want: "active member []", same: true},
		"the duties they have, in another order": {
			place: rolesStands(identity.PlaceActive, identity.RoleAdmin, "domains", "people"), role: identity.RoleAdmin,
			duties: []string{"people", "domains"}, want: "active admin [domains people]", same: true,
		},
		"somebody suspended stays so": {
			place: rolesStands(identity.PlaceSuspended, identity.RoleMember), role: identity.RoleAdmin, want: "suspended admin []",
		},
		"somebody whose place is paused stays so": {
			place: rolesStands(identity.PlacePaused, identity.RoleMember), role: identity.RoleAdmin, want: "paused admin []",
		},
		"an admin whose account is closed gets other duties": {
			place: rolesStands(identity.PlaceActive, identity.RoleAdmin), account: `status = 'deactivated'`,
			role: identity.RoleAdmin, duties: []string{"people"}, want: "active admin [people]",
		},
		"a closed account is a member again": {
			place: rolesStands(identity.PlaceActive, identity.RoleAdmin), account: `status = 'deactivated'`,
			role: identity.RoleMember, want: "active member []",
		},
		"a non-human identity, where the project lets it": {
			place: member, account: rolesNonHuman, nonHumans: true, role: identity.RoleAdmin, want: "active admin []",
		},
		"a non-human identity": {
			place: member, account: rolesNonHuman, role: identity.RoleAdmin,
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetUnfit, says: "can govern a company",
		},
		"a non-human identity that is switched off": {
			place: member, account: rolesNonHuman + `, status = 'deactivated'`, nonHumans: true, role: identity.RoleAdmin,
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetUnfit, says: "can govern a company",
		},
		"nobody proved an address of theirs": {
			place: member, noAddress: true, role: identity.RoleAdmin,
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetUnfit, says: "has a proved address",
		},
		"a closed account": {
			place: member, account: `status = 'deactivated'`, role: identity.RoleAdmin,
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetUnfit, says: "may sign in",
		},
		"a child in somebody's care": {
			place: member, child: true, role: identity.RoleAdmin,
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetUnfit, says: "can govern a company",
		},
		"an owner": {
			place: rolesStands(identity.PlaceActive, identity.RoleOwner), role: identity.RoleMember,
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetOwner, says: "hand the company over",
		},
		"a guest is no admin": {
			place: rolesStands(identity.PlaceActive, identity.RoleGuest), role: identity.RoleAdmin,
			code: connect.CodeNotFound, reason: refusal.RoleTargetUnknown, says: "could have the role",
		},
		"a stranger": {
			role: identity.RoleAdmin, code: connect.CodeNotFound, reason: refusal.RoleTargetUnknown, says: "nobody with this user_id",
		},
		"somebody who was removed": {
			place: rolesStands(identity.PlaceInactive, identity.RoleMember), role: identity.RoleAdmin,
			code: connect.CodeNotFound, reason: refusal.RoleTargetUnknown, says: "nobody with this user_id",
		},
		"somebody who waits to be let in": {
			place: rolesStands(identity.PlacePending, identity.RoleMember), role: identity.RoleMember,
			code: connect.CodeNotFound, reason: refusal.RoleTargetUnknown, says: "nobody with this user_id",
		},
		"duties for a member": {
			place: member, role: identity.RoleMember, duties: []string{"people"},
			code: connect.CodeInvalidArgument, reason: refusal.TenantRequestInvalid, says: "only an admin has duties",
		},
		"a duty there is not": {
			place: member, role: identity.RoleAdmin, duties: []string{"billing"},
			code: connect.CodeInvalidArgument, reason: refusal.TenantRequestInvalid, says: "duties must be some of",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRuleBench(t)
			_, acme, by := b.acme(ctx, t)
			carol := b.belongs(ctx, t, acme, "carol", identity.RoleAdmin)
			if test.byAdmin {
				by = carol
			}
			address := "bob@acme.example"
			if test.noAddress {
				address = ""
			}
			bob := b.human(ctx, t, "bob", address)
			if test.place != nil {
				b.joins(ctx, t, acme, bob, identity.RoleMember, test.place)
			}
			if test.account != "" {
				b.makes(ctx, t, bob, test.account)
			}
			b.children[bob.ID], b.machines.nonHumans = test.child, test.nonHumans
			before := b.everything(ctx, t)

			got, err := b.SetMemberRole(ruleBy(ctx, by), acme, bob.ID, test.role, test.duties)
			if test.says != "" {
				ruleRefused(t, err, test.code, test.reason, test.says)
				assert.Zero(t, got)
				assert.Equal(t, before, b.everything(ctx, t))
				b.quiet(t)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, bob.ID, got.UserID)
			assert.Equal(t, bob.Address.Address, got.Through)
			assert.Equal(t, test.want, rolesPlace(got.TenantMembership))
			assert.Equal(t, test.want, rolesPlace(b.place(ctx, t, acme, bob)))
			if test.same {
				assert.Equal(t, before, b.everything(ctx, t))
				b.quiet(t)
				return
			}
			_, wrote := b.events.taken()
			assert.Equal(t, []ruleWrote{{"member_changed", acme, by.ID, bob.ID, "{}"}}, wrote)
		})
	}

	t.Run("a company nobody has heard of", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, _, _ := b.acme(ctx, t)
		_, err := b.SetMemberRole(byAlice, "nowhere", "bob", identity.RoleAdmin, nil)
		ruleRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown, "no company")
	})

	t.Run("it cannot be written down", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, _ := b.acme(ctx, t)
		bob := b.belongs(ctx, t, acme, "bob", identity.RoleMember)
		before := b.everything(ctx, t)
		b.faults.at = "member_changed"
		got, err := b.SetMemberRole(byAlice, acme, bob.ID, identity.RoleAdmin, nil)
		require.ErrorIs(t, err, errRuleFault)
		assert.Zero(t, got)
		assert.Equal(t, before, b.everything(ctx, t))
	})
}

func TestServiceHandOver(t *testing.T) {
	t.Parallel()
	const transferred = "tenant_ownership_transferred"
	for name, test := range map[string]struct {
		// Alice hands over to bob, who has this place. Without one they are a stranger.
		place            func(*identity.TenantMembership)
		noAddress, child bool
		account          string
		same             bool // Bob is an owner already, so nothing is written about them.
		code             connect.Code
		reason           refusal.Reason
	}{
		"to a member":                     {place: rolesStands(identity.PlaceActive, identity.RoleMember)},
		"to an admin for one part":        {place: rolesStands(identity.PlaceActive, identity.RoleAdmin, "people")},
		"to a co-owner, who is one still": {place: rolesStands(identity.PlaceActive, identity.RoleOwner), same: true},
		"to a guest": {
			place: rolesStands(identity.PlaceActive, identity.RoleGuest),
			code:  connect.CodeNotFound, reason: refusal.RoleTargetUnknown,
		},
		"to somebody suspended": {
			place: rolesStands(identity.PlaceSuspended, identity.RoleMember),
			code:  connect.CodeNotFound, reason: refusal.RoleTargetUnknown,
		},
		"to somebody whose place is paused": {
			place: rolesStands(identity.PlacePaused, identity.RoleOwner),
			code:  connect.CodeNotFound, reason: refusal.RoleTargetUnknown,
		},
		"to a stranger": {code: connect.CodeNotFound, reason: refusal.RoleTargetUnknown},
		"to somebody without a proved address": {
			place: rolesStands(identity.PlaceActive, identity.RoleMember), noAddress: true,
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetUnfit,
		},
		"to a closed account": {
			place: rolesStands(identity.PlaceActive, identity.RoleAdmin), account: `status = 'deactivated'`,
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetUnfit,
		},
		"to a child in somebody's care": {
			place: rolesStands(identity.PlaceActive, identity.RoleMember), child: true,
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetUnfit,
		},
		"to a non-human identity, also where one may be an admin": {
			place: rolesStands(identity.PlaceActive, identity.RoleAdmin), account: rolesNonHuman,
			code: connect.CodeFailedPrecondition, reason: refusal.RoleTargetUnfit,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRuleBench(t)
			byAlice, acme, alice := b.acme(ctx, t)
			address := "bob@acme.example"
			if test.noAddress {
				address = ""
			}
			bob := b.human(ctx, t, "bob", address)
			if test.place != nil {
				b.joins(ctx, t, acme, bob, identity.RoleMember, test.place)
			}
			if test.account != "" {
				b.makes(ctx, t, bob, test.account)
			}
			b.children[bob.ID], b.machines.nonHumans = test.child, true
			before := b.everything(ctx, t)

			owner, previous, err := b.HandOver(byAlice, acme, bob.ID)
			if test.reason != "" {
				ruleRefused(t, err, test.code, test.reason, "")
				assert.Zero(t, owner)
				assert.Zero(t, previous)
				assert.Equal(t, before, b.everything(ctx, t))
				b.quiet(t)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{bob.ID, alice.ID}, []string{owner.UserID, previous.UserID})
			assert.Equal(t, "active owner []", rolesPlace(owner.TenantMembership))
			assert.Equal(t, "active admin []", rolesPlace(previous.TenantMembership))
			assert.Equal(t, "active owner []", rolesPlace(b.place(ctx, t, acme, bob)))
			assert.Equal(t, "active admin []", rolesPlace(b.place(ctx, t, acme, alice)))
			want := []ruleWrote{
				{"member_changed", acme, alice.ID, bob.ID, "{}"},
				{"member_changed", acme, alice.ID, alice.ID, "{}"},
				{transferred, acme, alice.ID, bob.ID, "{}"},
			}
			if test.same {
				want = want[1:]
			}
			_, wrote := b.events.taken()
			assert.Equal(t, want, wrote)
		})
	}

	t.Run("to oneself, and to nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		before := b.everything(ctx, t)
		for _, userID := range []string{"", alice.ID} {
			_, _, err := b.HandOver(byAlice, acme, userID)
			ruleRefused(t, err, connect.CodeInvalidArgument, refusal.TenantRequestInvalid, "must be somebody else")
		}
		assert.Equal(t, before, b.everything(ctx, t))
	})

	for name, now := range map[string]func(*identity.TenantMembership){
		"by an owner who is an admin by now":  ruleRole(identity.RoleAdmin),
		"by an owner who is suspended by now": ruleStands(identity.PlaceSuspended),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRuleBench(t)
			byAlice, acme, alice := b.acme(ctx, t)
			bob := b.belongs(ctx, t, acme, "bob", identity.RoleMember)
			b.changes(ctx, t, acme, alice, now)
			before := b.everything(ctx, t)
			_, _, err := b.HandOver(byAlice, acme, bob.ID)
			ruleRefused(t, err, connect.CodeAborted, refusal.TenantChangedMeanwhile, "not an owner of the company any more")
			assert.Equal(t, before, b.everything(ctx, t))
			b.quiet(t)
		})
	}

	t.Run("two owners to each other at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t, ruleConns)
		byAlice, acme, alice := b.acme(ctx, t)
		bob := b.belongs(ctx, t, acme, "bob", identity.RoleOwner)
		errs := ruleAtOnce(
			func() error { _, _, err := b.HandOver(byAlice, acme, bob.ID); return err },
			func() error { _, _, err := b.HandOver(ruleBy(ctx, bob), acme, alice.ID); return err },
		)
		assert.Equal(t, []error{nil, nil}, errs, "the second hands back what the first gave")
		owners, err := b.activeOwners(ctx, acme)
		require.NoError(t, err)
		assert.Len(t, owners, 1)
	})

	// Alice may come in past the company's rule, and dave is an owner too.
	for name, test := range map[string]struct {
		listed []string
		want   []string
	}{
		"the caller alone was named to come in past the rule": {listed: []string{"alice"}, want: []string{"bob", "dave"}},
		"another owner is named too":                          {listed: []string{"alice", "dave"}, want: []string{"dave"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRuleBench(t)
			byAlice, acme, alice := b.acme(ctx, t)
			people := map[string]ruleHuman{
				"alice": alice, "bob": b.belongs(ctx, t, acme, "bob", identity.RoleMember),
				"dave": b.belongs(ctx, t, acme, "dave", identity.RoleOwner),
			}
			ids := func(names []string) []string {
				ids := make([]string, len(names))
				for i, name := range names {
					ids[i] = people[name].ID
				}
				return ids
			}
			b.keeps(ctx, t, acme, func(rule *identity.TenantRule) { rule.BreakGlassUserIDs = ids(test.listed) })
			_, _, err := b.HandOver(byAlice, acme, people["bob"].ID)
			require.NoError(t, err)
			rule, err := b.Of(ctx, acme)
			require.NoError(t, err)
			assert.ElementsMatch(t, ids(test.want), rule.BreakGlassUserIDs)
			_, wrote := b.events.taken()
			what := make([]string, len(wrote))
			for i, line := range wrote {
				what[i] = line.What
			}
			assert.Equal(t, []string{"member_changed", "break_glass", "member_changed", transferred}, what)
		})
	}

	t.Run("one part of it fails, and everything is as it was", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		bob := b.belongs(ctx, t, acme, "bob", identity.RoleMember)
		b.keeps(ctx, t, acme, rulePast(alice))
		before := b.everything(ctx, t)
		for _, at := range []string{"member_changed", "break_glass.named", "break_glass", transferred} {
			b.faults.at = at
			owner, previous, err := b.HandOver(byAlice, acme, bob.ID)
			require.ErrorIs(t, err, errRuleFault, at)
			assert.Zero(t, owner, at)
			assert.Zero(t, previous, at)
			assert.Equal(t, before, b.everything(ctx, t), at)
		}
		b.quiet(t)
	})
}
