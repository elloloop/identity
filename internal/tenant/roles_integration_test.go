package tenant

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// rolesApps and rolesKeys are the apps and the keys of a company in which nobody has any.
type rolesApps struct{ identity.Apps }

func (rolesApps) Recheck(context.Context, string, string, string) (int, error) { return 0, nil }

type rolesKeys struct{ identity.NonHumans }

func (rolesKeys) Stopped(context.Context, string, string) error { return nil }

// newRolesBench is newRuleBench with the members' own part, which writes the roles.
func newRolesBench(t *testing.T, change ...func(*pgxpool.Config)) (*ruleBench, context.Context) {
	t.Helper()
	b, ctx := newRuleBench(t, change...)
	b.d.Roles = member.New(member.Deps{
		DB: b.db, Memberships: b.d.Places, Companies: b.d.Tenants, Rules: b.Service, Events: b.events,
		Apps: rolesApps{}, NonHumans: rolesKeys{}, Log: b.d.Log,
	})
	return b, ctx
}

func TestAnAdminGetsOneDuty(t *testing.T) {
	t.Parallel()
	b, ctx := newRolesBench(t)
	byAlice, acme, alice := b.acme(ctx, t)
	bob := b.belongs(ctx, t, acme, "bob", identity.RoleMember)
	for _, step := range []struct {
		title  string
		duties []string
		want   string
		wrote  string
	}{
		{
			"for people alone",
			[]string{"people"},
			"active admin [people]",
			`{"change":"role_changed","from":"member","to":"admin","role":"admin","status":"active","duties":"people",
				"changes":[{"field":"duties","now":["people"]},{"field":"role","was":"member","now":"admin"}]}`,
		},
		{"the same again", []string{"people"}, "active admin [people]", ""},
		{
			"for domains in its place",
			[]string{"domains"},
			"active admin [domains]",
			`{"change":"role_changed","from":"admin","to":"admin","role":"admin","status":"active","duties":"domains",
				"changes":[{"field":"duties","was":["people"],"now":["domains"]}]}`,
		},
		{
			"for everything", nil, "active admin []",
			`{"change":"role_changed","from":"admin","to":"admin","role":"admin","status":"active","duties":"",
				"changes":[{"field":"duties","was":["domains"],"now":[]}]}`,
		},
		{"for everything again", nil, "active admin []", ""},
	} {
		got, err := b.SetMemberRole(byAlice, acme, bob.ID, identity.RoleAdmin, step.duties)
		require.NoError(t, err, step.title)
		assert.Equal(t, step.want, rolesPlace(got.TenantMembership), step.title)
		assert.Equal(t, step.want, rolesPlace(b.place(ctx, t, acme, bob)), step.title)
		_, wrote := b.events.taken()
		if step.wrote == "" {
			assert.Empty(t, wrote, step.title)
			continue
		}
		require.Len(t, wrote, 1, step.title)
		assert.Equal(t, ruleWrote{"member_changed", acme, alice.ID, bob.ID, wrote[0].Details}, wrote[0], step.title)
		assert.JSONEq(t, step.wrote, wrote[0].Details, step.title)
	}

	carol := b.belongs(ctx, t, acme, "carol", identity.RoleMember)
	b.changes(ctx, t, acme, carol, ruleStands(identity.PlaceSuspended))
	got, err := b.SetMemberRole(byAlice, acme, carol.ID, identity.RoleAdmin, nil)
	require.NoError(t, err)
	assert.Equal(t, "suspended admin []", rolesPlace(got.TenantMembership))
	assert.Equal(t, "suspended admin []", rolesPlace(b.place(ctx, t, acme, carol)))
	b.events.taken()

	erin, dave := b.belongs(ctx, t, acme, "erin", identity.RoleGuest), b.belongs(ctx, t, acme, "dave", identity.RoleOwner)
	fay, hana := b.belongs(ctx, t, acme, "fay", identity.RoleMember), b.belongs(ctx, t, acme, "hana", identity.RoleMember)
	b.changes(ctx, t, acme, fay, ruleStands(identity.PlaceInactive))
	b.makes(ctx, t, hana, `status = 'deactivated'`)
	greta := b.human(ctx, t, "greta", "greta@example.com")
	before := b.everything(ctx, t)
	for name, test := range map[string]struct {
		who    ruleHuman
		role   string
		duties []string
		code   connect.Code
		reason refusal.Reason
	}{
		"a guest":                  {erin, identity.RoleAdmin, nil, connect.CodeNotFound, refusal.RoleTargetUnknown},
		"somebody who was removed": {fay, identity.RoleAdmin, nil, connect.CodeNotFound, refusal.RoleTargetUnknown},
		"a stranger":               {greta, identity.RoleAdmin, nil, connect.CodeNotFound, refusal.RoleTargetUnknown},
		"an owner":                 {dave, identity.RoleAdmin, nil, connect.CodeFailedPrecondition, refusal.RoleTargetOwner},
		"a closed account":         {hana, identity.RoleAdmin, nil, connect.CodeFailedPrecondition, refusal.RoleTargetUnfit},
		"a duty for a member": {
			bob, identity.RoleMember, []string{"people"}, connect.CodeInvalidArgument, refusal.TenantRequestInvalid,
		},
		"a duty twice": {
			bob, identity.RoleAdmin, []string{"people", "people"}, connect.CodeInvalidArgument, refusal.TenantRequestInvalid,
		},
		"a word that is no duty": {
			bob, identity.RoleAdmin, []string{"billing"}, connect.CodeInvalidArgument, refusal.TenantRequestInvalid,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := b.SetMemberRole(byAlice, acme, test.who.ID, test.role, test.duties)
			ruleRefused(t, err, test.code, test.reason, "")
			assert.Zero(t, got)
		})
	}
	assert.Equal(t, before, b.everything(ctx, t))
	b.quiet(t)
}

func TestAnOwnerHandsOver(t *testing.T) {
	t.Parallel()
	b, ctx := newRolesBench(t, ruleConns)

	t.Run("to a member", func(t *testing.T) {
		byAlice, acme, alice := b.acme(ctx, t)
		b.keeps(ctx, t, acme, rulePast(alice))
		bob := b.belongs(ctx, t, acme, "bob", identity.RoleMember)
		erin, carol := b.belongs(ctx, t, acme, "erin", identity.RoleGuest), b.belongs(ctx, t, acme, "carol", identity.RoleMember)
		b.changes(ctx, t, acme, carol, ruleStands(identity.PlaceSuspended))
		dave := b.human(ctx, t, "dave", "")
		b.joins(ctx, t, acme, dave, identity.RoleMember)
		before := b.everything(ctx, t)
		for name, test := range map[string]struct {
			who    ruleHuman
			code   connect.Code
			reason refusal.Reason
		}{
			"to oneself":                           {alice, connect.CodeInvalidArgument, refusal.TenantRequestInvalid},
			"to a guest":                           {erin, connect.CodeNotFound, refusal.RoleTargetUnknown},
			"to a suspended member":                {carol, connect.CodeNotFound, refusal.RoleTargetUnknown},
			"to somebody without a proved address": {dave, connect.CodeFailedPrecondition, refusal.RoleTargetUnfit},
		} {
			_, _, err := b.HandOver(byAlice, acme, test.who.ID)
			ruleRefused(t, err, test.code, test.reason, "")
			assert.Equal(t, before, b.everything(ctx, t), name)
		}
		b.quiet(t)

		owner, previous, err := b.HandOver(byAlice, acme, bob.ID)
		require.NoError(t, err)
		assert.Equal(t, []string{bob.ID, alice.ID}, []string{owner.UserID, previous.UserID})
		assert.Equal(t, "active owner []", rolesPlace(b.place(ctx, t, acme, bob)))
		assert.Equal(t, "active admin []", rolesPlace(b.place(ctx, t, acme, alice)))
		rule, err := b.Of(ctx, acme)
		require.NoError(t, err)
		assert.Equal(t, ruleIDs(bob), rule.BreakGlassUserIDs)
		told, wrote := b.events.taken()
		assert.Equal(t, []identity.Event{{Type: "break_glass.named", TenantID: acme, UserID: bob.ID}}, told)
		require.NotEmpty(t, wrote)
		assert.Equal(t, ruleWrote{"tenant_ownership_transferred", acme, alice.ID, bob.ID, "{}"}, wrote[len(wrote)-1])
	})

	t.Run("two owners to each other at once", func(t *testing.T) {
		for range ruleRounds {
			ctx := ruleProject(storetest.Project(t, b.db))
			byAlice, acme, alice := b.acme(ctx, t)
			bob := b.belongs(ctx, t, acme, "bob", identity.RoleOwner)
			errs := ruleAtOnce(
				func() error { _, _, err := b.HandOver(byAlice, acme, bob.ID); return err },
				func() error { _, _, err := b.HandOver(ruleBy(ctx, bob), acme, alice.ID); return err },
			)
			assert.Equal(t, []error{nil, nil}, errs, "one after the other")
			owners, err := b.activeOwners(ctx, acme)
			require.NoError(t, err)
			assert.Len(t, owners, 1)
		}
	})
}
