package store_test

import (
	"cmp"
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// gateWorld fills one project with everything a call may name. The project's id stands for each ~ in it, and every id
// begins with that, as a tenant or an account has its id in one project only.
const gateWorld = `
	INSERT INTO users (id, project_id, name, role, status, created_at_ms, updated_at_ms) VALUES
		('~/alice', '~', 'Alice', 'admin', 'active', 1, 1),
		('~/bob', '~', 'Bob', 'member', 'active', 1, 1),
		('~/carol', '~', 'Carol', 'member', 'suspended', 1, 1),
		('~/dana', '~', 'Dana', 'member', 'active', 1, 1),
		('~/kid', '~', 'Kid', 'member', 'pending_parental_consent', 1, 1),
		('~/grown', '~', 'Grown', 'member', 'active', 1, 1);
	INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES
		('~/acme', '~', 'Acme', 'claimed', 1, 1),
		('~/beta', '~', 'Beta', 'suspended', 1, 1),
		('~/delta', '~', 'Delta', 'claimed', 1, 1),
		('~/gamma', '~', 'Gamma', 'latent', 1, 1),
		('~/omega', '~', 'Omega', 'claimed', 1, 1);
	INSERT INTO tenant_rules (project_id, tenant_id, members, guests, non_human, break_glass_user_ids, version, updated_by, updated_at_ms) VALUES
		('~', '~/acme', '{}', '{}', '{"may_add": "members"}', '{~/bob}', 1, '~/bob', 1),
		('~', '~/delta', '{}', '{}', '{}', '{~/bob,~/alice}', 1, '~/bob', 1);
	INSERT INTO users (id, project_id, name, role, identity_kind, owner_user_id, created_at_ms, updated_at_ms) VALUES
		('~/robot', '~', 'Robot', 'admin', 'non_human', '~/bob', 1, 1),
		('~/helper', '~', 'Helper', 'member', 'non_human', '', 1, 1),
		('~/setup', '~', 'Setup', 'member', 'non_human', '~/alice', 1, 1),
		('~/stray', '~', 'Stray', 'member', 'non_human', '~/bob', 1, 1);
	INSERT INTO non_human_identity_states (project_id, identity_id, owner_tenant_id, suspended_authority) VALUES
		('~', '~/robot', '', 3),
		('~', '~/helper', '~/acme', 0),
		('~', '~/setup', '', 0),
		('~', '~/stray', '', 0);
	INSERT INTO identifiers (id, project_id, user_id, kind, value, source, address, domain, use, state, added_at_ms, hold_started_at_ms, value_key_version) VALUES
		('~/bob-address', '~', '~/bob', 'email', 'bob@acme.example', '', 'bob@acme.example', 'acme.example', 'sign_in', 'suspended', 1, 0, 0),
		('~/bob-name', '~', '~/bob', 'username', 'bob', '', '', '', 'sign_in', 'active', 1, 0, 0),
		('~/carol-address', '~', '~/carol', 'email', 'carol@acme.example', '', 'carol@acme.example', 'acme.example', 'sign_in', 'taken_back', 1, 0, 0),
		('~/carol-provider', '~', '~/carol', 'provider', 'subject-1', 'google', 'carol@acme.example', 'acme.example', 'sign_in', 'taken_back', 1, 0, 0),
		('~/dana-address', '~', '~/dana', 'email', 'd1gest', '', '', 'acme.example', 'sign_in', 'offered', 1, 0, 1),
		('~/dana-provider', '~', '~/dana', 'provider', 'subject-2', 'google', 'team@acme.example', 'acme.example', 'sign_in', 'active', 1, 0, 0),
		('~/kid-address', '~', '~/kid', 'email', 'kid@example.com', '', 'kid@example.com', 'example.com', 'sign_in', 'unproved', 1, 0, 0),
		('~/kid-name', '~', '~/kid', 'username', 'kid@beta.example', '', '', '', 'sign_in', 'active', 1, 0, 0),
		('~/grown-company', '~', '~/grown', 'company', 'subject-3', '~/acme-connection', 'team@acme.example', 'acme.example', 'sign_in', 'active', 1, 0, 0),
		('~/alice-old', '~', '~/alice', 'email', 'alice@example.com', '', 'alice@example.com', 'example.com', 'recovery', 'active', 1, 1000, 0),
		('~/alice-new', '~', '~/alice', 'email', 'alice@example.org', '', 'alice@example.org', 'example.org', 'recovery', 'active', 1, 2000, 0),
		('~/alice-unused', '~', '~/alice', 'email', 'alice@example.net', '', 'alice@example.net', 'example.net', 'recovery', 'active', 1, 0, 0);
	INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, duties, status, created_at_ms, updated_at_ms) VALUES
		('~/1', '~', '~/acme', '~/alice', '~/alice-old', 'added', 'admin', '{people}', 'active', 1, 1),
		('~/2', '~', '~/acme', '~/bob', '~/bob-address', 'added', 'owner', '{}', 'active', 1, 1),
		('~/3', '~', '~/acme', '~/carol', '~/carol-address', 'added', 'admin', '{domains,security}', 'paused', 1, 1),
		('~/4', '~', '~/acme', '~/robot', '', 'added', 'member', '{}', 'active', 1, 1),
		('~/5', '~', '~/beta', '~/alice', '~/alice-old', 'added', 'member', '{}', 'active', 1, 1),
		('~/6', '~', '~/beta', '~/robot', '', 'added', 'admin', '{people,domains}', 'suspended', 1, 1),
		('~/7', '~', '~/delta', '~/alice', '~/alice-old', 'added', 'owner', '{}', 'suspended', 1, 1),
		('~/8', '~', '~/delta', '~/robot', '', 'added', 'guest', '{}', 'paused', 1, 1),
		('~/9', '~', '~/omega', '~/alice', '~/alice-old', 'added', 'owner', '{}', 'active', 1, 1),
		('~/10', '~', '~/omega', '~/robot', '', 'added', 'admin', '{}', 'inactive', 1, 1);
	INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, created_at_ms, updated_at_ms) VALUES
		('~/acme-domain', '~', '~/acme', 'acme.example', 'dns_txt', 1, 1),
		('~/acme-shop', '~', '~/acme', 'shop.acme.example', 'dns_txt', 1, 1),
		('~/beta-domain', '~', '~/beta', 'beta.example', 'dns_txt', 1, 1);
	INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, role, expires_at_ms, created_at_ms) VALUES
		('~/acme-invitation', '~', '~/acme', 'one', 'erin@acme.example', 'admin', 9, 1),
		('~/beta-invitation', '~', '~/beta', 'two', 'erin@beta.example', 'guest', 9, 1);
	INSERT INTO sign_in_connections (id, project_id, tenant_id, name, protocol, settings, state, version, created_by, created_at_ms) VALUES
		('~/acme-connection', '~', '~/acme', 'Acme', 'oidc', '{}', 'on', 1, '~/bob', 1),
		('~/beta-connection', '~', '~/beta', 'Beta', 'oidc', '{}', 'on', 1, '~/bob', 1);
	INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES
		('~', '~/alice', '~/grown', 1);
	INSERT INTO guardian_deletion_receipts (project_id, guardian_user_id, child_user_id, completed_at_ms) VALUES
		('~', '~/alice', '~/deleted', 1);
	INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES
		('~', '~/bob', 'owner', 1);
	INSERT INTO platform_admin_grants (project_id, user_id, created_at_ms) VALUES
		('~', '~/alice', 1),
		('~', '~/carol', 1),
		('~', '~/setup', 1),
		('~', '~/stray', 1);
	INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms) VALUES
		('~/recovered', '~', '~/recovered', '~/alice', 1),
		('~/first', '~', '~/first', '~/alice', 1),
		('~/ordinary', '~', '~/ordinary', '~/alice', 1);
	INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms) VALUES
		('~', '~/recovered', 'a', '~/alice-old', 'email_code', 1000),
		('~', '~/recovered', 'b', '~/alice-new', 'email_code', 2000),
		('~', '~/first', 'c', '~/alice-unused', 'email_code', 3000),
		('~', '~/ordinary', 'd', '', 'password', 2000);
	UPDATE projects SET config_json = '{"non_human_identities": {"allow_admin_roles": true}}' WHERE id = '~'`

// gateFill puts gateWorld into the project of ctx, and returns the id each name in it has.
func gateFill(ctx context.Context, t *testing.T, db *store.DB) func(name string) string {
	t.Helper()
	project := identity.ProjectOf(ctx).ID
	_, err := db.Exec(ctx, strings.ReplaceAll(gateWorld, "~", project))
	require.NoError(t, err)
	return func(name string) string { return project + "/" + name }
}

// gateStands is row with how whoever asks stands: their role in the project, and their place in the tenant of their
// token.
func gateStands(row store.GateRow, role string, place *store.GateStanding) store.GateRow {
	row.CallerRole, row.CallerPlace = role, place
	return row
}

// gateAcme is row with what is read of Acme beside it.
func gateAcme(row store.GateRow) store.GateRow {
	row.TenantStatus, row.HasMembers, row.MayAdd = "claimed", true, "members"
	return row
}

// gateMeans is one account a request means, with its role in the project and, where place is not empty, a place in the
// tenant asked about.
func gateMeans(id, kind, role, place string, duties ...string) store.GateAccount {
	return store.GateAccount{ID: id, Kind: kind, ProjectRole: role, PlaceRole: place, PlaceDuties: append([]string{}, duties...)}
}

func TestGateReadsRow(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	id := gateFill(ctx, t, db)
	reads := store.NewGateReads(db)
	project, other := identity.ProjectOf(ctx).ID, storetest.Project(t, db)

	robot := store.GateRow{
		IdentityID: id("robot"), IdentityRole: "admin", IdentityOwner: id("bob"), SuspendedAuthority: 3,
		Places: []store.GatePlace{
			{
				TenantID: id("acme"), CallerRole: "admin", CallerDuties: []string{"people"},
				IdentityRole: "member", IdentityDuties: []string{},
			},
			{
				TenantID: id("beta"), CallerRole: "member", CallerDuties: []string{}, CallerEndsAtMs: 5000,
				IdentityRole: "admin", IdentityDuties: []string{"people", "domains"},
			},
			{TenantID: id("delta"), CallerDuties: []string{}, IdentityRole: "guest", IdentityDuties: []string{}},
		},
	}
	robotInAcme := gateAcme(robot)
	everything := gateAcme(robot)
	everything.Elsewhere = identity.NamedDomain
	everything.Accounts, everything.InvitedRole = []store.GateAccount{gateMeans(id("bob"), "human", "owner", "owner")}, "admin"
	everything.Manages, everything.PlatformAdmin, everything.AdminRoles = true, true, true
	everything.HoldStartedAtMs = 1000
	means := func(accounts ...store.GateAccount) store.GateRow { return store.GateRow{Accounts: accounts} }
	bob, dana := gateMeans(id("bob"), "human", "owner", ""), gateMeans(id("dana"), "human", "member", "")
	kid, grown := gateMeans(id("kid"), "human", "member", ""), gateMeans(id("grown"), "human", "member", "")

	// The role in the project of whoever asks, which every row says. Carol is switched off, and Kid waits for a parent.
	roles := map[string]string{
		id("alice"): "admin", id("bob"): "member", id("robot"): "admin", id("setup"): "member", id("stray"): "member",
	}
	place := func(open bool, role string, endsAtMs int64, duties ...string) store.GateRow {
		return store.GateRow{CallerPlace: &store.GateStanding{
			Open: open, Role: role, Duties: append([]string{}, duties...), EndsAtMs: endsAtMs,
		}}
	}
	// pastRule is a place whose tenant lets an owner of that name in past its rule.
	pastRule := func(row store.GateRow) store.GateRow {
		row.CallerPlace.PastRule = true
		return row
	}
	_, err := db.Exec(ctx, `UPDATE tenant_memberships SET ends_at_ms = 5000 WHERE project_id = $1 AND id = $2`, project, id("5"))
	require.NoError(t, err)

	// Every case is asked twice: in the project that has these rows, where nobody but Alice calls unless it says so, and
	// in another one, where the same ids are nobody's. The role of whoever calls is in each, and not said.
	for name, c := range map[string]struct {
		ask  store.GateQuery
		want store.GateRow
	}{
		"nothing":                         {},
		"nobody":                          {store.GateQuery{CallerID: id("nobody"), CallerTenantID: id("acme")}, store.GateRow{}},
		"a caller who is switched off":    {store.GateQuery{CallerID: id("carol")}, store.GateRow{}},
		"a caller who waits for a parent": {store.GateQuery{CallerID: id("kid")}, store.GateRow{}},

		"the caller's place": {store.GateQuery{CallerTenantID: id("acme")}, place(true, "admin", 0, "people")},
		"the caller's place beside the tenant the call is about": {
			store.GateQuery{CallerTenantID: id("acme"), TenantID: id("gamma")},
			store.GateRow{TenantStatus: "latent", CallerPlace: place(true, "admin", 0, "people").CallerPlace},
		},
		"the caller's place, where the tenant's rule names them": {
			store.GateQuery{CallerID: id("bob"), CallerTenantID: id("acme")}, pastRule(place(true, "owner", 0)),
		},
		"the caller's place, where the tenant saved no rule": {
			store.GateQuery{CallerTenantID: id("omega")}, pastRule(place(true, "owner", 0)),
		},
		"the caller's place that ends":         {store.GateQuery{CallerTenantID: id("beta")}, pastRule(place(true, "member", 5000))},
		"the caller's place that is suspended": {store.GateQuery{CallerTenantID: id("delta")}, pastRule(place(false, "owner", 0))},
		"the caller's place that is paused": {
			store.GateQuery{CallerID: id("robot"), CallerTenantID: id("delta")}, place(false, "guest", 0),
		},
		"the caller's place that is not active": {
			store.GateQuery{CallerID: id("robot"), CallerTenantID: id("omega")}, pastRule(place(false, "admin", 0)),
		},
		"the place of a caller who is switched off": {
			store.GateQuery{CallerID: id("carol"), CallerTenantID: id("acme")}, place(false, "admin", 0, "domains", "security"),
		},
		"a tenant the caller has no place in":      {store.GateQuery{CallerTenantID: id("gamma")}, store.GateRow{}},
		"a tenant of the caller's that nobody has": {store.GateQuery{CallerTenantID: id("nobody")}, store.GateRow{}},

		"a live tenant with a rule": {store.GateQuery{TenantID: id("acme")}, gateAcme(store.GateRow{})},
		"a suspended tenant with none": {
			store.GateQuery{TenantID: id("beta")}, store.GateRow{TenantStatus: "suspended", HasMembers: true},
		},
		"a rule that does not say who may add an identity": {
			store.GateQuery{TenantID: id("delta")}, store.GateRow{TenantStatus: "claimed", HasMembers: true},
		},
		"a latent tenant without a member": {store.GateQuery{TenantID: id("gamma")}, store.GateRow{TenantStatus: "latent"}},
		"a tenant that is not there":       {store.GateQuery{TenantID: id("nobody")}, store.GateRow{}},

		"the tenant's own domains, invitation and connection": {
			store.GateQuery{
				TenantID: id("acme"), DomainIDs: []string{id("acme-domain"), id("acme-shop")},
				InvitationID: id("acme-invitation"), ConnectionID: id("acme-connection"),
			},
			gateAcme(store.GateRow{InvitedRole: "admin"}),
		},
		"one of two domains is another tenant's": {
			store.GateQuery{TenantID: id("acme"), DomainIDs: []string{id("acme-domain"), id("beta-domain")}},
			gateAcme(store.GateRow{Elsewhere: identity.NamedDomain}),
		},
		"another tenant's invitation": {
			store.GateQuery{TenantID: id("acme"), InvitationID: id("beta-invitation")}, gateAcme(store.GateRow{Elsewhere: identity.NamedInvitation}),
		},
		"another tenant's connection": {
			store.GateQuery{TenantID: id("acme"), ConnectionID: id("beta-connection")}, gateAcme(store.GateRow{Elsewhere: identity.NamedConnection}),
		},
		"a domain, an invitation and a connection nobody has": {
			store.GateQuery{
				TenantID: id("acme"), DomainIDs: []string{id("nobody")}, InvitationID: id("nobody"), ConnectionID: id("nobody"),
			},
			gateAcme(store.GateRow{}),
		},

		"a person with a place": {
			store.GateQuery{TenantID: id("acme"), HumanID: id("bob")}, gateAcme(means(gateMeans(id("bob"), "human", "owner", "owner"))),
		},
		"a platform admin, whose place is paused": {
			store.GateQuery{TenantID: id("acme"), HumanID: id("carol")},
			gateAcme(means(gateMeans(id("carol"), "human", "owner", "admin", "domains", "security"))),
		},
		"a person without a place": {store.GateQuery{TenantID: id("acme"), HumanID: id("dana")}, gateAcme(means(dana))},
		"an account that is no person": {
			store.GateQuery{HumanID: id("robot")}, means(gateMeans(id("robot"), "non_human", "admin", "")),
		},
		"an account nobody has": {store.GateQuery{HumanID: id("nobody")}, store.GateRow{}},

		"an address": {store.GateQuery{AddressValues: []string{"bob@acme.example"}}, means(bob)},
		"an address, with the place of whoever has it": {
			store.GateQuery{TenantID: id("acme"), AddressValues: []string{"bob@acme.example"}},
			gateAcme(means(gateMeans(id("bob"), "human", "owner", "owner"))),
		},
		"an address that is kept as a digest":    {store.GateQuery{AddressValues: []string{"dana@acme.example", "d1gest"}}, means(dana)},
		"an address that was taken back":         {store.GateQuery{AddressValues: []string{"carol@acme.example"}}, store.GateRow{}},
		"an address that was not proved":         {store.GateQuery{AddressValues: []string{"kid@example.com"}}, means(kid)},
		"a username that is an address":          {store.GateQuery{AddressValues: []string{"kid@beta.example"}}, means(kid)},
		"an address only sign-ins elsewhere say": {store.GateQuery{AddressValues: []string{"team@acme.example"}}, means(dana, grown)},
		"an account at a provider is no address": {store.GateQuery{AddressValues: []string{"subject-2"}}, store.GateRow{}},
		"an address nobody has":                  {store.GateQuery{AddressValues: []string{"erin@acme.example"}}, store.GateRow{}},
		"two holders of the forms of one address": {
			store.GateQuery{AddressValues: []string{"bob@acme.example", "d1gest"}}, means(bob, dana),
		},
		"one who has the address twice": {store.GateQuery{AddressValues: []string{"team@acme.example", "d1gest"}}, means(dana, grown)},
		"an account goes before addresses": {
			store.GateQuery{HumanID: id("dana"), AddressValues: []string{"bob@acme.example"}}, means(dana),
		},

		"a child of the caller's": {store.GateQuery{ChildID: id("grown")}, store.GateRow{Manages: true}},
		"a child of the caller's that was deleted": {
			store.GateQuery{ChildID: id("deleted")}, store.GateRow{Manages: true},
		},
		"somebody else's child":           {store.GateQuery{CallerID: id("bob"), ChildID: id("grown")}, store.GateRow{}},
		"a child that waits for a parent": {store.GateQuery{ChildID: id("kid")}, store.GateRow{AwaitsParent: true}},
		"a child asks about itself":       {store.GateQuery{CallerID: id("kid"), ChildID: id("kid")}, store.GateRow{}},
		"a child nobody has":              {store.GateQuery{ChildID: id("nobody")}, store.GateRow{}},

		"a person's identity": {store.GateQuery{NonHumanID: id("robot")}, robot},
		"a person's identity, with a tenant named": {
			store.GateQuery{TenantID: id("acme"), NonHumanID: id("robot")}, robotInAcme,
		},
		"a tenant's identity": {
			store.GateQuery{NonHumanID: id("helper")},
			store.GateRow{IdentityID: id("helper"), IdentityRole: "member", IdentityTenant: id("acme")},
		},
		"a tenant's identity, with that tenant": {
			store.GateQuery{TenantID: id("acme"), NonHumanID: id("helper")},
			gateAcme(store.GateRow{IdentityID: id("helper"), IdentityRole: "member", IdentityTenant: id("acme")}),
		},
		"a tenant's identity, with another tenant named": {
			store.GateQuery{TenantID: id("beta"), NonHumanID: id("helper")},
			store.GateRow{
				TenantStatus: "suspended", HasMembers: true,
				IdentityID: id("helper"), IdentityRole: "member", IdentityTenant: id("acme"),
			},
		},
		"a person is no identity": {store.GateQuery{NonHumanID: id("bob")}, store.GateRow{}},
		"an identity nobody has":  {store.GateQuery{NonHumanID: id("nobody")}, store.GateRow{}},

		"a platform admin": {store.GateQuery{PlatformAdmin: true}, store.GateRow{PlatformAdmin: true}},
		"a platform admin who is switched off": {
			store.GateQuery{CallerID: id("carol"), PlatformAdmin: true}, store.GateRow{},
		},
		"somebody who is no platform admin": {
			store.GateQuery{CallerID: id("bob"), PlatformAdmin: true}, store.GateRow{},
		},
		"a platform admin's identity with the role": {
			store.GateQuery{CallerID: id("setup"), PlatformAdmin: true}, store.GateRow{PlatformAdmin: true},
		},
		"an identity with the role whose owner has it no more": {
			store.GateQuery{CallerID: id("stray"), PlatformAdmin: true}, store.GateRow{},
		},
		"an identity with the role is named": {
			store.GateQuery{NonHumanID: id("stray")},
			store.GateRow{IdentityID: id("stray"), IdentityRole: "owner", IdentityOwner: id("bob")},
		},
		"admin roles for identities": {store.GateQuery{AdminRoles: true}, store.GateRow{AdminRoles: true}},

		"a hold, by the first of two": {
			store.GateQuery{SID: id("recovered"), HoldAfterMs: 999}, store.GateRow{HoldStartedAtMs: 1000},
		},
		"a hold, by the one of two that is not over": {
			store.GateQuery{SID: id("recovered"), HoldAfterMs: 1000}, store.GateRow{HoldStartedAtMs: 2000},
		},
		"a hold that just began": {
			store.GateQuery{SID: id("recovered"), HoldAfterMs: 1999}, store.GateRow{HoldStartedAtMs: 2000},
		},
		"a hold that nothing wrote down begins with its proof": {
			store.GateQuery{SID: id("first"), HoldAfterMs: 2999}, store.GateRow{HoldStartedAtMs: 3000},
		},
		"such a hold, when it is over":      {store.GateQuery{SID: id("first"), HoldAfterMs: 3000}, store.GateRow{}},
		"a hold from before the time asked": {store.GateQuery{SID: id("recovered"), HoldAfterMs: 2000}, store.GateRow{}},
		"a hold nobody asked for":           {store.GateQuery{SID: id("recovered")}, store.GateRow{}},
		"a session opened another way":      {store.GateQuery{SID: id("ordinary"), HoldAfterMs: 1}, store.GateRow{}},

		"everything at once": {
			store.GateQuery{
				SID: id("recovered"), HoldAfterMs: 1, TenantID: id("acme"), DomainIDs: []string{id("beta-domain")},
				InvitationID: id("acme-invitation"), ConnectionID: id("acme-connection"), HumanID: id("bob"),
				NonHumanID: id("robot"), ChildID: id("grown"), PlatformAdmin: true, AdminRoles: true,
			},
			everything,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ask := c.ask
			ask.ProjectID, ask.CallerID = project, cmp.Or(ask.CallerID, id("alice"))
			row, err := reads.Row(ctx, ask)
			require.NoError(t, err)
			assert.Equal(t, gateStands(c.want, roles[ask.CallerID], c.want.CallerPlace), row)

			ask.ProjectID = identity.ProjectOf(other).ID
			row, err = reads.Row(other, ask)
			require.NoError(t, err)
			assert.Equal(t, store.GateRow{}, row, "in another project")
		})
	}
}

// The project a call is about is another one than the token's, so its rows are the only ones read across projects.
func TestGateReadsRowNamedProject(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	id := gateFill(ctx, t, db)
	reads := store.NewGateReads(db)
	live, suspended, others := storetest.Project(t, db), storetest.Project(t, db), storetest.Project(t, db)
	for _, named := range []context.Context{live, suspended} {
		_, err := db.Exec(named, `INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES
			($1, $2, 'admin', 1), ($1, $3, 'owner', 1)`, identity.ProjectOf(named).ID, id("alice"), id("carol"))
		require.NoError(t, err)
	}
	_, err := db.Exec(suspended, `UPDATE projects SET status = 'suspended' WHERE id = $1`, identity.ProjectOf(suspended).ID)
	require.NoError(t, err)

	for name, c := range map[string]struct {
		named  string
		caller string
		// own is the caller's role in the project of their token, and want the one in the project named.
		own, want string
	}{
		"an admin of it":              {identity.ProjectOf(live).ID, "alice", "admin", "admin"},
		"somebody with no part in it": {identity.ProjectOf(live).ID, "bob", "member", ""},
		"an owner who is suspended":   {identity.ProjectOf(live).ID, "carol", "", ""},
		"a project of others":         {identity.ProjectOf(others).ID, "alice", "admin", ""},
		"a suspended one":             {identity.ProjectOf(suspended).ID, "alice", "admin", ""},
		"one that is not there":       {"nobody", "alice", "admin", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row, err := reads.Row(ctx, store.GateQuery{
				ProjectID: identity.ProjectOf(ctx).ID, CallerID: id(c.caller), NamedProjectID: c.named,
			})
			require.NoError(t, err)
			assert.Equal(t, store.GateRow{CallerRole: c.own, ProjectRole: c.want}, row)
		})
	}
}

func TestGateReadsRowPlan(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	id := gateFill(ctx, t, db)
	project := identity.ProjectOf(ctx).ID

	// A table with a few rows is read whole whatever its indexes, so the database is asked to do that only where nothing
	// else is left.
	for _, person := range []string{id("bob"), ""} {
		var plan []string
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			if _, err := db.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
				return err
			}
			var err error
			plan, err = store.All[string](ctx, db, `EXPLAIN `+store.GateRowQuery, project, id("alice"), id("recovered"), int64(1),
				id("acme"), []string{id("acme-domain")}, id("acme-invitation"), id("acme-connection"),
				person, []string{"bob@acme.example"}, id("robot"), id("grown"), project, true, true, id("acme"))
			return err
		}))
		require.NotEmpty(t, plan)
		assert.NotContains(t, strings.Join(plan, "\n"), "Seq Scan")
	}
}

func TestGateReadsCredential(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	reads, other := store.NewGateReads(db), storetest.Project(t, db)
	project := identity.ProjectOf(ctx).ID
	for _, status := range []string{"active", "revoked"} {
		_, err := db.Exec(ctx, `
			INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms)
			VALUES ($2, $1, 'tenant_operator', $3, 'hash', $4, 1)`, project, project+"/"+status, project+"."+status, status)
		require.NoError(t, err)
	}

	for _, status := range []string{"active", "revoked"} {
		want := &store.ProjectCredential{
			ID: project + "/" + status, ProjectID: project, Kind: "tenant_operator", PublicID: project + "." + status,
			SecretHash: "hash", Status: status,
		}
		for name, ctx := range map[string]context.Context{"its own project": ctx, "another project": other, "no project": t.Context()} {
			found, err := reads.Credential(ctx, want.PublicID)
			require.NoError(t, err, name)
			assert.Equal(t, want, found, "%s, asked from %s", status, name)
		}
	}
	found, err := reads.Credential(ctx, project+".nobody")
	require.NoError(t, err)
	assert.Nil(t, found)
}
