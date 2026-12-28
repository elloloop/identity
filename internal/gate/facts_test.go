package gate

import (
	"cmp"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestServiceSee(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	alice := checkInside(w.shop, "alice", identity.RoleOwner)
	ctx := identity.WithCaller(w.shop, checkHuman(w.shop, "alice"))
	see := func(procedure string, named identity.Named) (seen identity.Seen, statements int, err error) {
		statements = w.statements(func() { seen, err = w.See(ctx, procedure, alice.Claims, named) })
		return seen, statements, err
	}

	for _, procedure := range []string{"Renew", "ListMine"} {
		seen, statements, err := see(procedure, identity.Named{TenantID: checkID(w.shop, "acme")})
		require.NoError(t, err, procedure)
		assert.Empty(t, seen, procedure)
		assert.Zero(t, statements, "%s needs no more than its token", procedure)
	}

	seen, statements, err := see("ActOnMember", identity.Named{TenantID: checkID(w.shop, "acme"), UserID: checkID(w.shop, "bob")})
	require.NoError(t, err)
	assert.Equal(t, 1, statements)
	assert.Equal(t, identity.Seen{
		TenantState: tenantIsLive, HasMembers: true, TargetRole: identity.RoleMember, TargetDuties: []string{},
	}, seen)

	seen, statements, err = see("NoSuchCall", identity.Named{})
	require.Error(t, err)
	assert.Empty(t, seen)
	assert.Zero(t, statements)
}

func TestServiceRead(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	id := func(name string) string { return checkID(w.shop, name) }
	alice := checkInside(w.shop, "alice", identity.RoleOwner)
	projectID := identity.ProjectOf(w.shop).ID
	read := func(rule identity.Rule, named identity.Named) (f facts, statements int, err error) {
		a := asked{procedure: "SetSomething", rule: rule, caller: alice, named: named, projectID: projectID, host: w.host}
		statements = w.statements(func() { f, err = w.read(w.shop, a) })
		return f, statements, err
	}

	f, statements, err := read(identity.Rule{Ask: identity.AskSession, Held: true}, identity.Named{})
	require.NoError(t, err)
	assert.Empty(t, f)
	assert.Zero(t, statements)

	everything := identity.Rule{
		Ask: identity.AskTenant, Over: true, Owns: true, Reach: true, Latent: true, Staff: true, Guardian: guardianManages,
	}
	f, statements, err = read(everything, identity.Named{
		TenantID: id("acme"), DomainIDs: []string{id("acme-domain"), id("acme-shop")}, InvitationID: id("acme-invitation"),
		ConnectionID: id("acme-connection"), UserID: id("bob"), NonHumanID: id("robot"), ChildUserID: id("kid"),
	})
	require.NoError(t, err)
	assert.Equal(t, 1, statements, "everything a row asks is one query")
	assert.Equal(t, facts{
		Seen: identity.Seen{
			TenantState: tenantIsLive, HasMembers: true, TargetRole: identity.RoleMember, TargetDuties: []string{},
			ManagesChild: true, AwaitsConsent: true, NonHumanOwner: id("alice"), MayAddNonHuman: identity.NonHumanAddMembers,
		},
		CallerRole: identity.RoleOwner, CallerDuties: []string{}, CallerHasPlace: true,
		CallerPastRule: true, // Acme names nobody who comes in past its rule, so every owner of it does.
		TenantKnown:    true, TargetProjectRole: identity.RoleMember, NonHumanKnown: true,
	}, f)

	over := identity.Rule{Ask: identity.AskTenant, Over: true}
	for written, role := range map[string]string{
		" Bob@ACME.example ":   identity.RoleMember,
		"carol@acme.example":   identity.RoleAdmin, // It is kept in another form than it is written in.
		"nobody@acme.example":  "",
		"alice@beta.example":   "",
		"carol2@acme.example ": "",
	} {
		f, _, err = read(over, identity.Named{TenantID: id("acme"), Address: written})
		require.NoError(t, err, written)
		assert.Equal(t, role, f.TargetRole, "%s: the place of whoever has the address", written)
	}

	f, statements, err = read(over, identity.Named{TenantID: id("acme"), Address: "no address at all"})
	_ = rulesAnswer(t, err, refusal.FirstAdminInvalid)
	assert.Empty(t, f)
	assert.Zero(t, statements)

	var no *identity.Refusal
	failed := errors.New("the keys cannot be read")
	w.addresses = &checkAddresses{err: failed}
	f, _, err = read(over, identity.Named{TenantID: id("acme"), Address: "bob@acme.example"})
	require.ErrorIs(t, err, failed)
	assert.NotErrorAs(t, err, &no, "it is a fault")
	assert.Empty(t, f)

	w.away(func() {
		f, err = w.read(w.shop, asked{rule: over, caller: alice, named: identity.Named{TenantID: id("acme")}, projectID: projectID})
	})
	require.Error(t, err)
	assert.NotErrorAs(t, err, &no, "it is a fault")
	assert.Empty(t, f)
}

// The read says that a hold may be there, and whoever keeps the sessions whether it is.
func TestServiceReadHold(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	projectID := identity.ProjectOf(w.shop).ID
	w.exec(w.shop, t, `UPDATE identifiers SET hold_started_at_ms = $3 WHERE project_id = $1 AND id = $2`,
		checkID(w.shop, "alice-old"), checkNow-1)
	a := asked{procedure: "ChangeOwn", rule: checkAsks["ChangeOwn"], caller: checkHuman(w.shop, "alice"), projectID: projectID}

	f, err := w.read(w.shop, a)
	require.NoError(t, err)
	assert.False(t, f.InHold)
	assert.Empty(t, w.sessions.asked, "nobody asks about a session that is in none")

	a.caller.SID = checkID(w.shop, "recovered")
	f, err = w.read(w.shop, a)
	require.NoError(t, err)
	assert.True(t, f.InHold)
	assert.Equal(t, checkNow-1+holdMs(checkHoldDays), f.HoldUntilMs)
	assert.Equal(t, []string{"held " + projectID + " " + a.caller.SID}, w.sessions.asked)

	w.sessions.released = true
	f, err = w.read(w.shop, a)
	require.NoError(t, err)
	assert.False(t, f.InHold, "a way that needs no wait was proved in the same session")
	assert.Zero(t, f.HoldUntilMs)

	w.sessions.err = errors.New("the session cannot be read")
	f, err = w.read(w.shop, a)
	require.ErrorIs(t, err, w.sessions.err)
	assert.Empty(t, f)
}

func TestServiceReadDefaultRule(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	project := identity.ProjectOf(w.shop)
	project.Ways.DefaultRule = []byte(`{"non_human":`)
	_, err := w.read(identity.WithProject(w.shop, project), asked{
		procedure: "SetSomething", rule: identity.Rule{Ask: identity.AskTenant, Owns: true},
		caller: checkInside(w.shop, "alice", identity.RoleOwner), named: identity.Named{TenantID: checkID(w.shop, "beta")}, projectID: project.ID,
	})
	require.ErrorContains(t, err, "default_rule")
}

func TestAddressValues(t *testing.T) {
	t.Parallel()
	s := New(Deps{Addresses: &checkAddresses{}})
	over := identity.Rule{Ask: identity.AskTenant, Over: true}
	for name, c := range map[string]struct {
		rule  identity.Rule
		named identity.Named
		want  []string
	}{
		"an address":                       {over, identity.Named{Address: "bob@acme.example"}, []string{"kept bob@acme.example", "bob@acme.example"}},
		"none":                             {over, identity.Named{}, nil},
		"an account goes before it":        {over, identity.Named{UserID: rulesBob, Address: "bob@acme.example"}, nil},
		"a row that compares no one":       {identity.Rule{Ask: identity.AskTenant}, identity.Named{Address: "bob@acme.example"}, nil},
		"what is no address, but not read": {identity.Rule{Ask: identity.AskTenant}, identity.Named{Address: "bob"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := s.addressValues(t.Context(), asked{rule: c.rule, named: c.named})
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestWants(t *testing.T) {
	t.Parallel()
	const holdAfter = checkNow - checkHoldDays*24*60*60*1000
	named := identity.Named{
		TenantID: rulesAcme, DomainIDs: []string{"domain-one", "domain-two"}, InvitationID: "invitation-one", ConnectionID: "connection-one",
		UserID: rulesBob, NonHumanID: rulesRobot, ChildUserID: rulesChild, OwnerUserID: rulesBob,
	}
	inProject := func(id string) identity.Named {
		about := named
		about.ProjectID = id
		return about
	}
	withSession := func(c identity.Caller) identity.Caller {
		c.SID = "session-one"
		return c
	}
	owner, ofProject := withSession(rulesHuman(identity.RoleOwner)), withSession(rulesOfProject(identity.RoleAdmin))
	robotAdmin := withSession(rulesNonHuman(identity.RoleAdmin))
	credential := identity.Caller{Credential: rulesCredName}
	tenant := store.GateQuery{
		TenantID: rulesAcme, DomainIDs: named.DomainIDs, InvitationID: "invitation-one", ConnectionID: "connection-one",
	}

	for name, c := range map[string]struct {
		rule    identity.Rule
		caller  identity.Caller
		named   identity.Named
		address []string
		// want is without the project, the caller and the tenant of their token, which are in every query, and without
		// their session and its hold, which held says it reads. stands says that the caller is read by themself.
		want   store.GateQuery
		held   bool
		stands bool
	}{
		"nothing asked": {rule: identity.Rule{Ask: identity.AskNothing}, caller: owner, named: named},
		"any session":   {rule: identity.Rule{Ask: identity.AskSession}, caller: owner, named: named, held: true},
		"a session that is in its hold may pass": {
			rule: identity.Rule{Ask: identity.AskSession, Held: true}, caller: owner, named: named,
		},
		"a tenant's":                          {rule: identity.Rule{Ask: identity.AskTenant}, caller: owner, named: named, want: tenant, held: true},
		"a tenant's, for whoever is held":     {rule: identity.Rule{Ask: identity.AskTenant, Held: true}, caller: owner, named: named, want: tenant},
		"a tenant's, with none named":         {rule: identity.Rule{Ask: identity.AskTenant, Held: true}, caller: owner, stands: true},
		"a tenant's, by a machine credential": {rule: identity.Rule{Ask: identity.AskTenant}, caller: credential, named: named, want: tenant},

		"whoever leaves a tenant from their own space": {
			rule: identity.Rule{Ask: identity.AskTenant, Held: true, Self: true}, caller: ofProject,
			named: identity.Named{TenantID: rulesAcme, UserID: rulesAlice},
			want:  store.GateQuery{TenantID: rulesAcme, CallerTenantID: rulesAcme},
		},
		"whoever leaves a tenant with a token for another": {
			rule: identity.Rule{Ask: identity.AskTenant, Held: true, Self: true}, caller: owner,
			named: identity.Named{TenantID: rulesBeta, UserID: rulesAlice},
			want:  store.GateQuery{TenantID: rulesBeta, CallerTenantID: rulesAcme},
		},
		"whoever names somebody else from their own space": {
			rule: identity.Rule{Ask: identity.AskTenant, Held: true, Self: true}, caller: ofProject,
			named: identity.Named{TenantID: rulesAcme, UserID: rulesBob}, want: store.GateQuery{TenantID: rulesAcme},
		},

		"somebody of a tenant": {
			rule: identity.Rule{Ask: identity.AskTenant, Held: true, Over: true}, caller: owner, named: identity.Named{UserID: rulesBob},
			want: store.GateQuery{HumanID: rulesBob},
		},
		"an address of a tenant": {
			rule: identity.Rule{Ask: identity.AskTenant, Held: true, Over: true}, caller: owner,
			named: identity.Named{Address: "bob@acme.example"}, address: []string{"bob@acme.example"},
			want: store.GateQuery{AddressValues: []string{"bob@acme.example"}},
		},
		"an identity brought into a tenant": {
			rule: identity.Rule{Ask: identity.AskTenant, Held: true, Owns: true}, caller: owner, named: identity.Named{NonHumanID: rulesRobot},
			want: store.GateQuery{NonHumanID: rulesRobot},
		},
		"an identity within reach": {
			rule: identity.Rule{Ask: identity.AskSession, Held: true, Reach: true}, caller: owner, named: named,
			want: store.GateQuery{NonHumanID: rulesRobot},
		},

		"an identity, with its tenant": {
			rule: identity.Rule{Ask: identity.AskItsOwner, Held: true}, caller: owner,
			named: identity.Named{TenantID: rulesBeta, NonHumanID: rulesRobot},
			want:  store.GateQuery{TenantID: rulesBeta, NonHumanID: rulesRobot},
		},
		"an identity, with no tenant named": {
			rule: identity.Rule{Ask: identity.AskItsOwner, Held: true}, caller: owner, named: identity.Named{NonHumanID: rulesRobot},
			want: store.GateQuery{TenantID: rulesAcme, NonHumanID: rulesRobot},
		},
		"an identity, by a token for no tenant": {
			rule: identity.Rule{Ask: identity.AskItsOwner, Held: true}, caller: ofProject, named: identity.Named{NonHumanID: rulesRobot},
			want: store.GateQuery{NonHumanID: rulesRobot},
		},
		"the caller's own identities": {rule: identity.Rule{Ask: identity.AskItsOwner, Held: true}, caller: owner, stands: true},

		"one's own": {rule: identity.Rule{Ask: identity.AskOwnSpace}, caller: owner, named: named, held: true},
		"one's own, with a role in the tenant named": {
			rule: identity.Rule{Ask: identity.AskOwnSpace, Held: true, Role: identity.RoleAdmin}, caller: owner, named: named, want: tenant,
		},
		"one's own, with a role in the tenant and none named": {
			rule: identity.Rule{Ask: identity.AskOwnSpace, Held: true, Role: identity.RoleAdmin}, caller: owner, stands: true,
		},
		"one's own, or by an admin of the project": {
			rule: identity.Rule{Ask: identity.AskOwnSpace, Held: true, ProjectRole: identity.RoleAdmin}, caller: ofProject, stands: true,
		},
		"a child": {
			rule: identity.Rule{Ask: identity.AskOwnSpace, Held: true, Guardian: guardianManages}, caller: owner, named: named,
			want: store.GateQuery{ChildID: rulesChild},
		},
		"a ticket, by somebody without an account": {
			rule: identity.Rule{Ask: identity.AskOwnSpaceRecent, Ticket: "enrolment"}, named: identity.Named{Ticket: "ticket-one"},
		},
		"a tenant nobody has claimed": {
			rule: identity.Rule{Ask: identity.AskOwnSpace, Held: true, Latent: true}, caller: owner, named: named, want: tenant,
		},
		"a tenant, for the product's staff": {
			rule: identity.Rule{Ask: identity.AskOwnSpace, Held: true, Staff: true}, caller: ofProject, named: named, want: tenant,
		},

		"the token's own project": {rule: identity.Rule{Ask: identity.AskProject, Held: true}, caller: ofProject, named: named, stands: true},
		"a project named": {
			rule: identity.Rule{Ask: identity.AskProject, Held: true}, caller: rulesFrom(ofProject, rulesConsole), named: inProject(rulesOther),
			want: store.GateQuery{NamedProjectID: rulesOther},
		},
		"a project named, by the host's staff": {
			rule: identity.Rule{Ask: identity.AskProject, Held: true}, caller: rulesFrom(ofProject, rulesStaff), named: inProject(rulesOther),
			want: store.GateQuery{NamedProjectID: rulesOther, PlatformAdmin: true},
		},
		"somebody of the token's project": {
			rule: identity.Rule{Ask: identity.AskProject, Held: true, Over: true}, caller: ofProject, named: inProject(rulesShop),
			want: store.GateQuery{NamedProjectID: rulesShop, HumanID: rulesBob},
		},
		"somebody of another project, whose accounts are out of the token's reach": {
			rule: identity.Rule{Ask: identity.AskProject, Held: true, Over: true}, caller: rulesFrom(ofProject, rulesConsole), named: inProject(rulesOther),
			want: store.GateQuery{NamedProjectID: rulesOther},
		},
		"a project, by its credential": {rule: identity.Rule{Ask: identity.AskProject}, caller: credential, named: inProject(rulesShop)},
		"an operator's": {
			rule: identity.Rule{Ask: identity.AskOperator}, caller: rulesFrom(ofProject, rulesStaff), named: inProject(rulesOther),
			want: store.GateQuery{NamedProjectID: rulesOther, PlatformAdmin: true}, held: true,
		},
		"an operator's, by the server itself": {
			rule:   identity.Rule{Ask: identity.AskOperator},
			caller: identity.Caller{Credential: serverName, Operator: true, ProjectID: rulesStaff}, named: inProject(rulesOther),
		},
		"an identity of the staff project, by its owner": {
			rule: identity.Rule{Ask: identity.AskItsOwner, Held: true, Reach: true}, caller: rulesFrom(ofProject, rulesStaff),
			named: identity.Named{NonHumanID: rulesRobot}, want: store.GateQuery{NonHumanID: rulesRobot, PlatformAdmin: true},
		},
		"an identity of the token's project": {
			rule: identity.Rule{Ask: identity.AskProject, Held: true, Reach: true}, caller: ofProject,
			named: identity.Named{ProjectID: rulesShop, NonHumanID: rulesRobot},
			want:  store.GateQuery{NamedProjectID: rulesShop, NonHumanID: rulesRobot},
		},
		"an identity of another project, which is out of the token's reach": {
			rule: identity.Rule{Ask: identity.AskProject, Held: true, Reach: true}, caller: rulesFrom(ofProject, rulesConsole),
			named: identity.Named{ProjectID: rulesOther, NonHumanID: rulesRobot}, want: store.GateQuery{NamedProjectID: rulesOther},
		},

		"a non-human admin": {
			rule: identity.Rule{Ask: identity.AskTenant, Held: true}, caller: robotAdmin, want: store.GateQuery{AdminRoles: true},
		},
		"a non-human admin of the project": {
			rule: identity.Rule{Ask: identity.AskProject, Held: true},
			caller: identity.Caller{UserID: rulesAlice, SID: "session-one", ProjectID: rulesShop, Claims: identity.Claims{
				Kind: identity.ClaimNonHuman, Role: identity.RoleAdmin,
			}},
			want: store.GateQuery{AdminRoles: true},
		},
		"a non-human identity, where no role is compared": {rule: identity.Rule{Ask: identity.AskSession, Held: true}, caller: robotAdmin},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := rulesCall(c.rule, c.caller, c.named)
			a.projectID = c.caller.ProjectID
			want := c.want
			if c.held {
				want.SID, want.HoldAfterMs = "session-one", holdAfter
			}
			if c.stands || !asksNothing(want) {
				want.ProjectID, want.CallerID = c.caller.ProjectID, c.caller.UserID
				want.CallerTenantID = cmp.Or(want.CallerTenantID, c.caller.Claims.Tenant)
			}
			assert.Equal(t, want, wants(a, c.address, checkNow, checkHoldDays))
		})
	}
}

func TestFactsOf(t *testing.T) {
	t.Parallel()
	const began = int64(1_000)
	ends := began + holdMs(checkHoldDays)
	owns := identity.Rule{Ask: identity.AskTenant, Owns: true}
	live := func(change func(row *store.GateRow, f *facts)) (store.GateRow, facts) {
		row, f := store.GateRow{TenantStatus: "claimed", HasMembers: true}, rulesLive()
		change(&row, &f)
		return row, f
	}

	for name, c := range map[string]struct {
		rule        identity.Rule
		defaultRule string
		nowMs       int64
		change      func(row *store.GateRow, f *facts)
	}{
		"a live tenant": {change: func(*store.GateRow, *facts) {}},
		"a tenant that is not there": {change: func(row *store.GateRow, f *facts) {
			*row = store.GateRow{}
			*f = facts{}
		}},
		"a suspended tenant": {change: func(row *store.GateRow, f *facts) {
			row.TenantStatus, f.TenantState = "suspended", tenantIsSuspended
		}},
		"a latent tenant without a member": {change: func(row *store.GateRow, f *facts) {
			row.TenantStatus, row.HasMembers = "latent", false
			f.TenantState, f.HasMembers = tenantIsLatent, false
		}},
		"a domain of another tenant": {change: func(row *store.GateRow, f *facts) {
			row.Elsewhere, f.Elsewhere = identity.NamedDomain, identity.NamedDomain
		}},

		"somebody with a place": {change: func(row *store.GateRow, f *facts) {
			row.Accounts = []store.GateAccount{{
				ID: rulesBob, Kind: identity.UserKindHuman, ProjectRole: identity.RoleOwner,
				PlaceRole: identity.RoleAdmin, PlaceDuties: []string{identity.DutyPeople},
			}}
			row.InvitedRole, f.TargetProjectRole = identity.RoleGuest, identity.RoleOwner
			f.TargetRole, f.TargetDuties = identity.RoleAdmin, []string{identity.DutyPeople}
		}},
		"an account that is no person": {change: func(row *store.GateRow, f *facts) {
			row.Accounts = []store.GateAccount{{ID: rulesRobot, Kind: identity.UserKindNonHuman, ProjectRole: identity.RoleMember}}
			f.TargetNonHuman, f.TargetProjectRole = true, identity.RoleMember
		}},
		"an invitation's role": {change: func(row *store.GateRow, f *facts) {
			row.InvitedRole, f.TargetRole = identity.RoleAdmin, identity.RoleAdmin
		}},
		"a child, a role in another project and what the project allows": {change: func(row *store.GateRow, f *facts) {
			row.Manages, row.AwaitsParent, row.ProjectRole, row.PlatformAdmin, row.AdminRoles = true, true, identity.RoleAdmin, true, true
			f.ManagesChild, f.AwaitsConsent, f.ProjectRole, f.PlatformAdmin, f.AdminRolesAllowed = true, true, identity.RoleAdmin, true, true
		}},

		"what the tenant's rule says of identities": {
			rule: owns, defaultRule: `{"non_human":{"may_add":"members"}}`,
			change: func(row *store.GateRow, f *facts) {
				row.MayAdd, f.MayAddNonHuman = identity.NonHumanAddOwnersAdmins, identity.NonHumanAddOwnersAdmins
			},
		},
		"the project's default, where the tenant's says nothing": {
			rule: owns, defaultRule: `{"non_human":{"may_add":"members"}}`,
			change: func(_ *store.GateRow, f *facts) { f.MayAddNonHuman = identity.NonHumanAddMembers },
		},
		"no rule at all": {
			rule: owns, change: func(_ *store.GateRow, f *facts) { f.MayAddNonHuman = identity.NonHumanAddOwnersAdmins },
		},
		"a default that cannot be read, where nobody asks": {defaultRule: `{`, change: func(*store.GateRow, *facts) {}},

		"no hold": {nowMs: began, change: func(*store.GateRow, *facts) {}},
		"a hold a millisecond before its end": {nowMs: ends - 1, change: func(row *store.GateRow, f *facts) {
			row.HoldStartedAtMs, f.InHold, f.HoldUntilMs = began, true, ends
		}},
		"a hold at its end": {nowMs: ends, change: func(row *store.GateRow, _ *facts) { row.HoldStartedAtMs = began }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row, want := live(c.change)
			a := rulesCall(c.rule, rulesHuman(identity.RoleOwner), identity.Named{TenantID: rulesAcme})
			got, err := factsOf(a, row, []byte(c.defaultRule), c.nowMs, checkHoldDays)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}

	_, err := factsOf(asked{rule: owns}, store.GateRow{}, []byte(`{`), 0, checkHoldDays)
	require.Error(t, err)
}

// An address may mean several accounts, and whoever acts on it acts on all of them.
func TestFactsMeans(t *testing.T) {
	t.Parallel()
	account := func(projectRole, placeRole string, duties ...string) store.GateAccount {
		return store.GateAccount{Kind: identity.UserKindHuman, ProjectRole: projectRole, PlaceRole: placeRole, PlaceDuties: duties}
	}
	robot := account(identity.RoleMember, identity.RoleGuest)
	robot.Kind = identity.UserKindNonHuman
	const people, domains = identity.DutyPeople, identity.DutyDomains
	member, one := account(identity.RoleMember, identity.RoleMember), account(identity.RoleAdmin, identity.RoleAdmin, people)

	for name, c := range map[string]struct {
		accounts    []store.GateAccount
		invited     string
		role        string
		duties      []string
		projectRole string
		nonHuman    bool
	}{
		"nobody":                        {},
		"somebody without a place":      {accounts: []store.GateAccount{account(identity.RoleOwner, "")}, projectRole: identity.RoleOwner},
		"a member and an admin":         {accounts: []store.GateAccount{member, one}, role: identity.RoleAdmin, duties: []string{people}, projectRole: identity.RoleAdmin},
		"the same, the other way round": {accounts: []store.GateAccount{one, member}, role: identity.RoleAdmin, duties: []string{people}, projectRole: identity.RoleAdmin},
		"two admins, with the duties of both": {
			accounts: []store.GateAccount{one, account(identity.RoleMember, identity.RoleAdmin, domains)},
			role:     identity.RoleAdmin, duties: []string{people, domains}, projectRole: identity.RoleAdmin,
		},
		"an admin with one duty and one with all": {
			accounts: []store.GateAccount{one, account(identity.RoleMember, identity.RoleAdmin)}, role: identity.RoleAdmin, projectRole: identity.RoleAdmin,
		},
		"an admin with all duties and one with one": {
			accounts: []store.GateAccount{account(identity.RoleMember, identity.RoleAdmin), one}, role: identity.RoleAdmin, projectRole: identity.RoleAdmin,
		},
		"an admin and an owner": {accounts: []store.GateAccount{one, account("", identity.RoleOwner)}, role: identity.RoleOwner, projectRole: identity.RoleAdmin},
		"a person and a non-human identity": {
			accounts: []store.GateAccount{member, robot}, role: identity.RoleMember, projectRole: identity.RoleMember, nonHuman: true,
		},
		"an invitation for an admin, which says no duties": {
			accounts: []store.GateAccount{one}, invited: identity.RoleAdmin, role: identity.RoleAdmin, projectRole: identity.RoleAdmin,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var f facts
			f.means(c.accounts, c.invited)
			assert.Equal(t, c.role, f.TargetRole)
			assert.Equal(t, c.duties, f.TargetDuties)
			assert.Equal(t, c.projectRole, f.TargetProjectRole)
			assert.Equal(t, c.nonHuman, f.TargetNonHuman)
		})
	}
	assert.Equal(t, []string{people}, one.PlaceDuties, "what was read is not written into")
}

func TestFactsOfIdentity(t *testing.T) {
	t.Parallel()
	raised := store.GateRow{IdentityID: rulesRobot, IdentityRole: identity.RoleMember, Places: []store.GatePlace{
		{TenantID: rulesBeta, CallerRole: identity.RoleMember, IdentityRole: identity.RoleAdmin},
	}}
	ofHost := store.GateRow{IdentityID: rulesRobot, IdentityRole: identity.RoleOwner, SuspendedAuthority: int16(identity.NonHumanIdentityAuthorityOperator)}
	byHost := ofHost
	byHost.PlatformAdmin = true
	byAdmin := func(endsAtMs int64) store.GateRow {
		row := raised
		row.Places = []store.GatePlace{{
			TenantID: rulesBeta, CallerRole: identity.RoleOwner, CallerEndsAtMs: endsAtMs, IdentityRole: identity.RoleAdmin,
		}}
		return row
	}
	inTokens := raised
	inTokens.Places = []store.GatePlace{{TenantID: rulesAcme, CallerRole: identity.RoleGuest, IdentityRole: identity.RoleAdmin}}
	suspendedBy := func(authority int16) store.GateRow {
		return store.GateRow{
			IdentityID: rulesRobot, IdentityRole: identity.RoleMember, IdentityOwner: rulesAlice, SuspendedAuthority: authority,
		}
	}
	// standing is a row in which the caller stands as some claims say.
	standing := func(row store.GateRow, claims identity.Claims) store.GateRow {
		row.CallerRole = claims.Role
		if claims.Tenant != "" {
			row.CallerPlace = &store.GateStanding{Open: true, Role: claims.TenantRole, Duties: claims.TenantDuties}
		}
		return row
	}
	for name, c := range map[string]struct {
		row          store.GateRow
		caller       identity.Caller
		outranks     bool
		suspendedToo bool
	}{
		"an admin in a tenant where the caller is a member":       {row: raised, caller: rulesHuman(identity.RoleOwner), outranks: true},
		"an admin in a tenant where the caller is an owner":       {row: byAdmin(0), caller: rulesHuman(identity.RoleOwner)},
		"the same, a moment before the caller's place there ends": {row: byAdmin(checkNow + 1), caller: rulesHuman(identity.RoleOwner)},
		"the same, when it ends":                                  {row: byAdmin(checkNow), caller: rulesHuman(identity.RoleOwner), outranks: true},
		"the same, to an admin of the project":                    {row: raised, caller: rulesOfProject(identity.RoleAdmin)},
		"an admin in the token's tenant, which says owner":        {row: inTokens, caller: rulesHuman(identity.RoleOwner)},
		"an admin in the token's tenant, which says member":       {row: inTokens, caller: rulesHuman(identity.RoleMember), outranks: true},
		"suspended by its owner":                                  {row: suspendedBy(int16(identity.NonHumanIdentityAuthorityOwner)), caller: rulesHuman(identity.RoleMember)},
		"suspended by an admin of the project":                    {row: suspendedBy(int16(identity.NonHumanIdentityAuthorityProjectAdmin)), caller: rulesHuman(identity.RoleOwner), suspendedToo: true},
		"suspended by an admin of the project, to another one":    {row: suspendedBy(int16(identity.NonHumanIdentityAuthorityProjectAdmin)), caller: rulesOfProject(identity.RoleAdmin)},
		"the host's own, to an admin of the staff project": {
			row: ofHost, caller: rulesFrom(rulesOfProject(identity.RoleAdmin), rulesStaff), outranks: true, suspendedToo: true,
		},
		"the host's own, to one of the host's own staff": {row: byHost, caller: rulesFrom(rulesOfProject(""), rulesStaff)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, err := factsOf(rulesCall(identity.Rule{Ask: identity.AskItsOwner, Reach: true}, c.caller, identity.Named{NonHumanID: rulesRobot}),
				standing(c.row, c.caller.Claims), nil, checkNow, checkHoldDays)
			require.NoError(t, err)
			assert.True(t, f.NonHumanKnown)
			assert.Equal(t, c.outranks, f.NonHumanOutranks)
			assert.Equal(t, c.suspendedToo, f.SuspendedFromAbove)
		})
	}
	// What the caller is in the token's tenant is never written into the row that was read.
	assert.Equal(t, identity.RoleGuest, inTokens.Places[0].CallerRole)

	// An owner of the tenant and an admin of the project, whose tokens say so still.
	for _, c := range []struct {
		row    store.GateRow
		caller identity.Caller
	}{{inTokens, rulesHuman(identity.RoleOwner)}, {raised, rulesOfProject(identity.RoleAdmin)}} {
		was := rulesCall(identity.Rule{Ask: identity.AskItsOwner, Reach: true}, c.caller, identity.Named{NonHumanID: rulesRobot})
		f, err := factsOf(was, standing(c.row, identity.Claims{}), nil, checkNow, checkHoldDays)
		require.NoError(t, err)
		assert.True(t, f.NonHumanOutranks, "a role that was taken outranks nobody")
	}
}

// How the caller stands is what was read, and never what their token says.
func TestFactsStands(t *testing.T) {
	t.Parallel()
	place := func(open bool, endsAtMs int64) *store.GateStanding {
		return &store.GateStanding{Open: open, Role: identity.RoleAdmin, Duties: []string{identity.DutyPeople}, EndsAtMs: endsAtMs}
	}
	named := func(open bool) *store.GateStanding {
		p := place(open, 0)
		p.PastRule = true
		return p
	}
	open := facts{CallerRole: identity.RoleAdmin, CallerDuties: []string{identity.DutyPeople}, CallerHasPlace: true}
	past := open
	past.CallerPastRule = true
	inside, outside := rulesHuman(identity.RoleOwner), rulesOfProject(identity.RoleOwner)
	for name, c := range map[string]struct {
		caller identity.Caller
		row    store.GateRow
		want   facts
	}{
		"nothing was read":                  {inside, store.GateRow{}, facts{}},
		"a place without an end":            {inside, store.GateRow{CallerPlace: place(true, 0)}, open},
		"a place the rule names":            {inside, store.GateRow{CallerPlace: named(true)}, past},
		"the same, that was closed":         {inside, store.GateRow{CallerPlace: named(false)}, facts{CallerHasPlace: true}},
		"a place a moment before its end":   {inside, store.GateRow{CallerPlace: place(true, checkNow+1)}, open},
		"a place at its end":                {inside, store.GateRow{CallerPlace: place(true, checkNow)}, facts{CallerHasPlace: true}},
		"a place that was closed":           {inside, store.GateRow{CallerPlace: place(false, 0)}, facts{CallerHasPlace: true}},
		"a place, by a token for no tenant": {outside, store.GateRow{CallerPlace: place(true, 0)}, facts{CallerHasPlace: true}},
		"an admin of the project":           {outside, store.GateRow{CallerRole: identity.RoleAdmin}, facts{CallerProjectRole: identity.RoleAdmin}},
		"a member of the project":           {outside, store.GateRow{CallerRole: identity.RoleMember}, facts{}},
		"a guest of the project":            {outside, store.GateRow{CallerRole: identity.RoleGuest}, facts{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var f facts
			f.stands(asked{caller: c.caller}, c.row, checkNow)
			assert.Equal(t, c.want, f)
		})
	}
}

func TestAuthorityOver(t *testing.T) {
	t.Parallel()
	ofAcme := facts{Seen: identity.Seen{NonHumanTenant: rulesAcme}}
	ofAlice := facts{Seen: identity.Seen{NonHumanOwner: rulesAlice}}
	for name, c := range map[string]struct {
		caller identity.Caller
		f      facts
		want   identity.NonHumanIdentityAuthority
	}{
		"an admin of the project":        {rulesOfProject(identity.RoleAdmin), ofAlice, identity.NonHumanIdentityAuthorityProjectAdmin},
		"the tenant's admin":             {rulesHuman(identity.RoleAdmin), ofAcme, identity.NonHumanIdentityAuthorityTenantAdmin},
		"the tenant's, without the duty": {rulesHuman(identity.RoleAdmin, identity.DutyPeople), ofAcme, identity.NonHumanIdentityAuthorityNone},
		"an admin of another tenant": {
			rulesHuman(identity.RoleAdmin), facts{Seen: identity.Seen{NonHumanTenant: rulesBeta}}, identity.NonHumanIdentityAuthorityNone,
		},
		"its owner":     {rulesHuman(identity.RoleMember), ofAlice, identity.NonHumanIdentityAuthorityOwner},
		"somebody else": {rulesHuman(identity.RoleOwner), facts{Seen: identity.Seen{NonHumanOwner: rulesBob}}, identity.NonHumanIdentityAuthorityNone},
		"nobody's, by nobody": {
			identity.Caller{}, facts{}, identity.NonHumanIdentityAuthorityNone,
		},
		"one of the host's own staff": {
			rulesFrom(rulesOfProject(""), rulesStaff), facts{PlatformAdmin: true}, identity.NonHumanIdentityAuthorityOperator,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, authorityOver(rulesCall(identity.Rule{}, c.caller, identity.Named{}), rulesStands(c.caller, c.f)))
		})
	}
}

func TestMayAdd(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		ofTenant, defaultRule, want string
	}{
		"nothing anywhere":                  {"", "", identity.NonHumanAddOwnersAdmins},
		"a default without a word":          {"", `{"members":{}}`, identity.NonHumanAddOwnersAdmins},
		"the default":                       {"", `{"non_human":{"may_add":"owners_and_admins"}}`, identity.NonHumanAddOwnersAdmins},
		"the tenant's before the default":   {identity.NonHumanAddNobody, `{"non_human":{"may_add":"members"}}`, identity.NonHumanAddNobody},
		"the tenant's without a default":    {identity.NonHumanAddMembers, "", identity.NonHumanAddMembers},
		"a word of the tenant's nobody has": {"everybody", `{"non_human":{"may_add":"members"}}`, identity.NonHumanAddNobody},
		"a word of the default nobody has":  {"", `{"non_human":{"may_add":"everybody"}}`, identity.NonHumanAddNobody},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := mayAdd(c.ofTenant, []byte(c.defaultRule))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
	_, err := mayAdd("", []byte(`{"non_human":[]}`))
	require.ErrorContains(t, err, "default_rule")
	got, err := mayAdd(identity.NonHumanAddMembers, []byte(`{`))
	require.NoError(t, err, "a default nobody needs is not read")
	assert.Equal(t, identity.NonHumanAddMembers, got)
}

func TestHoldMs(t *testing.T) {
	t.Parallel()
	assert.Equal(t, (7 * 24 * time.Hour).Milliseconds(), holdMs(7))
	assert.Zero(t, holdMs(0))
}

// See reads what Check compares that the token does not say.
func (s *Service) See(ctx context.Context, procedure string, token identity.Claims, named identity.Named) (identity.Seen, error) {
	rule, err := s.ruleOf(procedure)
	if err != nil {
		return identity.Seen{}, err
	}
	caller := identity.CallerOf(ctx)
	caller.Claims = token
	f, err := s.read(ctx, asked{
		procedure: procedure, rule: rule, caller: caller, named: named, projectID: identity.ProjectOf(ctx).ID, host: s.host,
	})
	return f.Seen, err
}
