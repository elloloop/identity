package gate

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// The names the tests of the rules use for whom and what a call is about.
const (
	rulesAlice    = "user-alice"
	rulesBob      = "user-bob"
	rulesAcme     = "tenant-acme"
	rulesBeta     = "tenant-beta"
	rulesRobot    = "non-human-robot"
	rulesChild    = "user-child"
	rulesShop     = "project-shop"
	rulesOther    = "project-other"
	rulesConsole  = "project-console"
	rulesStaff    = "project-staff"
	rulesCredName = "credential-one"
)

// rulesAnswer asserts that a call passed, where reason is empty, or that it was refused for that reason, and returns
// the refusal.
func rulesAnswer(t *testing.T, err error, reason refusal.Reason) *identity.Refusal {
	t.Helper()
	if reason == "" {
		require.NoError(t, err)
		return nil
	}
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	assert.Equal(t, reason, no.Reason)
	assert.NotEmpty(t, no.Say)
	return no
}

// rulesHuman is a caller with an account and a token for Acme.
func rulesHuman(role string, duties ...string) identity.Caller {
	return identity.Caller{UserID: rulesAlice, ProjectID: rulesShop, Claims: identity.Claims{
		Kind: identity.ClaimPerson, Tenant: rulesAcme, TenantRole: role, TenantDuties: duties,
	}}
}

// rulesNonHuman is a non-human identity with a token for Acme.
func rulesNonHuman(role string) identity.Caller {
	c := rulesHuman(role)
	c.Claims.Kind = identity.ClaimNonHuman
	return c
}

// rulesOfProject is a caller with a role in the project and a token for no tenant.
func rulesOfProject(role string) identity.Caller {
	return identity.Caller{UserID: rulesAlice, ProjectID: rulesShop, Claims: identity.Claims{
		Kind: identity.ClaimPerson, Role: role,
	}}
}

// rulesRobotOfProject is a non-human identity that the project made one of its admins.
func rulesRobotOfProject() identity.Caller {
	c := rulesOfProject(identity.RoleAdmin)
	c.Claims.Kind = identity.ClaimNonHuman
	return c
}

// rulesStands are the same facts where the database says of the caller what their token says.
func rulesStands(caller identity.Caller, f facts) facts {
	f.CallerRole, f.CallerDuties = caller.Claims.TenantRole, caller.Claims.TenantDuties
	f.CallerPastRule = caller.Claims.BreakGlass
	f.CallerHasPlace, f.CallerProjectRole = caller.Claims.TenantRole != "", caller.Claims.Role
	return f
}

func TestHolds(t *testing.T) {
	t.Parallel()
	roles := []string{"", identity.RoleGuest, identity.RoleMember, identity.RoleAdmin, identity.RoleOwner}
	for i, role := range roles {
		for j, least := range roles {
			assert.Equal(t, i >= j, holds(role, least), "%q is at least %q", role, least)
		}
	}
	assert.False(t, holds("superuser", identity.RoleGuest), "a word that is no role gives nothing")
	assert.False(t, holds("Owner", identity.RoleGuest), "a role is written one way")
	assert.False(t, holds(identity.RoleOwner, "superuser"), "nobody has a role that is none")
	assert.True(t, holds("superuser", ""), "where nothing is asked, anybody passes")
}

func TestHasDuty(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		role   string
		duties []string
		duty   string
		want   bool
	}{
		"an owner has every one":                    {identity.RoleOwner, nil, identity.DutySecurity, true},
		"an owner with some listed has every one":   {identity.RoleOwner, []string{identity.DutyPeople}, identity.DutySecurity, true},
		"an admin with none listed has every one":   {identity.RoleAdmin, nil, identity.DutyDomains, true},
		"an admin has one that is listed":           {identity.RoleAdmin, []string{identity.DutyPeople, identity.DutyDomains}, identity.DutyDomains, true},
		"an admin has none that is not listed":      {identity.RoleAdmin, []string{identity.DutyPeople}, identity.DutyDomains, false},
		"a member has none":                         {identity.RoleMember, nil, identity.DutyPeople, false},
		"a member with one listed has none":         {identity.RoleMember, []string{identity.DutyPeople}, identity.DutyPeople, false},
		"a guest has none":                          {identity.RoleGuest, nil, identity.DutyPeople, false},
		"somebody without a role has none":          {"", nil, identity.DutyPeople, false},
		"where no duty is asked, a member passes":   {identity.RoleMember, nil, "", true},
		"where no duty is asked, no role passes":    {"", nil, "", true},
		"an admin has none that is no duty of ours": {identity.RoleAdmin, []string{identity.DutyPeople}, "everything", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, hasDuty(c.role, c.duties, c.duty))
		})
	}
}

func TestStandsOver(t *testing.T) {
	t.Parallel()
	people := []string{identity.DutyPeople}
	twoDuties := []string{identity.DutyDomains, identity.DutyPeople}
	everyDuty := []string{identity.DutyNonHuman, identity.DutySecurity, identity.DutyDomains, identity.DutyPeople}
	for name, c := range map[string]struct {
		role        string
		duties      []string
		other       string
		otherDuties []string
		want        bool
	}{
		"an owner over an owner":                           {identity.RoleOwner, nil, identity.RoleOwner, nil, true},
		"an owner over an admin":                           {identity.RoleOwner, nil, identity.RoleAdmin, nil, true},
		"an owner over somebody with no place":             {identity.RoleOwner, nil, "", nil, true},
		"an admin over an owner":                           {identity.RoleAdmin, nil, identity.RoleOwner, nil, false},
		"an admin over a member":                           {identity.RoleAdmin, people, identity.RoleMember, nil, true},
		"an admin over a guest":                            {identity.RoleAdmin, people, identity.RoleGuest, nil, true},
		"an admin over somebody with no place":             {identity.RoleAdmin, people, "", nil, true},
		"an admin with all over an admin with all":         {identity.RoleAdmin, nil, identity.RoleAdmin, nil, true},
		"an admin with all listed over an admin with all":  {identity.RoleAdmin, everyDuty, identity.RoleAdmin, nil, true},
		"an admin with all over an admin with one":         {identity.RoleAdmin, nil, identity.RoleAdmin, people, true},
		"an admin with two over an admin with one of them": {identity.RoleAdmin, twoDuties, identity.RoleAdmin, people, true},
		"an admin over an admin limited the same":          {identity.RoleAdmin, people, identity.RoleAdmin, people, true},
		"an admin with one over an admin with two":         {identity.RoleAdmin, people, identity.RoleAdmin, twoDuties, false},
		"an admin with one over an admin with all":         {identity.RoleAdmin, people, identity.RoleAdmin, nil, false},
		"an admin with one over an admin with another":     {identity.RoleAdmin, people, identity.RoleAdmin, []string{identity.DutyDomains}, false},
		"a member over a guest":                            {identity.RoleMember, nil, identity.RoleGuest, nil, false},
		"a member over a member":                           {identity.RoleMember, nil, identity.RoleMember, nil, false},
		"a member over somebody with no place":             {identity.RoleMember, nil, "", nil, false},
		"somebody with no place over somebody with none":   {"", nil, "", nil, false},
		"a word that is no role over a guest":              {"superuser", nil, identity.RoleGuest, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, standsOver(c.role, c.duties, c.other, c.otherDuties))
			assert.Equal(t, c.want, StandsOver(c.role, c.duties, c.other, c.otherDuties), "the exported one is the same")
		})
	}
}

func TestRoleInTenant(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		caller  identity.Caller
		allowed bool
		role    string
		duties  []string
	}{
		"a person keeps role and duties":                 {rulesHuman(identity.RoleAdmin, identity.DutyPeople), false, identity.RoleAdmin, []string{identity.DutyPeople}},
		"a non-human admin where the project allows it":  {rulesNonHuman(identity.RoleAdmin), true, identity.RoleAdmin, nil},
		"a non-human admin where it does not":            {rulesNonHuman(identity.RoleAdmin), false, identity.RoleMember, nil},
		"a non-human owner where it does":                {rulesNonHuman(identity.RoleOwner), true, identity.RoleAdmin, nil},
		"a non-human owner where it does not":            {rulesNonHuman(identity.RoleOwner), false, identity.RoleMember, nil},
		"a non-human member stays one":                   {rulesNonHuman(identity.RoleMember), false, identity.RoleMember, nil},
		"a non-human guest does not become a member":     {rulesNonHuman(identity.RoleGuest), false, identity.RoleGuest, nil},
		"a non-human identity with no role gets none":    {rulesNonHuman(""), false, "", nil},
		"a machine credential has none in the token's":   {identity.Caller{Credential: rulesCredName}, true, "", nil},
		"a person is not asked what a non-human one may": {rulesHuman(identity.RoleOwner), false, identity.RoleOwner, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := rulesStands(c.caller, facts{Seen: identity.Seen{AdminRolesAllowed: c.allowed}})
			role, duties := roleInTenant(asked{caller: c.caller}, f)
			assert.Equal(t, c.role, role)
			assert.Equal(t, c.duties, duties)
		})
	}
	limited := rulesNonHuman(identity.RoleAdmin)
	limited.Claims.TenantDuties = []string{identity.DutyPeople}
	_, duties := roleInTenant(asked{caller: limited}, rulesStands(limited, facts{}))
	assert.Empty(t, duties, "a member has no duties")

	was := asked{caller: rulesHuman(identity.RoleOwner, identity.DutyPeople)}
	role, duties := roleInTenant(was, facts{CallerHasPlace: true})
	assert.Empty(t, role, "what a token says of a place that was closed counts for nothing")
	assert.Empty(t, duties)
	role, duties = roleInTenant(was, facts{CallerRole: identity.RoleAdmin, CallerDuties: []string{identity.DutyDomains}})
	assert.Equal(t, identity.RoleAdmin, role)
	assert.Equal(t, []string{identity.DutyDomains}, duties)
}

func TestProjectRole(t *testing.T) {
	t.Parallel()
	robot := rulesOfProject(identity.RoleAdmin)
	robot.Claims.Kind = identity.ClaimNonHuman
	allowed, not := facts{Seen: identity.Seen{AdminRolesAllowed: true}}, facts{}

	of := func(caller identity.Caller, f facts) string {
		return projectRole(asked{caller: caller}, rulesStands(caller, f))
	}
	assert.Equal(t, identity.RoleAdmin, of(rulesOfProject(identity.RoleAdmin), not))
	assert.Empty(t, of(rulesHuman(identity.RoleOwner), not), "a tenant's owner has none in the project")
	assert.Equal(t, identity.RoleAdmin, of(robot, allowed))
	assert.Empty(t, of(robot, not), "the project lets no non-human identity have such a role")

	assert.Empty(t, projectRole(asked{caller: rulesOfProject(identity.RoleAdmin)}, not), "the role was taken since the token was made")
	assert.Equal(t, identity.RoleAdmin, projectRole(asked{caller: rulesOfProject("")}, facts{CallerProjectRole: identity.RoleAdmin}))
}

func TestMayActOn(t *testing.T) {
	t.Parallel()
	over := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Over: true}
	leave := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Over: true, Self: true}
	other := identity.Rule{Ask: identity.AskProject, ProjectRole: identity.RoleAdmin, Other: true}
	ofProject := identity.Rule{Ask: identity.AskProject, ProjectRole: identity.RoleAdmin, Over: true}
	bob, alice := identity.Named{UserID: rulesBob}, identity.Named{UserID: rulesAlice}
	anOwner := facts{Seen: identity.Seen{TargetRole: identity.RoleOwner}}
	admin, owner := verdict{Role: identity.RoleAdmin}, verdict{Role: identity.RoleOwner}

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		named  identity.Named
		v      verdict
		f      facts
		want   refusal.Reason
	}{
		"an admin on an owner":               {over, rulesHuman(identity.RoleAdmin), bob, admin, anOwner, refusal.NamedAboveCaller},
		"an owner on an owner":               {over, rulesHuman(identity.RoleOwner), bob, owner, anOwner, ""},
		"an admin on an owner by an address": {over, rulesHuman(identity.RoleAdmin), identity.Named{Address: "bob@acme.example"}, admin, anOwner, refusal.NamedAboveCaller},
		"an admin on an invitation that makes an owner": {
			over, rulesHuman(identity.RoleAdmin), identity.Named{InvitationID: "invitation-one"}, admin, anOwner, refusal.NamedAboveCaller,
		},
		"an admin with one duty on an admin with all": {
			over, rulesHuman(identity.RoleAdmin), bob,
			verdict{Role: identity.RoleAdmin, Duties: []string{identity.DutyPeople}},
			facts{Seen: identity.Seen{TargetRole: identity.RoleAdmin}},
			refusal.NamedAboveCaller,
		},
		"somebody unknown passes, and the handler answers": {over, rulesHuman(identity.RoleAdmin), bob, admin, facts{}, ""},
		"somebody outside the tenant passes":               {over, rulesHuman(identity.RoleAdmin), bob, admin, facts{TargetProjectRole: identity.RoleOwner}, ""},
		"nobody named means everybody":                     {over, rulesHuman(identity.RoleAdmin), identity.Named{TenantID: rulesAcme}, admin, anOwner, ""},
		"a row without Over asks nothing":                  {identity.Rule{Ask: identity.AskTenant}, rulesHuman(identity.RoleMember), bob, verdict{Role: identity.RoleMember}, anOwner, ""},

		"a member who leaves": {leave, rulesHuman(identity.RoleMember), alice, verdict{Role: identity.RoleMember}, facts{Seen: identity.Seen{TargetRole: identity.RoleMember}}, ""},
		"an admin with one duty who leaves": {
			leave, rulesHuman(identity.RoleAdmin, identity.DutyDomains), alice,
			verdict{Role: identity.RoleAdmin, Duties: []string{identity.DutyDomains}},
			facts{Seen: identity.Seen{TargetRole: identity.RoleAdmin}},
			"",
		},
		"a non-human identity that leaves": {
			leave, rulesNonHuman(identity.RoleMember), alice,
			verdict{Role: identity.RoleMember},
			facts{TargetNonHuman: true, Seen: identity.Seen{TargetRole: identity.RoleMember}},
			"",
		},

		"staff who name themself":           {other, rulesOfProject(identity.RoleAdmin), alice, verdict{Staff: true}, facts{}, refusal.CallerNamesThemself},
		"staff who name somebody else":      {other, rulesOfProject(identity.RoleAdmin), bob, verdict{Staff: true}, facts{}, ""},
		"a credential has nobody to name":   {other, identity.Caller{Credential: rulesCredName}, identity.Named{}, verdict{Staff: true}, facts{}, ""},
		"a non-human admin on a person":     {over, rulesNonHuman(identity.RoleAdmin), bob, admin, facts{Seen: identity.Seen{TargetRole: identity.RoleMember}}, ""},
		"a non-human admin on another such": {over, rulesNonHuman(identity.RoleAdmin), bob, admin, facts{TargetNonHuman: true}, refusal.CallerIsNonHuman},

		"a project's admin on its owner":      {ofProject, rulesOfProject(identity.RoleAdmin), bob, verdict{ProjectRole: identity.RoleAdmin}, facts{TargetProjectRole: identity.RoleOwner}, refusal.NamedAboveCaller},
		"a project's admin on another admin":  {ofProject, rulesOfProject(identity.RoleAdmin), bob, verdict{ProjectRole: identity.RoleAdmin}, facts{TargetProjectRole: identity.RoleAdmin}, ""},
		"a project's admin on a user":         {ofProject, rulesOfProject(identity.RoleAdmin), bob, verdict{ProjectRole: identity.RoleAdmin}, facts{TargetProjectRole: identity.RoleMember}, ""},
		"a project's admin on nobody's id":    {ofProject, rulesOfProject(identity.RoleAdmin), bob, verdict{ProjectRole: identity.RoleAdmin}, facts{}, ""},
		"a project's owner on another owner":  {ofProject, rulesOfProject(identity.RoleOwner), bob, verdict{ProjectRole: identity.RoleOwner}, facts{TargetProjectRole: identity.RoleOwner}, ""},
		"a project's admin on a tenant owner": {ofProject, rulesOfProject(identity.RoleAdmin), bob, verdict{ProjectRole: identity.RoleAdmin}, anOwner, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := mayActOn(asked{rule: c.rule, caller: c.caller, named: c.named}, c.v, c.f)
			if no := rulesAnswer(t, err, c.want); no != nil {
				assert.Equal(t, connect.CodePermissionDenied, no.Code)
				assert.NotContains(t, no.Say, rulesBob)
			}
		})
	}
}

func TestMayGive(t *testing.T) {
	t.Parallel()
	inTenant := identity.Rule{Ask: identity.AskTenant, Grants: true}
	inProject := identity.Rule{Ask: identity.AskProject, Grants: true}
	itsOwner := identity.Rule{Ask: identity.AskItsOwner, Grants: true}
	admin, owner := verdict{Role: identity.RoleAdmin}, verdict{Role: identity.RoleOwner}
	limited := verdict{Role: identity.RoleAdmin, Duties: []string{identity.DutyPeople}}
	projectAdmin, projectOwner := verdict{ProjectRole: identity.RoleAdmin}, verdict{ProjectRole: identity.RoleOwner}
	person, robot := rulesHuman(identity.RoleAdmin), rulesNonHuman(identity.RoleAdmin)

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		role   string
		v      verdict
		want   refusal.Reason
	}{
		"an admin with one duty gives member":               {inTenant, person, identity.RoleMember, limited, ""},
		"an admin with one duty gives guest":                {inTenant, person, identity.RoleGuest, limited, ""},
		"an admin with one duty gives admin":                {inTenant, person, identity.RoleAdmin, limited, refusal.GrantAboveCaller},
		"an admin with every duty gives admin":              {inTenant, person, identity.RoleAdmin, admin, ""},
		"an admin gives owner":                              {inTenant, person, identity.RoleOwner, admin, refusal.GrantAboveCaller},
		"an owner gives owner":                              {inTenant, person, identity.RoleOwner, owner, ""},
		"an owner gives admin":                              {inTenant, person, identity.RoleAdmin, owner, ""},
		"no role is the handler's to fill in":               {inTenant, person, "", limited, ""},
		"a word that is no role is the handler's to refuse": {inTenant, person, "superuser", limited, ""},
		"a space is no way round":                           {inTenant, person, " admin ", limited, refusal.GrantAboveCaller},
		"a capital letter is no way round":                  {inTenant, person, "Owner", admin, refusal.GrantAboveCaller},

		"a project's admin gives owner":                    {inProject, person, identity.RoleOwner, projectAdmin, refusal.GrantAboveCaller},
		"a project's admin gives admin":                    {inProject, person, identity.RoleAdmin, projectAdmin, ""},
		"a project's owner gives owner":                    {inProject, person, identity.RoleOwner, projectOwner, ""},
		"somebody's own identity is a member":              {itsOwner, person, identity.RoleMember, verdict{}, ""},
		"nobody raises their own identity in a project":    {itsOwner, person, identity.RoleAdmin, verdict{}, refusal.GrantAboveCaller},
		"a tenant's owner raises none in the project":      {itsOwner, person, identity.RoleAdmin, owner, refusal.GrantAboveCaller},
		"a project's admin raises an identity to an admin": {itsOwner, person, identity.RoleAdmin, projectAdmin, ""},

		"a non-human admin gives member":               {inTenant, robot, identity.RoleMember, admin, ""},
		"a non-human admin gives admin":                {inTenant, robot, identity.RoleAdmin, admin, refusal.GrantAboveCaller},
		"a non-human admin of a project gives a guest": {inProject, robot, identity.RoleGuest, projectAdmin, ""},
		"a non-human admin of a project gives admin":   {inProject, robot, identity.RoleAdmin, projectAdmin, refusal.GrantAboveCaller},

		"a row that gives nothing asks nothing": {identity.Rule{Ask: identity.AskTenant}, person, identity.RoleOwner, limited, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := mayGive(asked{rule: c.rule, caller: c.caller, named: identity.Named{GrantRole: c.role}}, c.v)
			if no := rulesAnswer(t, err, c.want); no != nil {
				assert.Equal(t, connect.CodePermissionDenied, no.Code)
			}
		})
	}
}

func TestMayReach(t *testing.T) {
	t.Parallel()
	reach, free := asked{rule: identity.Rule{Reach: true}}, asked{}
	above := facts{Seen: identity.Seen{NonHumanOutranks: true}}
	held := facts{Seen: identity.Seen{SuspendedFromAbove: true}}

	_ = rulesAnswer(t, mayReach(reach, facts{}), "")
	_ = rulesAnswer(t, mayReach(free, above), "")
	_ = rulesAnswer(t, mayReach(free, held), "")
	for reason, f := range map[refusal.Reason]facts{refusal.NamedIdentityAbove: above, refusal.NamedIdentityHeldAbove: held} {
		no := rulesAnswer(t, mayReach(reach, f), reason)
		assert.Equal(t, connect.CodePermissionDenied, no.Code)
		for role := range ranks {
			assert.NotContains(t, no.Say, role, "the answer does not say which role it has")
		}
	}
}

func TestOutranks(t *testing.T) {
	t.Parallel()
	people := []string{identity.DutyPeople}
	place := func(callerRole string, callerDuties []string, role string, duties []string) []store.GatePlace {
		return []store.GatePlace{{
			TenantID: rulesAcme, CallerRole: callerRole, CallerDuties: callerDuties, IdentityRole: role, IdentityDuties: duties,
		}}
	}
	for name, c := range map[string]struct {
		role     string
		places   []store.GatePlace
		identity string
		want     bool
	}{
		"nothing anywhere":                                  {"", nil, "", false},
		"a member of the project":                           {"", nil, identity.RoleMember, false},
		"an admin of the project, the caller none":          {"", nil, identity.RoleAdmin, true},
		"an admin of the project, the caller a member":      {identity.RoleMember, nil, identity.RoleAdmin, true},
		"an admin of the project, the caller too":           {identity.RoleAdmin, nil, identity.RoleAdmin, false},
		"an owner of the project, the caller an admin":      {identity.RoleAdmin, nil, identity.RoleOwner, true},
		"an owner of the project, the caller too":           {identity.RoleOwner, nil, identity.RoleOwner, false},
		"a place where the caller has none":                 {"", place("", nil, identity.RoleGuest, nil), "", true},
		"a member where the caller is one":                  {"", place(identity.RoleMember, nil, identity.RoleMember, nil), "", false},
		"a member where the caller is a guest":              {"", place(identity.RoleGuest, nil, identity.RoleMember, nil), "", true},
		"an admin where the caller is an owner":             {"", place(identity.RoleOwner, nil, identity.RoleAdmin, nil), "", false},
		"an admin limited as the caller":                    {"", place(identity.RoleAdmin, people, identity.RoleAdmin, people), "", false},
		"an admin with more duties than the caller":         {"", place(identity.RoleAdmin, people, identity.RoleAdmin, nil), "", true},
		"an admin with fewer duties than the caller":        {"", place(identity.RoleAdmin, nil, identity.RoleAdmin, people), "", false},
		"the project's admin is above every tenant's place": {identity.RoleAdmin, place("", nil, identity.RoleOwner, nil), identity.RoleMember, false},
		"one place of two is enough": {
			"", append(place(identity.RoleOwner, nil, identity.RoleAdmin, nil), place(identity.RoleMember, nil, identity.RoleAdmin, nil)...), "", true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, outranks(c.role, c.places, c.identity))
		})
	}
}

func TestOwnsIdentity(t *testing.T) {
	t.Parallel()
	ofTenant := identity.Seen{NonHumanTenant: rulesAcme, MayAddNonHuman: identity.NonHumanAddNobody}
	own := func(mayAdd string) identity.Seen {
		return identity.Seen{NonHumanOwner: rulesAlice, MayAddNonHuman: mayAdd}
	}
	for name, c := range map[string]struct {
		role   string
		duties []string
		seen   identity.Seen
		want   refusal.Reason
	}{
		"the tenant's own, by an owner":                      {identity.RoleOwner, nil, ofTenant, ""},
		"the tenant's own, by an admin with the duty":        {identity.RoleAdmin, []string{identity.DutyNonHuman}, ofTenant, ""},
		"the tenant's own, by an admin without it":           {identity.RoleAdmin, []string{identity.DutyPeople}, ofTenant, refusal.CallerTenantDuty},
		"the tenant's own, by a member":                      {identity.RoleMember, nil, ofTenant, refusal.CallerTenantDuty},
		"their own where members may, by a member":           {identity.RoleMember, nil, own(identity.NonHumanAddMembers), ""},
		"their own where members may, by a guest":            {identity.RoleGuest, nil, own(identity.NonHumanAddMembers), refusal.CallerTenantRole},
		"their own where owners and admins may, by an admin": {identity.RoleAdmin, []string{identity.DutyPeople}, own(identity.NonHumanAddOwnersAdmins), ""},
		"their own where owners and admins may, by a member": {identity.RoleMember, nil, own(identity.NonHumanAddOwnersAdmins), refusal.CallerTenantRole},
		"their own where nobody may, by an owner":            {identity.RoleOwner, nil, own(identity.NonHumanAddNobody), refusal.TenantTakesNoNonHuman},
		"their own where the rule says nothing, by an owner": {identity.RoleOwner, nil, own(""), refusal.TenantTakesNoNonHuman},
		"somebody else's, by an owner":                       {identity.RoleOwner, nil, identity.Seen{NonHumanOwner: rulesBob, MayAddNonHuman: identity.NonHumanAddMembers}, refusal.NamedIdentityUnknown},
		"another tenant's, by an owner":                      {identity.RoleOwner, nil, identity.Seen{NonHumanTenant: rulesBeta, MayAddNonHuman: identity.NonHumanAddMembers}, refusal.NamedIdentityUnknown},
		"nobody's, by an owner":                              {identity.RoleOwner, nil, identity.Seen{MayAddNonHuman: identity.NonHumanAddMembers}, refusal.NamedIdentityUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := asked{caller: rulesHuman(c.role, c.duties...), named: identity.Named{TenantID: rulesAcme, NonHumanID: rulesRobot}}
			err := ownsIdentity(c.role, c.duties, a, facts{Seen: c.seen})
			if no := rulesAnswer(t, err, c.want); no != nil {
				assert.Equal(t, connect.CodePermissionDenied, no.Code)
			}
		})
	}
}

func TestFieldsKept(t *testing.T) {
	t.Parallel()
	duties := identity.Rule{Ask: identity.AskTenant, OwnerSets: "duties"}
	breakGlass := identity.Rule{Ask: identity.AskTenant, OwnerSets: "set_break_glass_user_ids"}
	staffOnly := identity.Rule{Ask: identity.AskTenant, StaffSets: "set_admins_may_change"}
	wholeProject := identity.Rule{Ask: identity.AskItsOwner, AdminSets: "project"}
	names := identity.Rule{Ask: identity.AskOwnSpace, HumanSets: []string{"note", "username"}}
	admin, owner := verdict{Role: identity.RoleAdmin}, verdict{Role: identity.RoleOwner}
	staff := verdict{Role: identity.RoleOwner, Staff: true}

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		sets   []string
		v      verdict
		field  string
	}{
		"duties by an owner":                    {duties, rulesHuman(identity.RoleOwner), []string{"duties"}, owner, ""},
		"duties by an admin":                    {duties, rulesHuman(identity.RoleAdmin), []string{"duties"}, admin, "duties"},
		"an admin who sends none":               {duties, rulesHuman(identity.RoleAdmin), nil, admin, ""},
		"what an owner sets, by staff":          {breakGlass, rulesOfProject(identity.RoleAdmin), []string{"set_break_glass_user_ids"}, staff, "set_break_glass_user_ids"},
		"what staff set, by staff":              {staffOnly, rulesOfProject(identity.RoleAdmin), []string{"set_admins_may_change"}, staff, ""},
		"what staff set, by an owner":           {staffOnly, rulesHuman(identity.RoleOwner), []string{"set_admins_may_change"}, owner, "set_admins_may_change"},
		"the whole project, by its admin":       {wholeProject, rulesOfProject(identity.RoleAdmin), []string{"project"}, verdict{}, ""},
		"the whole project, by somebody":        {wholeProject, rulesOfProject(identity.RoleMember), []string{"project"}, verdict{}, "project"},
		"a note by a person":                    {names, rulesHuman(identity.RoleMember), []string{"note"}, verdict{}, ""},
		"a note by a non-human identity":        {names, rulesNonHuman(identity.RoleMember), []string{"note"}, verdict{}, "note"},
		"a username by a non-human identity":    {names, rulesNonHuman(identity.RoleMember), []string{"username"}, verdict{}, "username"},
		"a field the row keeps for nobody":      {names, rulesNonHuman(identity.RoleMember), []string{"duties"}, verdict{}, ""},
		"the second of two is the one kept":     {duties, rulesHuman(identity.RoleAdmin), []string{"note", "duties"}, admin, "duties"},
		"a row that keeps nothing asks nothing": {identity.Rule{}, rulesNonHuman(""), []string{"duties", "note", "project"}, verdict{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := asked{rule: c.rule, caller: c.caller, named: identity.Named{Sets: c.sets}}
			err := fieldsKept(a, c.v, rulesStands(c.caller, facts{}))
			if c.field == "" {
				require.NoError(t, err)
				return
			}
			no := rulesAnswer(t, err, refusal.FieldNotCallers)
			assert.Equal(t, connect.CodePermissionDenied, no.Code)
			assert.Contains(t, no.Say, c.field, "the answer names the field")
		})
	}

	// Whoever came in past the rule sets nothing that a row keeps for some, an owner's own and with the project's role too.
	byGlass := rulesHuman(identity.RoleOwner)
	byGlass.Claims.BreakGlass, byGlass.Claims.Role = true, identity.RoleAdmin
	for field, rule := range map[string]identity.Rule{
		"duties": duties, "set_break_glass_user_ids": breakGlass, "set_admins_may_change": staffOnly, "project": wholeProject,
	} {
		a := asked{rule: rule, caller: byGlass, named: identity.Named{Sets: []string{"note", field}}}
		no := rulesAnswer(t, fieldsKept(a, owner, rulesStands(byGlass, facts{})), refusal.CallerByGlass)
		assert.Equal(t, connect.CodePermissionDenied, no.Code)
		assert.Contains(t, no.Say, field, "the answer names the field")
	}
	a := asked{rule: names, caller: byGlass, named: identity.Named{Sets: []string{"note", "username"}}}
	require.NoError(t, fieldsKept(a, owner, rulesStands(byGlass, facts{})), "a field that asks for a person asks no more")
}
