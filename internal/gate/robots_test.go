package gate

import (
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// What a non-human identity may call, name by name. Whoever has its key has all of this, with nothing more asked of them,
// so a name comes onto a list only by a decision, and never because a row was written like the one above it.
var (
	// robotsOwn is what it may do in its own space: read what is its own, and end its own sessions.
	robotsOwn = []string{
		"ExportMyData", "GetCurrentUser", "GetOIDCAuthorization", "GetQrLoginSession", "ListIdentifiers", "ListMyApps",
		"ListMyProjects", "ListMySessions", "ListMyTenants", "ListPasskeys", "RevokeAllSessions", "RevokeSession",
		"SignOutEverywhere",
	}
	// robotsOfTenant is what it may do besides where a tenant made it an admin with every duty: the work on the
	// tenant's people, and reading what its admins read. What only an owner does is not here.
	robotsOfTenant = []string{
		"ChangeTenantGroupMembers", "CheckManagedAddresses", "CreateTenantInvitation", "CreateTenantInvitations",
		"EndTenantVisits", "GetDirectory",
		"GetTenantRule", "ListSignInConnections", "ListTenantAddresses", "ListTenantApps", "ListTenantAuditEvents",
		"ListTenantDomains", "ListTenantGroupMembers", "ListTenantGroups", "ListTenantInvitations", "ListTenantMembers",
		"ListTenantProgramGrants", "ListTenantPrograms", "ReleaseAccount", "RemoveAttachedLogin", "RemoveTenantGroup",
		"RemoveTenantMember", "RestoreTenantMember", "RevokeTenantInvitation", "SetMembershipEnd", "SetTenantGroup",
		"SetTenantMemberRole", "SuspendTenantMember", "TakeBackAddress",
	}
	// robotsOfProject is what it may do besides where the project made it an admin, and lets a non-human identity be one.
	// The first ten change something.
	robotsOfProject = []string{
		"AddGroupMember", "CreateGroup", "DeactivateUser", "DeleteGroup", "DeleteUser", "ReactivateUser", "RemoveGroupMember",
		"SetUserQuota", "UpdateGroup", "UpdateUser",

		"AdminGetTenant", "AdminListTenants", "CheckSender", "DescribeProjectSettings", "GetMessagePreview",
		"GetProjectNonHumanIdentity", "GetProjectOIDCClient", "GetProjectSCIMToken", "GetProjectSettings", "GetProjectUser",
		"GetUser", "ListAuditEvents", "ListGroupMembers", "ListGroups", "ListHelpRequests", "ListMessageKinds",
		"ListProjectAuthDomains", "ListProjectNonHumanIdentities", "ListProjectNonHumanIdentityKeys",
		"ListProjectNonHumanIdentitySessions", "ListProjectOIDCClients", "ListProjectPrograms", "ListProjectResourceServers",
		"ListProjectSecrets", "ListProjectUsers", "ListProjectWebhookSubscriptions", "ListSurfaces", "ListUsers",
	}
	// robotsNever is what not even one of the host's own staff may call among the calls about a project and about the
	// host, all of which it may make otherwise: what only a machine credential opens, and what sends somebody a message or
	// makes a way into another's account.
	robotsNever = []string{
		"CheckAppAccess", "CheckAppPassword", "ClassifyAccounts", "GetManagedChildAuthorization", "LookupUsers",
		"MatchTenantMemberPhones", "ReportDelivery",

		"InviteUser", "ResetUserPassword", "SendTestMessage", "SetMessageWords",
	}
)

// robotsCaller is one of the callers the decisions are written for.
func robotsCaller(t *testing.T, name string) rulesCaller {
	t.Helper()
	callers := rulesCallers()
	i := slices.IndexFunc(callers, func(c rulesCaller) bool { return c.name == name })
	require.GreaterOrEqual(t, i, 0, "there is no caller %q", name)
	return callers[i]
}

// robotsMayCall walks every call of the contract and returns those that one of the callers of the decisions passes. The
// calls that ask nothing are left out, as nobody is asked there who they are.
func robotsMayCall(t *testing.T, name string) []string {
	t.Helper()
	by := robotsCaller(t, name)
	require.Equal(t, identity.ClaimNonHuman, by.caller.Claims.Kind)

	names, calls := rulesNames(t), rulesService().Methods()
	require.Positive(t, calls.Len())
	var may []string
	for at := range calls.Len() {
		call := string(calls.Get(at).Name())
		rule, there := identity.Asks[call]
		require.True(t, there, "%s says nowhere what it asks", call)
		if rule.Ask == identity.AskNothing {
			continue
		}
		named := rulesNamed(t, names, call)
		a := rulesCall(rule, by.caller, named)
		a.procedure = call
		f := rulesStands(by.caller, rulesFound(named))
		f.PlatformAdmin = by.platform
		v, err := decide(a, f)
		if err != nil {
			var no *identity.Refusal
			require.ErrorAs(t, err, &no, call)
			continue
		}
		assert.Equal(t, proofNone, v.Proof, "%s asks a non-human identity for steps it cannot take", call)
		may = append(may, call)
	}
	slices.Sort(may)
	return may
}

func TestWhatANonHumanIdentityMayCall(t *testing.T) {
	t.Parallel()
	ofHost := slices.Clone(robotsOwn)
	for call, rule := range identity.Asks {
		aboutAll := rule.Ask == identity.AskProject || rule.Ask == identity.AskOperator
		if aboutAll && !slices.Contains(robotsNever, call) {
			ofHost = append(ofHost, call)
		}
	}
	for name, want := range map[string][]string{
		"non-human member":               robotsOwn,
		"non-human admin":                slices.Concat(robotsOwn, robotsOfTenant),
		"non-human admin of the project": slices.Concat(robotsOwn, robotsOfProject),
		"non-human platform admin":       ofHost,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, slices.Sorted(slices.Values(want)), robotsMayCall(t, name))
		})
	}
}

// The ten changes to a project's users and groups are all that a project's own non-human admin changes.
func TestTheChangesOfANonHumanAdminOfAProject(t *testing.T) {
	t.Parallel()
	var changes []string
	for call, rule := range identity.Asks {
		if rule.NonHuman {
			changes = append(changes, call)
		}
	}
	slices.Sort(changes)
	assert.Equal(t, robotsOfProject[:10], changes)
}

// A non-human identity acts on no other one, and gives nobody a role above member, wherever its own role is from.
func TestNoNonHumanIdentityManagesAnother(t *testing.T) {
	t.Parallel()
	names := rulesNames(t)
	callers := map[identity.Ask]identity.Caller{
		identity.AskTenant: rulesNonHuman(identity.RoleAdmin), identity.AskProject: rulesRobotOfProject(),
	}
	named, over, given := map[string]bool{}, 0, 0
	for _, call := range slices.Sorted(maps.Keys(identity.Asks)) {
		rule := identity.Asks[call]
		caller, asked := callers[rule.Ask]
		if !asked || forHumansOnly(rulesCall(rule, caller, identity.Named{}), facts{}) || rule.Credential != "" && rule.ProjectRole == "" {
			continue
		}
		request := rulesNamed(t, names, call)
		a := rulesCall(rule, caller, request)
		a.procedure = call
		if request.UserID != "" && rule.Over {
			f := rulesStands(caller, rulesFound(request))
			f.TargetNonHuman = true
			_, err := decide(a, f)
			_ = rulesAnswer(t, err, refusal.CallerIsNonHuman)
			over++
		}
		if rule.Grants {
			a.named.GrantRole = identity.RoleAdmin
			_, err := decide(a, rulesStands(caller, rulesFound(request)))
			_ = rulesAnswer(t, err, refusal.GrantAboveCaller)
			given++
		}
		if request.UserID != "" && !rule.Over {
			named[call] = true
		}
	}
	assert.Positive(t, over)
	assert.Positive(t, given)
	// These name an account, and do nothing to it: they read what is said of it, or put it into a group.
	assert.Equal(t, []string{
		"AddGroupMember", "GetProjectUser", "GetUser", "ListTenantAuditEvents", "ListTenantProgramGrants", "RemoveGroupMember",
	}, slices.Sorted(maps.Keys(named)))
}

// rolesFree are the calls that name a role and are not asked whether it is above the caller's own, each with the reason.
var rolesFree = map[string]string{
	"AdminAddTenantAdmin":          "whoever makes it stands in no company, and the call itself says when they may appoint",
	"AdminSetNonHumanIdentityRole": "it is the host's staff's, who stand above every role of a project",
	"ListTenantMembers":            "it gives none: the role is that of the members it lists",
}

// A call that gives a role asks whether the caller may give it, or the next one written beside those that ask is the way
// round them.
func TestWhoeverGivesARoleIsAsked(t *testing.T) {
	t.Parallel()
	names, given := rulesNames(t), 0
	for call, rule := range identity.Asks {
		role := rulesNamed(t, names, call).GrantRole != ""
		why, free := rolesFree[call]
		assert.Equal(t, role && !free, rule.Grants, "%s names a role: %t, and is free to give it because %q", call, role, why)
		assert.False(t, free && !role, "%s names no role, and needs no reason", call)
		if rule.Grants {
			given++
		}
	}
	assert.Positive(t, given)
	for call := range rolesFree {
		assert.Contains(t, identity.Asks, call)
	}
}

// A non-human identity that is a platform admin gives nobody the role admin in a project, whichever of a project's calls
// it takes, while a person with the same role gives it by each of them.
func TestANonHumanPlatformAdminGivesNoRoleAboveMember(t *testing.T) {
	t.Parallel()
	names, robot, person := rulesNames(t), robotsCaller(t, "non-human platform admin"), robotsCaller(t, "platform admin")
	var tried []string
	for call, rule := range identity.Asks {
		if !rule.Grants || rule.Ask != identity.AskProject || slices.Contains(robotsNever, call) {
			continue
		}
		tried = append(tried, call)
		gives := func(c rulesCaller, role string) error {
			a := rulesCall(rule, c.caller, rulesNamed(t, names, call))
			a.procedure, a.named.GrantRole = call, role
			f := rulesFound(a.named)
			f.PlatformAdmin = c.platform
			_, err := decide(a, f)
			return err
		}
		require.NoError(t, gives(person, identity.RoleAdmin), call)
		require.NoError(t, gives(robot, identity.RoleMember), call)
		_ = rulesAnswer(t, gives(robot, identity.RoleAdmin), refusal.GrantAboveCaller)
	}
	assert.Subset(t, tried, []string{"InviteProjectUser", "SetProjectNonHumanIdentityRole", "SetProjectUserRole", "UpdateUser"})
}
