package gate

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// rulesHost has a console and a staff project.
var rulesHost = Host{ConsoleProjectID: rulesConsole, StaffProjectID: rulesStaff}

// rulesCall is a call of somebody, from the project of their token. A machine credential is of the row's own kind or,
// where it has none, of the one that stands for the product's staff.
func rulesCall(rule identity.Rule, caller identity.Caller, named identity.Named) asked {
	a := asked{
		procedure: "SetSomething", rule: rule, caller: caller, named: named, projectID: caller.ProjectID, host: rulesHost,
	}
	if kinds := credentialsAsked(rule, named); caller.Credential != "" && len(kinds) > 0 {
		a.credentialKind = kinds[0]
	}
	return a
}

// rulesLive are the facts of a request that names a live tenant and nothing of another's.
func rulesLive() facts {
	return facts{TenantKnown: true, Seen: identity.Seen{TenantState: tenantIsLive, HasMembers: true}}
}

// rulesFrom is the same caller with a token for another project.
func rulesFrom(caller identity.Caller, projectID string) identity.Caller {
	caller.ProjectID = projectID
	return caller
}

func TestDecide(t *testing.T) {
	t.Parallel()
	why := "asked by the owner"
	staffRow := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Staff: true}
	for name, c := range map[string]struct {
		a    asked
		f    facts
		want verdict
	}{
		"any session": {
			rulesCall(identity.Rule{Ask: identity.AskSession}, rulesHuman(identity.RoleGuest), identity.Named{}), facts{}, verdict{},
		},
		"from inside a tenant": {
			rulesCall(identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyPeople, Recent: true},
				rulesHuman(identity.RoleAdmin, identity.DutyPeople), identity.Named{TenantID: rulesAcme}), rulesLive(),
			verdict{Role: identity.RoleAdmin, Duties: []string{identity.DutyPeople}, Proof: proofTenantStrong},
		},
		"by the product's staff, with the reason as it is kept": {
			rulesCall(staffRow, rulesOfProject(identity.RoleAdmin), identity.Named{TenantID: rulesAcme, Reason: new(" " + why + " ")}), rulesLive(),
			verdict{Role: identity.RoleOwner, Staff: true, Proof: proofStrong, Reason: why},
		},
		"by whoever owns an identity": {
			rulesCall(identity.Rule{Ask: identity.AskItsOwner}, rulesHuman(identity.RoleMember), identity.Named{NonHumanID: rulesRobot}),
			facts{Seen: identity.Seen{NonHumanOwner: rulesAlice}},
			verdict{Proof: proofOwn},
		},
		"about one's own": {
			rulesCall(identity.Rule{Ask: identity.AskOwnSpace}, rulesHuman(identity.RoleMember), identity.Named{}), facts{}, verdict{Proof: proofOwn},
		},
		"about one's own, proved recently": {
			rulesCall(identity.Rule{Ask: identity.AskOwnSpaceRecent}, rulesHuman(identity.RoleMember), identity.Named{}), facts{}, verdict{Proof: proofOwnRecent},
		},
		"by a project's admin": {
			rulesCall(identity.Rule{Ask: identity.AskProject, ProjectRole: identity.RoleAdmin}, rulesOfProject(identity.RoleAdmin), identity.Named{}),
			facts{},
			verdict{ProjectRole: identity.RoleAdmin, Proof: proofOwn},
		},
		"by the host's staff": {
			rulesCall(identity.Rule{Ask: identity.AskOperator, Recent: true}, rulesFrom(rulesOfProject(""), rulesStaff), identity.Named{}),
			facts{PlatformAdmin: true},
			verdict{ProjectRole: identity.RoleOwner, Operator: true, Proof: proofStrong},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := decide(c.a, rulesStands(c.a.caller, c.f))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	for _, ask := range []identity.Ask{identity.AskNothing, "", "anybody"} {
		got, err := decide(rulesCall(identity.Rule{Ask: ask}, rulesHuman(identity.RoleOwner), identity.Named{}), facts{})
		require.Error(t, err, "a row that asks %q is decided by nobody", ask)
		var no *identity.Refusal
		assert.NotErrorAs(t, err, &no, "it is a fault and no refusal")
		assert.Empty(t, got)
	}
}

func TestDecideOrder(t *testing.T) {
	t.Parallel()
	rule := identity.Rule{
		Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyPeople, NoChild: true, Staff: true, Over: true,
		Grants: true, Reach: true, OwnerSets: "duties", Recent: true,
	}
	// The token still says the role that was taken since.
	everythingWrong := rulesHuman(identity.RoleOwner)
	everythingWrong.Claims.Kind = identity.ClaimChild
	everythingWrong.Claims.Tenant = rulesBeta
	empty := ""
	a := rulesCall(rule, everythingWrong, identity.Named{
		TenantID: rulesAcme, UserID: rulesBob, NonHumanID: rulesRobot, GrantRole: identity.RoleOwner, Reason: &empty, Sets: []string{"duties"},
	})
	f := rulesLive()
	f.TenantState, f.TargetRole, f.NonHumanOutranks = tenantIsSuspended, identity.RoleOwner, true

	// Each step puts one thing right, and the next one is the answer.
	for _, step := range []struct {
		want  refusal.Reason
		right func()
	}{
		{refusal.CallerIsChild, func() { a.caller.Claims.Kind = identity.ClaimPerson }},
		{refusal.CallerOtherTenant, func() { a.caller.Claims.Tenant = rulesAcme }},
		{refusal.TenantSuspended, func() { f.TenantState = tenantIsLive }},
		{refusal.TenantNotMember, func() { f.CallerRole = identity.RoleMember }},
		{refusal.CallerTenantRole, func() { f.CallerRole, f.CallerDuties = identity.RoleAdmin, []string{identity.DutyDomains} }},
		{refusal.CallerTenantDuty, func() { f.CallerDuties = []string{identity.DutyPeople} }},
		{refusal.NamedAboveCaller, func() { f.TargetRole = identity.RoleMember }},
		{refusal.GrantAboveCaller, func() { a.named.GrantRole = identity.RoleMember }},
		{refusal.NamedIdentityAbove, func() { f.NonHumanOutranks = false }},
		{refusal.FieldNotCallers, func() { a.named.Sets = nil }},
		{"", func() {}},
	} {
		got, err := decide(a, f)
		_ = rulesAnswer(t, err, step.want)
		if step.want != "" {
			assert.Empty(t, got, "a refusal comes with no verdict")
		}
		step.right()
	}

	staff := rulesCall(rule, rulesOfProject(identity.RoleMember), a.named)
	_, err := decide(staff, f)
	_ = rulesAnswer(t, err, refusal.CallerOtherTenant)
	f.CallerProjectRole = identity.RoleAdmin
	_, err = decide(staff, f)
	_ = rulesAnswer(t, err, refusal.CallReasonInvalid)
}

func TestCallerMayAsk(t *testing.T) {
	t.Parallel()
	inTenant := identity.Rule{Ask: identity.AskTenant}
	session := identity.Rule{Ask: identity.AskSession}
	with := func(change func(*identity.Claims)) identity.Caller {
		c := rulesHuman(identity.RoleOwner)
		change(&c.Claims)
		return c
	}
	child := with(func(c *identity.Claims) { c.Kind = identity.ClaimChild })
	robot := rulesNonHuman(identity.RoleAdmin)
	robotOfHost := rulesFrom(rulesRobotOfProject(), rulesStaff)
	changes := identity.Rule{Ask: identity.AskProject, ProjectRole: identity.RoleAdmin, Recent: true}
	taken := changes
	taken.NonHuman = true
	byGlass := with(func(c *identity.Claims) { c.BreakGlass = true })
	picks := with(func(c *identity.Claims) { c.Purpose = "pick_tenant" })
	held := facts{HoldUntilMs: 1700, Seen: identity.Seen{InHold: true}}

	for name, c := range map[string]struct {
		procedure string
		rule      identity.Rule
		caller    identity.Caller
		f         facts
		want      refusal.Reason
	}{
		"a person":                                 {"SetSomething", inTenant, rulesHuman(identity.RoleOwner), facts{}, ""},
		"a machine credential on any row":          {"SetSomething", identity.Rule{Ask: identity.AskProject, NoChild: true, Human: true}, identity.Caller{Credential: rulesCredName}, held, ""},
		"a child where children may not":           {"SetSomething", identity.Rule{Ask: identity.AskOwnSpace, NoChild: true}, child, facts{}, refusal.CallerIsChild},
		"a child where they may":                   {"SetSomething", identity.Rule{Ask: identity.AskOwnSpace}, child, facts{}, ""},
		"a non-human one where a person must":      {"SetSomething", identity.Rule{Ask: identity.AskTenant, Human: true}, robot, facts{}, refusal.CallerIsNonHuman},
		"a non-human one in a tenant":              {"SetSomething", inTenant, robot, facts{}, ""},
		"a non-human one in its own space":         {"SetSomething", identity.Rule{Ask: identity.AskOwnSpace}, robot, facts{}, ""},
		"a non-human one where recent is asked":    {"SetSomething", identity.Rule{Ask: identity.AskOwnSpaceRecent}, robot, facts{}, refusal.CallerIsNonHuman},
		"a non-human one that changes something":   {"DecideOIDCAuthorization", session, robot, facts{}, refusal.CallerIsNonHuman},
		"a non-human one that lets a device in":    {"ApproveQrLogin", identity.Rule{Ask: identity.AskSession, Held: true}, robot, facts{}, refusal.CallerIsNonHuman},
		"a non-human one that asks who it is":      {"GetCurrentUser", identity.Rule{Ask: identity.AskSession, Held: true}, robot, facts{}, ""},
		"a non-human one that reads of a project":  {"SetSomething", identity.Rule{Ask: identity.AskProject, ProjectRole: identity.RoleAdmin}, rulesRobotOfProject(), facts{}, ""},
		"a non-human one that changes a project":   {"SetSomething", changes, rulesRobotOfProject(), facts{}, refusal.CallerIsNonHuman},
		"the same, where the row says so":          {"SetSomething", taken, rulesRobotOfProject(), facts{}, ""},
		"the same, by one of the host's own":       {"SetSomething", changes, robotOfHost, facts{PlatformAdmin: true}, ""},
		"the same, of the staff project, and none": {"SetSomething", changes, robotOfHost, facts{}, refusal.CallerIsNonHuman},
		"the same, with a token for another":       {"SetSomething", changes, rulesRobotOfProject(), facts{PlatformAdmin: true}, refusal.CallerIsNonHuman},
		"one of the host's own, a person's call":   {"SetSomething", identity.Rule{Ask: identity.AskProject, ProjectRole: identity.RoleAdmin, Recent: true, Human: true}, robotOfHost, facts{PlatformAdmin: true}, refusal.CallerIsNonHuman},
		"who came in past the rule, elsewhere":     {"SetSomething", inTenant, byGlass, facts{}, refusal.CallerByGlass},
		"who came in past the rule, to repair it":  {"SetSomething", identity.Rule{Ask: identity.AskTenant, Glass: true}, byGlass, facts{}, ""},
		"a token with a purpose, on a tenant's":    {"SetSomething", inTenant, picks, facts{}, refusal.TokenPurpose},
		"a token with a purpose, on their own":     {"SetSomething", identity.Rule{Ask: identity.AskOwnSpace, Held: true}, picks, facts{}, refusal.TokenPurpose},
		"a token with a purpose, on a session's":   {"ListMyTenants", session, picks, facts{}, ""},
		"in a hold, a call that changes something": {"SetSomething", inTenant, rulesHuman(identity.RoleOwner), held, refusal.CallerInHold},
		"in a hold, a session's that changes":      {"SetSomething", session, rulesHuman(identity.RoleOwner), held, refusal.CallerInHold},
		"in a hold, a call that reads":             {"ListSomething", identity.Rule{Ask: identity.AskTenant, Held: true}, rulesHuman(identity.RoleOwner), held, ""},
		"a child in a hold hears it is a child":    {"SetSomething", identity.Rule{Ask: identity.AskOwnSpace, NoChild: true}, child, held, refusal.CallerIsChild},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := rulesCall(c.rule, c.caller, identity.Named{})
			a.procedure = c.procedure
			no := rulesAnswer(t, callerMayAsk(a, c.f), c.want)
			switch c.want {
			case "":
			case refusal.TokenPurpose:
				assert.Equal(t, connect.CodeUnauthenticated, no.Code)
			case refusal.CallerInHold:
				assert.Equal(t, connect.CodeFailedPrecondition, no.Code)
				detail, is := no.Detail.(*identitypb.RecoveryHoldDetails)
				require.True(t, is, "the answer says when the hold ends")
				assert.Equal(t, int64(1700), detail.GetHoldUntil())
			default:
				assert.Equal(t, connect.CodePermissionDenied, no.Code)
			}
		})
	}
}

func TestDecideTenant(t *testing.T) {
	t.Parallel()
	acme := identity.Named{TenantID: rulesAcme}
	admins := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin}
	people := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyPeople}
	leave := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyPeople, Recent: true, Self: true}
	owns := identity.Rule{Ask: identity.AskTenant, Owns: true}
	recent := identity.Rule{Ask: identity.AskTenant, Recent: true, Glass: true}
	inPlace := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleOwner, Recent: true, Staff: true}
	proves := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyDomains, Staff: true, Latent: true}
	in := func(state string, hasMembers bool) facts {
		f := rulesLive()
		f.TenantState, f.HasMembers = state, hasMembers
		return f
	}
	byGlass := rulesHuman(identity.RoleOwner)
	byGlass.Claims.BreakGlass = true
	projectAdmin, credential := rulesOfProject(identity.RoleAdmin), identity.Caller{Credential: rulesCredName, ProjectID: rulesShop}
	both := rulesHuman(identity.RoleMember)
	both.Claims.Role = identity.RoleAdmin
	groups := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyPeople, Credential: "directory_reader"}
	mails := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyDomains, Recent: true, Staff: true, Credential: "mail_host"}
	owner := verdict{Role: identity.RoleOwner}
	asStaff := verdict{Role: identity.RoleOwner, Staff: true, Proof: proofStrong}
	theirRobot := rulesLive()
	theirRobot.NonHumanOwner, theirRobot.MayAddNonHuman = rulesAlice, identity.NonHumanAddMembers

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		named  identity.Named
		f      facts
		want   verdict
		reason refusal.Reason
	}{
		"an owner on a row for admins":               {admins, rulesHuman(identity.RoleOwner), acme, rulesLive(), owner, ""},
		"a member on a row for admins":               {admins, rulesHuman(identity.RoleMember), acme, rulesLive(), verdict{}, refusal.CallerTenantRole},
		"a guest on a row for anybody":               {identity.Rule{Ask: identity.AskTenant}, rulesHuman(identity.RoleGuest), acme, rulesLive(), verdict{Role: identity.RoleGuest}, ""},
		"another tenant named":                       {admins, rulesHuman(identity.RoleOwner), identity.Named{TenantID: rulesBeta}, rulesLive(), verdict{}, refusal.CallerOtherTenant},
		"a tenant named that is not there":           {admins, rulesHuman(identity.RoleOwner), identity.Named{TenantID: "tenant-none"}, facts{}, verdict{}, refusal.CallerOtherTenant},
		"no tenant named":                            {admins, rulesHuman(identity.RoleOwner), identity.Named{}, facts{}, verdict{}, refusal.CallerOtherTenant},
		"no tenant named, by who has none":           {admins, rulesOfProject(""), identity.Named{}, facts{}, verdict{}, refusal.CallerOtherTenant},
		"an admin without the duty":                  {people, rulesHuman(identity.RoleAdmin, identity.DutyDomains), acme, rulesLive(), verdict{}, refusal.CallerTenantDuty},
		"a member who names themself":                {leave, rulesHuman(identity.RoleMember), identity.Named{TenantID: rulesAcme, UserID: rulesAlice}, rulesLive(), verdict{Role: identity.RoleMember}, ""},
		"a member who names somebody else":           {leave, rulesHuman(identity.RoleMember), identity.Named{TenantID: rulesAcme, UserID: rulesBob}, rulesLive(), verdict{}, refusal.CallerTenantRole},
		"a member who names themself elsewhere":      {leave, rulesHuman(identity.RoleMember), identity.Named{TenantID: rulesBeta, UserID: rulesAlice}, rulesLive(), verdict{}, refusal.CallerOtherTenant},
		"a member with an identity of their own":     {owns, rulesHuman(identity.RoleMember), identity.Named{TenantID: rulesAcme, NonHumanID: rulesRobot}, theirRobot, verdict{Role: identity.RoleMember}, ""},
		"an owner with an identity of nobody's":      {owns, rulesHuman(identity.RoleOwner), identity.Named{TenantID: rulesAcme, NonHumanID: rulesRobot}, rulesLive(), verdict{}, refusal.NamedIdentityUnknown},
		"something recent of a person":               {recent, rulesHuman(identity.RoleMember), acme, rulesLive(), verdict{Role: identity.RoleMember, Proof: proofTenantStrong}, ""},
		"something recent of who came past the rule": {recent, byGlass, acme, rulesLive(), owner, ""},
		"something recent of a non-human identity":   {recent, rulesNonHuman(identity.RoleMember), acme, rulesLive(), verdict{Role: identity.RoleMember}, ""},

		"staff in a live tenant":                      {inPlace, projectAdmin, acme, rulesLive(), asStaff, ""},
		"staff in a suspended tenant":                 {inPlace, projectAdmin, acme, in(tenantIsSuspended, true), verdict{}, refusal.TenantSuspended},
		"staff in a latent tenant":                    {inPlace, projectAdmin, acme, in(tenantIsLatent, false), verdict{}, refusal.TenantLatent},
		"staff in a tenant that is not there":         {inPlace, projectAdmin, acme, facts{}, verdict{}, refusal.TenantUnknown},
		"the credential of the staff":                 {inPlace, credential, acme, rulesLive(), verdict{Role: identity.RoleOwner, Staff: true}, ""},
		"staff where the row takes none":              {admins, projectAdmin, acme, rulesLive(), verdict{}, refusal.CallerOtherTenant},
		"staff who are members there pass as members": {inPlace, both, acme, rulesLive(), verdict{}, refusal.CallerTenantRole},
		"a non-human admin of the project":            {inPlace, rulesRobotOfProject(), acme, rulesLive(), verdict{}, refusal.CallerOtherTenant},

		"a credential in a live tenant":               {groups, credential, acme, rulesLive(), verdict{}, ""},
		"a credential in a suspended tenant":          {groups, credential, acme, in(tenantIsSuspended, true), verdict{}, refusal.TenantSuspended},
		"a credential in a latent tenant":             {groups, credential, acme, in(tenantIsLatent, false), verdict{}, refusal.TenantLatent},
		"a credential in a tenant that is not there":  {groups, credential, acme, facts{}, verdict{}, refusal.TenantUnknown},
		"a person of the tenant in place of the same": {groups, rulesHuman(identity.RoleAdmin, identity.DutyPeople), acme, rulesLive(), verdict{Role: identity.RoleAdmin, Duties: []string{identity.DutyPeople}}, ""},
		"a member in place of the same":               {groups, rulesHuman(identity.RoleMember), acme, rulesLive(), verdict{}, refusal.CallerTenantRole},
		"the project's admin in place of the same":    {groups, projectAdmin, acme, rulesLive(), verdict{}, refusal.CallerOtherTenant},

		"a credential on a row staff may call too":     {mails, credential, acme, rulesLive(), verdict{}, ""},
		"the same in a suspended tenant":               {mails, credential, acme, in(tenantIsSuspended, true), verdict{}, refusal.TenantSuspended},
		"the same in a latent tenant":                  {mails, credential, acme, in(tenantIsLatent, false), verdict{}, refusal.TenantLatent},
		"the same in a tenant that is not there":       {mails, credential, acme, facts{}, verdict{}, refusal.TenantUnknown},
		"staff in place of that credential":            {mails, projectAdmin, acme, rulesLive(), asStaff, ""},
		"a tenant's owner in place of that credential": {mails, rulesHuman(identity.RoleOwner), acme, rulesLive(), verdict{Role: identity.RoleOwner, Proof: proofTenantStrong}, ""},
		"somebody of the project in place of the same": {mails, rulesOfProject(""), acme, rulesLive(), verdict{}, refusal.CallerOtherTenant},

		"the first to prove a latent tenant's domain": {proves, rulesOfProject(""), acme, in(tenantIsLatent, false), verdict{Proof: proofStrong}, ""},
		"the same with a token for another tenant":    {proves, rulesHuman(identity.RoleGuest), identity.Named{TenantID: rulesBeta}, in(tenantIsLatent, false), verdict{Proof: proofStrong}, ""},
		"a latent tenant that has a member":           {proves, rulesOfProject(""), acme, in(tenantIsLatent, true), verdict{}, refusal.CallerOtherTenant},
		"staff vouch for a latent tenant's domain":    {proves, projectAdmin, acme, in(tenantIsLatent, false), asStaff, ""},
		"staff vouch for one that has a member":       {proves, projectAdmin, acme, in(tenantIsLatent, true), asStaff, ""},
		"a stranger proves a live tenant's domain":    {proves, rulesOfProject(""), acme, rulesLive(), verdict{}, refusal.CallerOtherTenant},
		"a latent tenant on a row that takes none":    {admins, rulesOfProject(""), acme, in(tenantIsLatent, false), verdict{}, refusal.CallerOtherTenant},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := decideTenant(rulesCall(c.rule, c.caller, c.named), rulesStands(c.caller, c.f))
			_ = rulesAnswer(t, err, c.reason)
			assert.Equal(t, c.want, got)
		})
	}

	// A session that came in past the rule is an owner's whom the rule names, now and not only when it was opened. Any
	// other session of the same person stands as they do.
	named := func(role string, pastRule bool) facts {
		f := rulesLive()
		f.CallerRole, f.CallerHasPlace, f.CallerPastRule = role, true, pastRule
		return f
	}
	repairs := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Glass: true}
	for name, c := range map[string]struct {
		caller identity.Caller
		f      facts
		want   refusal.Reason
	}{
		"an owner the rule names":                  {byGlass, named(identity.RoleOwner, true), ""},
		"an owner it names no more":                {byGlass, named(identity.RoleOwner, false), refusal.CallerByGlass},
		"one who was made an admin":                {byGlass, named(identity.RoleAdmin, true), refusal.CallerByGlass},
		"one without an open place":                {byGlass, named("", true), refusal.TenantNotMember},
		"an owner it does not name, by the rule":   {rulesHuman(identity.RoleOwner), named(identity.RoleOwner, false), ""},
		"one who was made an admin, by their rule": {rulesHuman(identity.RoleOwner), named(identity.RoleAdmin, false), ""},
	} {
		_, err := decideTenant(rulesCall(repairs, c.caller, acme), c.f)
		if no := rulesAnswer(t, err, c.want); no != nil {
			assert.Equal(t, connect.CodePermissionDenied, no.Code, name)
		}
	}

	// The credential of the staff on a row with a kind of its own.
	byOperator := rulesCall(mails, credential, acme)
	byOperator.credentialKind = tenantOperator
	got, err := decideTenant(byOperator, rulesLive())
	require.NoError(t, err)
	assert.Equal(t, verdict{Role: identity.RoleOwner, Staff: true}, got)

	there := rulesLive()
	_, errThere := decideTenant(rulesCall(admins, rulesHuman(identity.RoleOwner), identity.Named{TenantID: rulesBeta}), there)
	_, errNot := decideTenant(rulesCall(admins, rulesHuman(identity.RoleOwner), identity.Named{TenantID: "tenant-none"}), facts{})
	assert.Equal(t, errThere, errNot, "a tenant that is not there is told in the same words as another's")
}

// What a token says of a place that was closed since opens nothing.
func TestDecideTenantPlaceClosed(t *testing.T) {
	t.Parallel()
	closed := rulesLive()
	closed.CallerHasPlace = true
	closed.NonHumanOwner, closed.MayAddNonHuman = rulesAlice, identity.NonHumanAddMembers
	never := closed
	never.CallerHasPlace = false
	leaves := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyPeople, Over: true, Self: true}
	acme := identity.Named{TenantID: rulesAcme, NonHumanID: rulesRobot}
	self, bob := acme, acme
	self.UserID, bob.UserID = rulesAlice, rulesBob
	person, robot := rulesHuman(identity.RoleOwner), rulesNonHuman(identity.RoleOwner)

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		named  identity.Named
		f      facts
		reason refusal.Reason
	}{
		"a row for a role":                               {identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin}, person, acme, closed, refusal.TenantNotMember},
		"a row for anybody there":                        {identity.Rule{Ask: identity.AskTenant}, person, acme, closed, refusal.TenantNotMember},
		"a row for whoever owns an identity":             {identity.Rule{Ask: identity.AskTenant, Owns: true}, person, acme, closed, refusal.TenantNotMember},
		"no place at all any more":                       {identity.Rule{Ask: identity.AskTenant}, person, acme, never, refusal.TenantNotMember},
		"who acts on somebody else":                      {leaves, person, bob, closed, refusal.TenantNotMember},
		"who leaves":                                     {leaves, person, self, closed, ""},
		"who leaves a second time":                       {leaves, person, self, never, ""},
		"a non-human identity that ends what was closed": {leaves, robot, self, closed, refusal.TenantNotMember},
		"a non-human identity that left already":         {leaves, robot, self, never, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := decideTenant(rulesCall(c.rule, c.caller, c.named), c.f)
			if no := rulesAnswer(t, err, c.reason); no != nil {
				assert.Equal(t, connect.CodePermissionDenied, no.Code)
			}
			assert.Empty(t, got, "nobody passes with a role")
		})
	}
}

// Nobody gets a token for a tenant that paused them, so they leave it with one for none.
func TestDecideTenantLeavingFromOutside(t *testing.T) {
	t.Parallel()
	leaves := identity.Rule{Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyPeople, Over: true, Self: true}
	recent := leaves
	recent.Recent = true
	never := rulesLive()
	in := func(state string) facts {
		f := never
		f.CallerHasPlace, f.TenantState = true, state
		return f
	}
	self, bob := identity.Named{TenantID: rulesAcme, UserID: rulesAlice}, identity.Named{TenantID: rulesAcme, UserID: rulesBob}
	outside, ofBeta := rulesOfProject(""), rulesHuman(identity.RoleOwner)
	ofBeta.Claims.Tenant = rulesBeta
	robot := outside
	robot.Claims.Kind = identity.ClaimNonHuman

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		named  identity.Named
		f      facts
		want   verdict
		reason refusal.Reason
	}{
		"with a place":                         {leaves, outside, self, in(tenantIsLive), verdict{Proof: proofOwn}, ""},
		"with a place, where recent is asked":  {recent, outside, self, in(tenantIsLive), verdict{Proof: proofOwnRecent}, ""},
		"a project's admin with a place":       {leaves, rulesOfProject(identity.RoleAdmin), self, in(tenantIsLive), verdict{Proof: proofOwn}, ""},
		"with a place in a suspended tenant":   {leaves, outside, self, in(tenantIsSuspended), verdict{}, refusal.TenantSuspended},
		"without a place":                      {leaves, outside, self, never, verdict{}, refusal.CallerOtherTenant},
		"somebody else's place":                {leaves, outside, bob, in(tenantIsLive), verdict{}, refusal.CallerOtherTenant},
		"no tenant named":                      {leaves, outside, identity.Named{UserID: rulesAlice}, in(tenantIsLive), verdict{}, refusal.CallerOtherTenant},
		"with a token for another tenant":      {leaves, ofBeta, self, in(tenantIsLive), verdict{}, refusal.CallerOtherTenant},
		"a non-human identity":                 {leaves, robot, self, in(tenantIsLive), verdict{}, refusal.CallerOtherTenant},
		"a row that lets nobody name themself": {identity.Rule{Ask: identity.AskTenant}, outside, self, in(tenantIsLive), verdict{}, refusal.CallerOtherTenant},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := c.f
			f.CallerProjectRole = c.caller.Claims.Role
			got, err := decideTenant(rulesCall(c.rule, c.caller, c.named), f)
			_ = rulesAnswer(t, err, c.reason)
			assert.Equal(t, c.want, got)
		})
	}

	_, notTheirs := decideTenant(rulesCall(leaves, outside, self), never)
	_, notThere := decideTenant(rulesCall(leaves, outside, self), facts{})
	assert.Equal(t, notThere, notTheirs, "whoever has no place there does not learn whether there is such a tenant")
}

func TestTenantOpen(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		state  string
		code   connect.Code
		reason refusal.Reason
	}{
		"live":                    {"live", 0, ""},
		"suspended":               {"suspended", connect.CodePermissionDenied, refusal.TenantSuspended},
		"latent":                  {"latent", connect.CodeFailedPrecondition, refusal.TenantLatent},
		"not there":               {"", connect.CodeNotFound, refusal.TenantUnknown},
		"in a state nobody knows": {"asleep", connect.CodeNotFound, refusal.TenantUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := tenantOpen(facts{Seen: identity.Seen{TenantState: c.state}})
			if no := rulesAnswer(t, err, c.reason); no != nil {
				assert.Equal(t, c.code, no.Code)
			}
		})
	}
}

func TestNamedIsTenants(t *testing.T) {
	t.Parallel()
	require.NoError(t, namedIsTenants(facts{}), "nothing of another tenant's")
	for what, want := range map[string]*identity.Refusal{
		identity.NamedDomain:     identity.NoSuchDomain(),
		identity.NamedInvitation: identity.NoSuchInvitation(),
		identity.NamedConnection: identity.NoSuchConnection(),
	} {
		assert.Equal(t, want, namedIsTenants(facts{Seen: identity.Seen{Elsewhere: what}}), what)
	}
}

func TestAsStaff(t *testing.T) {
	t.Parallel()
	takesStaff := identity.Rule{Ask: identity.AskTenant, Staff: true}
	robot := rulesOfProject(identity.RoleAdmin)
	robot.Claims.Kind = identity.ClaimNonHuman
	inside, elsewhere := rulesHuman(identity.RoleGuest), rulesHuman(identity.RoleGuest)
	inside.Claims.Role, elsewhere.Claims.Role, elsewhere.Claims.Tenant = identity.RoleAdmin, identity.RoleAdmin, rulesBeta
	person := verdict{Role: identity.RoleOwner, Staff: true, Proof: proofStrong}

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		want   verdict
		is     bool
	}{
		"the project's credential":              {takesStaff, identity.Caller{Credential: rulesCredName}, verdict{Role: identity.RoleOwner, Staff: true}, true},
		"a credential of the row's own kind":    {identity.Rule{Ask: identity.AskTenant, Staff: true, Credential: "mail_host"}, identity.Caller{Credential: rulesCredName}, verdict{}, false},
		"an admin of the project":               {takesStaff, rulesOfProject(identity.RoleAdmin), person, true},
		"an owner of the project":               {takesStaff, rulesOfProject(identity.RoleOwner), person, true},
		"with a token for another tenant":       {takesStaff, elsewhere, person, true},
		"with a token for that very tenant":     {takesStaff, inside, verdict{}, false},
		"a member of the project":               {takesStaff, rulesOfProject(identity.RoleMember), verdict{}, false},
		"an owner of a tenant":                  {takesStaff, rulesHuman(identity.RoleOwner), verdict{}, false},
		"a non-human admin of the project":      {takesStaff, robot, verdict{}, false},
		"a row without Staff":                   {identity.Rule{Ask: identity.AskTenant}, rulesOfProject(identity.RoleOwner), verdict{}, false},
		"a row without Staff, for a credential": {identity.Rule{Ask: identity.AskTenant}, identity.Caller{Credential: rulesCredName}, verdict{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, is := asStaff(rulesCall(c.rule, c.caller, identity.Named{TenantID: rulesAcme}), rulesStands(c.caller, facts{}))
			assert.Equal(t, c.is, is)
			assert.Equal(t, c.want, got)
		})
	}

	was := rulesCall(takesStaff, rulesOfProject(identity.RoleAdmin), identity.Named{TenantID: rulesAcme})
	got, is := asStaff(was, facts{})
	assert.False(t, is, "the role in the project was taken since the token was made")
	assert.Empty(t, got)
}

func TestDecideOwner(t *testing.T) {
	t.Parallel()
	keys := identity.Rule{Ask: identity.AskItsOwner, Role: identity.RoleAdmin, Duty: identity.DutyNonHuman, Recent: true}
	list := identity.Rule{Ask: identity.AskItsOwner, Role: identity.RoleAdmin, Duty: identity.DutyNonHuman}
	robot := identity.Named{NonHumanID: rulesRobot}
	ofTenant := func(tenantID string) facts {
		f := rulesLive()
		f.NonHumanKnown, f.NonHumanTenant = true, tenantID
		return f
	}
	ofHuman := func(userID string) facts {
		return facts{NonHumanKnown: true, Seen: identity.Seen{NonHumanOwner: userID}}
	}
	suspended := ofTenant(rulesAcme)
	suspended.TenantState = tenantIsSuspended
	nonHumanAdmin := rulesOfProject(identity.RoleAdmin)
	nonHumanAdmin.Claims.Kind = identity.ClaimNonHuman
	itself := rulesNonHuman(identity.RoleMember)
	projectAdmin := rulesOfProject(identity.RoleAdmin)

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		named  identity.Named
		f      facts
		want   verdict
		reason refusal.Reason
	}{
		"a tenant's, from inside, by its admin":       {keys, rulesHuman(identity.RoleAdmin), robot, ofTenant(rulesAcme), verdict{Role: identity.RoleAdmin, Proof: proofTenantStrong}, ""},
		"a tenant's, from inside, by a member":        {keys, rulesHuman(identity.RoleMember), robot, ofTenant(rulesAcme), verdict{}, refusal.CallerTenantRole},
		"a tenant's, from inside, without the duty":   {keys, rulesHuman(identity.RoleAdmin, identity.DutyPeople), robot, ofTenant(rulesAcme), verdict{}, refusal.CallerTenantDuty},
		"a suspended tenant's, from inside":           {keys, rulesHuman(identity.RoleOwner), robot, suspended, verdict{}, refusal.TenantSuspended},
		"a tenant's, from another one":                {keys, rulesHuman(identity.RoleOwner), robot, ofTenant(rulesBeta), verdict{}, refusal.NamedIdentityUnknown},
		"a tenant's, from outside every one":          {keys, rulesOfProject(""), robot, ofTenant(rulesAcme), verdict{}, refusal.NamedIdentityUnknown},
		"a tenant's, by the project's admin":          {keys, projectAdmin, robot, ofTenant(rulesAcme), verdict{}, refusal.NamedIdentityUnknown},
		"one's own":                                   {keys, rulesOfProject(""), robot, ofHuman(rulesAlice), verdict{Proof: proofOwnRecent}, ""},
		"one's own, from inside a tenant":             {keys, rulesHuman(identity.RoleGuest), robot, ofHuman(rulesAlice), verdict{Proof: proofOwnRecent}, ""},
		"one's own, only read":                        {list, rulesOfProject(""), robot, ofHuman(rulesAlice), verdict{Proof: proofOwn}, ""},
		"somebody else's":                             {keys, rulesOfProject(""), robot, ofHuman(rulesBob), verdict{}, refusal.NamedIdentityUnknown},
		"nobody's":                                    {keys, rulesOfProject(""), robot, facts{}, verdict{}, refusal.NamedIdentityUnknown},
		"the project's own, by its admin":             {keys, projectAdmin, robot, facts{NonHumanKnown: true}, verdict{ProjectRole: identity.RoleAdmin, Proof: proofStrong}, ""},
		"the project's own, by its admin, only read":  {list, projectAdmin, robot, facts{NonHumanKnown: true}, verdict{ProjectRole: identity.RoleAdmin, Proof: proofOwn}, ""},
		"somebody else's, by the project's admin":     {keys, projectAdmin, robot, ofHuman(rulesBob), verdict{ProjectRole: identity.RoleAdmin, Proof: proofStrong}, ""},
		"the project's own, by a non-human admin":     {keys, nonHumanAdmin, robot, facts{NonHumanKnown: true, Seen: identity.Seen{AdminRolesAllowed: true}}, verdict{ProjectRole: identity.RoleAdmin}, ""},
		"the project's own, where it lets none do so": {keys, nonHumanAdmin, robot, facts{NonHumanKnown: true}, verdict{}, refusal.NamedIdentityUnknown},
		"an identity that owns another":               {keys, itself, robot, ofHuman(rulesAlice), verdict{}, ""},

		"none named, one's own":           {list, rulesOfProject(""), identity.Named{}, facts{}, verdict{Proof: proofOwn}, ""},
		"none named, oneself named":       {list, rulesOfProject(""), identity.Named{OwnerUserID: rulesAlice}, facts{}, verdict{Proof: proofOwn}, ""},
		"none named, somebody else named": {list, rulesOfProject(""), identity.Named{OwnerUserID: rulesBob}, facts{}, verdict{}, refusal.NamedIdentityUnknown},
		"none named, somebody else named, by the project's admin": {
			list, projectAdmin, identity.Named{OwnerUserID: rulesBob}, facts{}, verdict{ProjectRole: identity.RoleAdmin, Proof: proofOwn}, "",
		},
		"none named, their tenant named":             {list, rulesHuman(identity.RoleOwner), identity.Named{TenantID: rulesAcme}, rulesLive(), verdict{Role: identity.RoleOwner}, ""},
		"none named, another tenant named":           {list, rulesHuman(identity.RoleOwner), identity.Named{TenantID: rulesBeta}, rulesLive(), verdict{}, refusal.CallerOtherTenant},
		"none named, a tenant named by who has none": {list, projectAdmin, identity.Named{TenantID: rulesAcme}, rulesLive(), verdict{}, refusal.CallerOtherTenant},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := decideOwner(rulesCall(c.rule, c.caller, c.named), rulesStands(c.caller, c.f))
			no := rulesAnswer(t, err, c.reason)
			assert.Equal(t, c.want, got)
			if no != nil {
				assert.Equal(t, connect.CodePermissionDenied, no.Code)
			}
		})
	}
}

func TestDecideProject(t *testing.T) {
	t.Parallel()
	admins := identity.Rule{Ask: identity.AskProject, ProjectRole: identity.RoleAdmin}
	owners := identity.Rule{Ask: identity.AskProject, ProjectRole: identity.RoleOwner, Recent: true}
	toTenant := identity.Rule{Ask: identity.AskProject, ProjectRole: identity.RoleAdmin, Recent: true, Credential: tenantOperator}
	machines := identity.Rule{Ask: identity.AskProject, Credential: appClient}
	ofRole := func(role string) facts { return facts{Seen: identity.Seen{ProjectRole: role}} }
	other, shop := identity.Named{ProjectID: rulesOther}, identity.Named{ProjectID: rulesShop}
	fromConsole := rulesFrom(rulesOfProject(identity.RoleOwner), rulesConsole)
	fromStaff := rulesFrom(rulesOfProject(""), rulesStaff)
	credential := identity.Caller{Credential: rulesCredName, ProjectID: rulesShop}
	robot := rulesRobotOfProject()
	robotOfHost := rulesFrom(robot, rulesStaff)

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		named  identity.Named
		f      facts
		want   verdict
		reason refusal.Reason
	}{
		"an admin, none named":                       {admins, rulesOfProject(identity.RoleAdmin), identity.Named{}, facts{}, verdict{ProjectRole: identity.RoleAdmin, Proof: proofOwn}, ""},
		"an owner, their own named":                  {owners, rulesOfProject(identity.RoleOwner), shop, facts{}, verdict{ProjectRole: identity.RoleOwner, Proof: proofStrong}, ""},
		"an admin on a row for owners":               {owners, rulesOfProject(identity.RoleAdmin), shop, facts{}, verdict{}, refusal.CallerProjectRole},
		"somebody who only uses the product":         {admins, rulesHuman(identity.RoleOwner), identity.Named{}, facts{}, verdict{}, refusal.CallerProjectRole},
		"another project, not from the console":      {admins, rulesOfProject(identity.RoleOwner), other, ofRole(identity.RoleOwner), verdict{}, refusal.CallerNotOfProject},
		"another project, from the console":          {admins, fromConsole, other, ofRole(identity.RoleAdmin), verdict{ProjectRole: identity.RoleAdmin, Proof: proofOwn}, ""},
		"another project, from the console, too low": {owners, fromConsole, other, ofRole(identity.RoleAdmin), verdict{}, refusal.CallerProjectRole},
		"another project, no part in it":             {admins, fromConsole, other, facts{}, verdict{}, refusal.CallerNotOfProject},
		"a project that is not there":                {admins, fromConsole, identity.Named{ProjectID: "project-none"}, facts{}, verdict{}, refusal.CallerNotOfProject},
		"the console's own project, from itself":     {admins, fromConsole, identity.Named{ProjectID: rulesConsole}, ofRole(identity.RoleOwner), verdict{}, refusal.CallerNotOfProject},
		"the staff project, from the console":        {admins, fromConsole, identity.Named{ProjectID: rulesStaff}, ofRole(identity.RoleOwner), verdict{}, refusal.CallerNotOfProject},
		"the host's staff, any project":              {owners, fromStaff, other, facts{PlatformAdmin: true}, verdict{ProjectRole: identity.RoleOwner, Operator: true, Proof: proofStrong}, ""},
		"somebody of the staff project who is none":  {owners, fromStaff, other, facts{}, verdict{}, refusal.CallerNotOfProject},
		"a platform admin's token for another":       {owners, rulesOfProject(""), other, facts{PlatformAdmin: true}, verdict{}, refusal.CallerNotOfProject},
		"a credential the row takes":                 {machines, credential, identity.Named{}, facts{}, verdict{ProjectRole: identity.RoleAdmin}, ""},
		"a person where only a credential is taken":  {machines, rulesOfProject(identity.RoleOwner), identity.Named{}, facts{}, verdict{}, refusal.CredentialNeeded},
		"the host's staff where only one is taken":   {machines, fromStaff, identity.Named{}, facts{PlatformAdmin: true}, verdict{}, refusal.CredentialNeeded},
		"the credential for tenants":                 {toTenant, credential, identity.Named{}, facts{}, verdict{ProjectRole: identity.RoleAdmin, Staff: true}, ""},
		"an admin in place of it":                    {toTenant, rulesOfProject(identity.RoleAdmin), identity.Named{}, facts{}, verdict{ProjectRole: identity.RoleAdmin, Staff: true, Proof: proofStrong}, ""},
		"the host's staff in place of it": {
			toTenant, fromStaff, shop,
			facts{PlatformAdmin: true},
			verdict{ProjectRole: identity.RoleOwner, Staff: true, Operator: true, Proof: proofStrong},
			"",
		},
		"a non-human admin":                     {owners, robot, identity.Named{}, facts{Seen: identity.Seen{AdminRolesAllowed: true}}, verdict{}, refusal.CallerProjectRole},
		"a non-human admin on a row for admins": {admins, robot, identity.Named{}, facts{Seen: identity.Seen{AdminRolesAllowed: true}}, verdict{ProjectRole: identity.RoleAdmin}, ""},
		"a non-human one of the host's staff": {
			owners, robotOfHost, other, facts{PlatformAdmin: true}, verdict{ProjectRole: identity.RoleOwner, Operator: true}, "",
		},
		"a non-human admin where the project says": {admins, robot, identity.Named{}, facts{}, verdict{}, refusal.CallerProjectRole},
		"a non-human identity of the console": {
			admins, rulesFrom(robot, rulesConsole), other,
			facts{Seen: identity.Seen{ProjectRole: identity.RoleOwner, AdminRolesAllowed: true}},
			verdict{},
			refusal.CallerNotOfProject,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := decideProject(rulesCall(c.rule, c.caller, c.named), rulesStands(c.caller, c.f))
			_ = rulesAnswer(t, err, c.reason)
			assert.Equal(t, c.want, got)
		})
	}

	alone := rulesCall(owners, rulesFrom(rulesOfProject(""), ""), other)
	alone.host = Host{}
	_, err := decideProject(alone, facts{PlatformAdmin: true, Seen: identity.Seen{ProjectRole: identity.RoleOwner}})
	_ = rulesAnswer(t, err, refusal.CallerNotOfProject)

	_, notThere := decideProject(rulesCall(admins, fromConsole, identity.Named{ProjectID: "project-none"}), facts{})
	_, notTheirs := decideProject(rulesCall(admins, fromConsole, other), facts{})
	assert.Equal(t, notThere, notTheirs, "a project that is not there is told in the same words as another's")
}

func TestDecideOperator(t *testing.T) {
	t.Parallel()
	changes := identity.Rule{Ask: identity.AskOperator, Recent: true}
	reads := identity.Rule{Ask: identity.AskOperator, Held: true}
	fromStaff := rulesFrom(rulesOfProject(""), rulesStaff)
	robot := fromStaff
	robot.Claims.Kind = identity.ClaimNonHuman
	host := func(proof proof) verdict {
		return verdict{ProjectRole: identity.RoleOwner, Operator: true, Proof: proof}
	}

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		admin  bool
		want   verdict
		reason refusal.Reason
	}{
		"a platform admin who changes something": {changes, fromStaff, true, host(proofStrong), ""},
		"a platform admin who reads":             {reads, fromStaff, true, host(proofOwn), ""},
		"a non-human platform admin":             {changes, robot, true, host(proofNone), ""},
		"the server itself":                      {changes, identity.Caller{Operator: true, Credential: "server"}, false, host(proofNone), ""},
		"somebody of the staff project":          {changes, fromStaff, false, verdict{}, refusal.CallerNotOperator},
		"a token for another project":            {changes, rulesOfProject(identity.RoleOwner), true, verdict{}, refusal.CallerNotOperator},
		"a token for the console":                {changes, rulesFrom(rulesOfProject(identity.RoleOwner), rulesConsole), true, verdict{}, refusal.CallerNotOperator},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := decideOperator(rulesCall(c.rule, c.caller, identity.Named{}), facts{PlatformAdmin: c.admin})
			if no := rulesAnswer(t, err, c.reason); no != nil {
				assert.Equal(t, connect.CodePermissionDenied, no.Code)
			}
			assert.Equal(t, c.want, got)
		})
	}

	_, wrongProject := decideOperator(rulesCall(changes, rulesOfProject(""), identity.Named{}), facts{PlatformAdmin: true})
	_, wrongHuman := decideOperator(rulesCall(changes, fromStaff, identity.Named{}), facts{})
	assert.Equal(t, wrongProject, wrongHuman, "the answer does not say which project is the staff's")

	without := rulesCall(changes, rulesFrom(rulesOfProject(""), ""), identity.Named{})
	without.host = Host{}
	_, err := decideOperator(without, facts{PlatformAdmin: true})
	assert.Equal(t, connect.CodeUnimplemented, rulesAnswer(t, err, refusal.OperatorNotSetUp).Code)
}

func TestDecideOwnSpace(t *testing.T) {
	t.Parallel()
	own := identity.Rule{Ask: identity.AskOwnSpace}
	recent := identity.Rule{Ask: identity.AskOwnSpaceRecent}
	enrols := identity.Rule{Ask: identity.AskOwnSpaceRecent, Ticket: "enrolment"}
	invites := identity.Rule{Ask: identity.AskOwnSpace, Role: identity.RoleAdmin, Recent: true}
	manages := identity.Rule{Ask: identity.AskOwnSpace, Guardian: guardianManages}
	reads := identity.Rule{Ask: identity.AskOwnSpace, Guardian: guardianManages, ProjectRole: identity.RoleAdmin}
	kid, acme := identity.Named{ChildUserID: rulesChild}, identity.Named{TenantID: rulesAcme}
	guardian := facts{Seen: identity.Seen{ManagesChild: true}}

	for name, c := range map[string]struct {
		rule   identity.Rule
		caller identity.Caller
		named  identity.Named
		f      facts
		want   verdict
		reason refusal.Reason
	}{
		"their own":                                 {own, rulesHuman(identity.RoleGuest), identity.Named{}, facts{}, verdict{Proof: proofOwn}, ""},
		"their own, proved recently":                {recent, rulesHuman(identity.RoleGuest), identity.Named{}, facts{}, verdict{Proof: proofOwnRecent}, ""},
		"a non-human identity's own":                {own, rulesNonHuman(identity.RoleMember), identity.Named{}, facts{}, verdict{}, ""},
		"a ticket in place of a session":            {enrols, identity.Caller{}, identity.Named{Ticket: "a ticket"}, facts{}, verdict{}, ""},
		"without a ticket, the session":             {enrols, rulesHuman(identity.RoleGuest), identity.Named{}, facts{}, verdict{Proof: proofOwnRecent}, ""},
		"a ticket where the row takes none":         {recent, rulesHuman(identity.RoleGuest), identity.Named{Ticket: "a ticket"}, facts{}, verdict{Proof: proofOwnRecent}, ""},
		"a tenant named, and no role asked":         {own, rulesOfProject(""), acme, facts{}, verdict{Proof: proofOwn}, ""},
		"a tenant named, with the role":             {invites, rulesHuman(identity.RoleAdmin), acme, rulesLive(), verdict{Role: identity.RoleAdmin, Proof: proofOwnRecent}, ""},
		"a tenant named, with a lower role":         {invites, rulesHuman(identity.RoleMember), acme, rulesLive(), verdict{}, refusal.CallerTenantRole},
		"a tenant named, from outside":              {invites, rulesOfProject(""), acme, rulesLive(), verdict{}, refusal.CallerOtherTenant},
		"a role asked, and no tenant named":         {invites, rulesOfProject(""), identity.Named{}, facts{}, verdict{Proof: proofOwnRecent}, ""},
		"a guardian":                                {manages, rulesOfProject(""), kid, guardian, verdict{Proof: proofOwn}, ""},
		"somebody else":                             {manages, rulesOfProject(""), kid, facts{}, verdict{}, refusal.NamedChildUnknown},
		"the project's admin, where it is not said": {manages, rulesOfProject(identity.RoleAdmin), kid, facts{}, verdict{}, refusal.NamedChildUnknown},
		"the project's admin, in their place":       {reads, rulesOfProject(identity.RoleAdmin), kid, facts{}, verdict{Proof: proofOwn}, ""},
		"a guardian, where an admin may too":        {reads, rulesOfProject(""), kid, guardian, verdict{Proof: proofOwn}, ""},
		"neither of the two":                        {reads, rulesOfProject(identity.RoleMember), kid, facts{}, verdict{}, refusal.NamedChildUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := decideOwnSpace(rulesCall(c.rule, c.caller, c.named), rulesStands(c.caller, c.f))
			if no := rulesAnswer(t, err, c.reason); no != nil {
				assert.Equal(t, connect.CodePermissionDenied, no.Code)
			}
			assert.Equal(t, c.want, got)
		})
	}
}

func TestGuards(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		word  string
		child string
		seen  identity.Seen
		want  bool
	}{
		"nothing asked":                     {"", "", identity.Seen{}, true},
		"manages, and does":                 {"manages", rulesChild, identity.Seen{ManagesChild: true}, true},
		"manages, and is only waited for":   {"manages", rulesChild, identity.Seen{AwaitsConsent: true}, false},
		"awaits, and is waited for":         {"awaits", rulesChild, identity.Seen{AwaitsConsent: true}, true},
		"awaits, and manages already":       {"awaits", rulesChild, identity.Seen{ManagesChild: true}, false},
		"no child named":                    {"manages", "", identity.Seen{ManagesChild: true, AwaitsConsent: true}, false},
		"no child named, and one is waited": {"awaits", "", identity.Seen{ManagesChild: true, AwaitsConsent: true}, false},
		"a word nobody knows":               {"adores", rulesChild, identity.Seen{ManagesChild: true, AwaitsConsent: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := asked{rule: identity.Rule{Guardian: c.word}, named: identity.Named{ChildUserID: c.child}}
			assert.Equal(t, c.want, guards(a, facts{Seen: c.seen}))
		})
	}
}
