package gate

import (
	"fmt"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// proof is which steps of its session a call still asks for once the rest is right.
type proof int

const (
	// proofNone asks for no more than the token.
	proofNone proof = iota
	// proofOwn asks for the caller's own space, open now.
	proofOwn
	// proofOwnRecent asks for one of the ways that open it, used within recent_seconds.
	proofOwnRecent
	// proofStrong asks for a passkey or two steps of their own within recent_seconds.
	proofStrong
	// proofTenantStrong asks for a passkey or two steps that the tenant's rule counts, within recent_seconds.
	proofTenantStrong
)

// verdict is as whom a caller passes, and what their session is still asked for. Everything about rank compares with the
// role here and with no other.
type verdict struct {
	// Role and Duties are the caller's in the tenant named, as an owner's where the product's staff stand in for one. No
	// duties with the role admin means all of them.
	Role   string
	Duties []string
	// ProjectRole is the caller's in the project the call is about. Staff of the host stand as its owner.
	ProjectRole string
	// Staff says the caller stands in for the tenant's people, and Operator that they are the host's.
	Staff    bool
	Operator bool
	Proof    proof
	// Reason is why the call is made, as whyDone returned it.
	Reason string
}

// The states of a tenant, as Seen.TenantState says them. An empty one is a tenant that is not there.
const (
	tenantIsLive      = "live"
	tenantIsSuspended = "suspended"
	tenantIsLatent    = "latent"
)

// The words of Rule.Guardian.
const (
	guardianManages = "manages"
	guardianAwaits  = "awaits"
)

// decide says whether a call passes, as whom, and what it still asks of the session. Everything it needs is in what it
// is given, so each rule of the table is proved by a table of cases.
//
// The first no is the answer: what kind of caller it is, then what the call is for, then whom and what it touches. The
// reason comes last. So nobody learns from it that they might call, and as it comes before any step is asked for, the
// same request can be sent again once the steps are taken.
func decide(a asked, f facts) (verdict, error) {
	if err := callerMayAsk(a, f); err != nil {
		return verdict{}, err
	}
	v, err := decideFor(a, f)
	if err != nil {
		return verdict{}, err
	}
	if err := mayActOn(a, v, f); err != nil {
		return verdict{}, err
	}
	if err := mayGive(a, v); err != nil {
		return verdict{}, err
	}
	if err := mayReach(a, f); err != nil {
		return verdict{}, err
	}
	if err := fieldsKept(a, v, f); err != nil {
		return verdict{}, err
	}
	if v.Reason, err = whyDone(a, v); err != nil {
		return verdict{}, err
	}
	return v, nil
}

// decideFor is the part of the decision that depends on whom a call is for.
func decideFor(a asked, f facts) (verdict, error) {
	switch a.rule.Ask {
	case identity.AskSession:
		return verdict{}, nil
	case identity.AskTenant:
		return decideTenant(a, f)
	case identity.AskItsOwner:
		return decideOwner(a, f)
	case identity.AskOwnSpace, identity.AskOwnSpaceRecent:
		return decideOwnSpace(a, f)
	case identity.AskProject:
		return decideProject(a, f)
	case identity.AskOperator:
		return decideOperator(a, f)
	default:
		return verdict{}, fmt.Errorf("deciding about %s: no rule for a call that asks %q", a.procedure, a.rule.Ask)
	}
}

// callerMayAsk refuses the kinds of caller a row does not take, whatever their role. A machine credential, and the
// server itself, pass: which of them a row takes was asked before.
//
// The hold comes last, as it is the one no that ends by itself.
func callerMayAsk(a asked, f facts) error {
	claims := a.caller.Claims
	switch {
	case a.caller.Credential != "":
		return nil
	case claims.Purpose != "" && a.rule.Ask != identity.AskSession:
		return identity.Refuse(connect.CodeUnauthenticated, refusal.TokenPurpose, "this token opens nothing yet")
	case claims.BreakGlass && !a.rule.Glass:
		return identity.Refuse(connect.CodePermissionDenied, refusal.CallerByGlass,
			"a session that came in past the tenant's rule may only repair that rule and the tenant's sign-in")
	case claims.Kind == identity.ClaimChild && a.rule.NoChild:
		return identity.Refuse(connect.CodePermissionDenied, refusal.CallerIsChild,
			"a guardian of this account decides this")
	case byNonHuman(a) && forHumansOnly(a, f):
		return identity.Refuse(connect.CodePermissionDenied, refusal.CallerIsNonHuman,
			"a non-human identity may not make this call")
	case f.InHold && !a.rule.Held:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.CallerInHold,
			"this session changes nothing until its recovery hold ends").
			With(&identitypb.RecoveryHoldDetails{HoldUntil: f.HoldUntilMs})
	default:
		return nil
	}
}

// forHumansOnly says whether a row takes no non-human identity.
//
// One renews its own space by its key and has no recent way in it, so it never passes where one is asked. By its session
// alone it reads what any session may, and changes nothing. A project's sensitive changes, which ask a person for steps
// it cannot take, it makes only where the row says so. One of the host's own staff makes them like any of the staff.
func forHumansOnly(a asked, f facts) bool {
	switch {
	case a.rule.Human:
		return true
	case a.rule.Ask == identity.AskOwnSpaceRecent:
		return true
	case a.rule.Ask == identity.AskSession:
		return !onlyReads(a.procedure)
	case a.rule.Ask == identity.AskProject:
		return a.rule.Recent && !a.rule.NonHuman && !isPlatformAdmin(a, f)
	default:
		return false
	}
}

// isPlatformAdmin says whether the caller is one of the host's own staff, with a token for the staff project.
func isPlatformAdmin(a asked, f facts) bool { return f.PlatformAdmin && ofStaffProject(a) }

// decideTenant is the answer for a call from inside a tenant, or from a machine credential of the tenant's project that
// the row takes, which is nobody in the tenant and has no role there.
//
// A latent tenant, which nobody governs yet, is taken by a row with Latent alone: from the product's staff, who vouch
// for the domain of one they made, and while it has no member from any person, who then has no role in it yet. No token
// is for such a tenant, so this is asked before the token's.
//
// Whoever leaves a tenant does it from their own space too, as nobody gets a token for one that paused or suspended
// them. Somebody without a place there is told what they are told of a tenant that is not there.
func decideTenant(a asked, f facts) (verdict, error) {
	v, ofStaff := asStaff(a, f)
	latent := a.rule.Latent && f.TenantState == tenantIsLatent
	switch {
	case ofStaff && latent:
		return v, nil
	case ofStaff:
		return passedIf(v, tenantOpen(f))
	case a.caller.Credential != "":
		return passedIf(verdict{}, tenantOpen(f))
	case latent && !f.HasMembers:
		return verdict{Proof: proofStrong}, nil
	case leavesFromOwnSpace(a) && f.CallerHasPlace:
		return passedIf(verdict{Proof: ownProof(a, proofOwnRecent)}, tenantOpen(f))
	default:
		return insideTenant(a, f, a.named.TenantID)
	}
}

// leavesFromOwnSpace says whether a person ends their own place in a tenant with a token for none.
func leavesFromOwnSpace(a asked) bool {
	return a.rule.Self && namesSelf(a) && a.caller.Claims.Tenant == "" && a.named.TenantID != "" && !byNonHuman(a)
}

// mayLeave says whether a caller who names themself in a call that allows it goes on to the handler, which also answers
// whoever leaves a second time. A person leaves whatever became of their place. A non-human identity does not end one
// that was closed: whoever owns it could bring it in again, and undo what an admin of the tenant did.
func mayLeave(a asked, f facts, role string) bool {
	closed := f.CallerHasPlace && role == ""
	return a.rule.Self && namesSelf(a) && (!byNonHuman(a) || !closed)
}

// insideTenant is the answer for one of a tenant's people. Their token is for that tenant, and nothing else is: one for
// another tenant or for none is told the same, whether or not there is such a tenant. A place that was closed since the
// token was made opens nothing but the way out.
func insideTenant(a asked, f facts, tenantID string) (verdict, error) {
	if tenantID == "" || a.caller.Claims.Tenant != tenantID {
		return verdict{}, otherTenant()
	}
	if err := tenantOpen(f); err != nil {
		return verdict{}, err
	}
	role, duties := roleInTenant(a, f)
	v := verdict{Role: role, Duties: duties}
	switch {
	case mayLeave(a, f, role):
		return v, nil
	case role == "":
		return verdict{}, identity.Refuse(connect.CodePermissionDenied, refusal.TenantNotMember,
			"you are not a member of the tenant any more")
	case a.caller.Claims.BreakGlass && !stillPastRule(role, f):
		return verdict{}, identity.Refuse(connect.CodePermissionDenied, refusal.CallerByGlass,
			"this session came in past the tenant's rule, which is for the owners it names, and you are none of them any more")
	case a.rule.Owns:
		if err := ownsIdentity(role, duties, a, f); err != nil {
			return verdict{}, err
		}
	case !holds(role, a.rule.Role):
		return verdict{}, roleTooLow(a.rule.Role)
	case !hasDuty(role, duties, a.rule.Duty):
		return verdict{}, lacksDuty(a.rule.Duty)
	}
	if a.rule.Recent && !a.caller.Claims.BreakGlass && !byNonHuman(a) {
		v.Proof = proofTenantStrong
	}
	return v, nil
}

// otherTenant refuses a token that is not for the tenant a call is about.
func otherTenant() *identity.Refusal {
	return identity.Refuse(connect.CodePermissionDenied, refusal.CallerOtherTenant,
		"this token is not for the tenant the call is about")
}

// tenantOpen refuses a tenant that is not live. Only the product's staff can meet a tenant that is not there, as nobody
// has a token for one.
func tenantOpen(f facts) error {
	switch f.TenantState {
	case tenantIsLive:
		return nil
	case tenantIsSuspended:
		return identity.Refuse(connect.CodePermissionDenied, refusal.TenantSuspended, "the tenant is suspended")
	case tenantIsLatent:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.TenantLatent, "nobody has claimed the tenant yet")
	default:
		return identity.Refuse(connect.CodeNotFound, refusal.TenantUnknown, "tenant not found")
	}
}

// namedIsTenants refuses a domain, an invitation or a company sign-in that is another tenant's, in the handler's words
// for one that nobody has. One that nobody has goes on to the handler, which says them, or answers a removal sent again
// as it did the first time.
func namedIsTenants(f facts) error {
	switch f.Elsewhere {
	case identity.NamedDomain:
		return identity.NoSuchDomain()
	case identity.NamedInvitation:
		return identity.NoSuchInvitation()
	case identity.NamedConnection:
		return identity.NoSuchConnection()
	default:
		return nil
	}
}

// asStaff says whether the caller stands in for the tenant's people as the product's staff: the project's credential
// for that, or a person with an admin's role in the project. Whoever has a token for that very tenant is one of its
// people and passes as that. A non-human identity never stands in for them, whatever role the project gave it, and no
// more does a machine credential of another kind that the row takes beside the staff's.
func asStaff(a asked, f facts) (verdict, bool) {
	if !a.rule.Staff {
		return verdict{}, false
	}
	inside := a.caller.Claims.Tenant == a.named.TenantID
	switch {
	case a.credentialKind == tenantOperator:
		return verdict{Role: identity.RoleOwner, Staff: true}, true
	case a.caller.Credential != "", byNonHuman(a), inside, !holds(projectRole(a, f), identity.RoleAdmin):
		return verdict{}, false
	default:
		return verdict{Role: identity.RoleOwner, Staff: true, Proof: proofStrong}, true
	}
}

// decideOwner is the answer for a call about non-human identities, which whoever owns them makes: a person their own
// from their own space, a tenant's people that tenant's from inside it, and an admin of the project any other.
//
// An identity of a tenant the token is not for, one of somebody else and one that nobody has get one answer, so that an
// id cannot be tried. Everything of the project at once is a field that fieldsKept keeps for its admins.
func decideOwner(a asked, f facts) (verdict, error) {
	tenant := a.caller.Claims.Tenant
	if a.named.TenantID != "" && a.named.TenantID != tenant {
		return verdict{}, otherTenant()
	}
	ofTenant := a.named.TenantID != ""
	own := !ofTenant && (a.named.OwnerUserID == "" || a.named.OwnerUserID == a.caller.UserID)
	if a.named.NonHumanID != "" {
		ofTenant = f.NonHumanTenant != "" && f.NonHumanTenant == tenant
		own = f.NonHumanOwner != "" && f.NonHumanOwner == a.caller.UserID
	}

	role := projectRole(a, f)
	switch {
	case ofTenant:
		v, err := insideTenant(a, f, tenant)
		v.ProjectRole = role
		return passedIf(v, err)
	case own:
		return verdict{ProjectRole: role, Proof: ownProof(a, proofOwnRecent)}, nil
	case f.NonHumanTenant == "" && holds(role, identity.RoleAdmin):
		return verdict{ProjectRole: role, Proof: ownProof(a, proofStrong)}, nil
	default:
		return verdict{}, identityUnknown()
	}
}

// decideProject is the answer for a call about a project: from the project's own credential, from the host's staff, or
// from somebody with a role in it.
func decideProject(a asked, f facts) (verdict, error) {
	v := verdict{Staff: a.rule.Credential == tenantOperator}
	switch {
	case a.caller.Credential != "":
		v.ProjectRole = identity.RoleAdmin
		return v, nil
	case a.rule.Credential != "" && a.rule.ProjectRole == "":
		return verdict{}, identity.Refuse(connect.CodeUnauthenticated, refusal.CredentialNeeded,
			"this call takes a machine credential")
	case isPlatformAdmin(a, f):
		v.ProjectRole, v.Operator = identity.RoleOwner, true
	default:
		role, err := roleInProject(a, f)
		if err != nil {
			return verdict{}, err
		}
		v.ProjectRole = role
	}
	v.Proof = ownProof(a, proofStrong)
	return v, nil
}

// roleInProject is the caller's role in the project a call is about, and refuses one lower than the row asks. Without a
// project named, or with the token's own, it is their role there. Another one is asked about from the console
// alone, and one the caller has no part in gets the same answer as one that is not there. The host's two projects are
// nobody's to manage that way. Neither is any to a non-human identity: a project says of its own ones whether they may be
// its admins, and of the console's it cannot.
func roleInProject(a asked, f facts) (string, error) {
	named, role := a.named.ProjectID, projectRole(a, f)
	hostsOwn := func(projectID string) bool {
		return projectID == a.host.ConsoleProjectID || projectID == a.host.StaffProjectID
	}
	if named != "" && (named != a.projectID || hostsOwn(named)) {
		fromConsole := a.host.ConsoleProjectID != "" && a.projectID == a.host.ConsoleProjectID
		if !fromConsole || hostsOwn(named) || byNonHuman(a) || !holds(f.ProjectRole, identity.RoleGuest) {
			return "", identity.Refuse(connect.CodePermissionDenied, refusal.CallerNotOfProject,
				"you are not a member of this project")
		}
		role = f.ProjectRole
	}
	if !holds(role, a.rule.ProjectRole) {
		return "", identity.Refuse(connect.CodePermissionDenied, refusal.CallerProjectRole,
			"this call takes at least the role "+a.rule.ProjectRole+" in the project")
	}
	return role, nil
}

// decideOperator is the answer for a call of the host's own staff. Who is none of them gets one answer, whichever
// project their token is for.
func decideOperator(a asked, f facts) (verdict, error) {
	v := verdict{ProjectRole: identity.RoleOwner, Operator: true}
	switch {
	case a.caller.Operator:
		return v, nil
	case a.host.StaffProjectID == "":
		return verdict{}, identity.Refuse(connect.CodeUnimplemented, refusal.OperatorNotSetUp,
			"this server has no project for its staff")
	case !isPlatformAdmin(a, f):
		return verdict{}, identity.Refuse(connect.CodePermissionDenied, refusal.CallerNotOperator,
			"this call takes a platform admin of this server")
	default:
		v.Proof = ownProof(a, proofStrong)
		return v, nil
	}
}

// ofStaffProject says whether the token is for the project of the host's own staff.
func ofStaffProject(a asked) bool {
	return a.host.StaffProjectID != "" && a.projectID == a.host.StaffProjectID
}

// decideOwnSpace is the answer for a call about what is the caller's own. A ticket stands in for the session, and the
// handler takes it and refuses a wrong one.
//
// A tenant named asks nothing here unless the row has a role, so that a person joins one from outside it. With a role
// the token is for that tenant too.
func decideOwnSpace(a asked, f facts) (verdict, error) {
	if a.rule.Ticket != "" && a.named.Ticket != "" {
		return verdict{}, nil
	}
	var v verdict
	if a.rule.Role != "" && a.named.TenantID != "" {
		inside, err := insideTenant(a, f, a.named.TenantID)
		if err != nil {
			return verdict{}, err
		}
		v = inside
	}
	inPlaceOfGuardian := a.rule.ProjectRole != "" && holds(projectRole(a, f), a.rule.ProjectRole)
	if !guards(a, f) && !inPlaceOfGuardian {
		return verdict{}, identity.Refuse(connect.CodePermissionDenied, refusal.NamedChildUnknown,
			"caller is not a guardian of this account")
	}
	v.Proof = ownProof(a, proofOwnRecent)
	return v, nil
}

// guards says whether the caller stands to the child named as the row asks. A row that asks nothing of a guardian is
// content with anybody.
func guards(a asked, f facts) bool {
	switch a.rule.Guardian {
	case "":
		return true
	case guardianManages:
		return a.named.ChildUserID != "" && f.ManagesChild
	case guardianAwaits:
		return a.named.ChildUserID != "" && f.AwaitsConsent
	default:
		return false
	}
}

// ownProof is what a session still has to show where the caller's own space is asked: that it is open, or where the row
// asks for something recent, what recent says. A non-human identity has no steps to take.
func ownProof(a asked, recent proof) proof {
	switch {
	case byNonHuman(a):
		return proofNone
	case a.rule.Recent || a.rule.Ask == identity.AskOwnSpaceRecent:
		return recent
	default:
		return proofOwn
	}
}

// passedIf is a verdict that holds only without an error.
func passedIf(v verdict, err error) (verdict, error) {
	if err != nil {
		return verdict{}, err
	}
	return v, nil
}
