package gate

import (
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// ranks orders the roles of a tenant, and those of a project. A word that is not here is no role, and gives nothing.
var ranks = map[string]int{
	identity.RoleGuest:  1,
	identity.RoleMember: 2,
	identity.RoleAdmin:  3,
	identity.RoleOwner:  4,
}

// allDuties are the parts of an admin's work, which an admin with none listed has.
var allDuties = []string{identity.DutyPeople, identity.DutyDomains, identity.DutySecurity, identity.DutyNonHuman}

// holds says whether a role is at least another. The empty role is no place at all, and only satisfies an empty one.
func holds(role, least string) bool {
	if least == "" {
		return true
	}
	rank, known := ranks[least]
	return known && ranks[role] >= rank
}

// above says whether a role is higher than another. No role, and a word that is none, is below them all.
func above(role, other string) bool { return ranks[role] > ranks[other] }

// hasDuty says whether somebody with a role has one part of an admin's work.
func hasDuty(role string, duties []string, duty string) bool {
	switch {
	case duty == "" || role == identity.RoleOwner:
		return true
	case role == identity.RoleAdmin:
		return len(duties) == 0 || slices.Contains(duties, duty)
	default:
		return false
	}
}

// hasEveryDuty says whether an admin with some duties has all those of another admin.
func hasEveryDuty(duties, others []string) bool {
	if len(others) == 0 {
		others = allDuties
	}
	for _, duty := range others {
		if !hasDuty(identity.RoleAdmin, duties, duty) {
			return false
		}
	}
	return true
}

// standsOver says whether somebody may act on somebody else: an owner on everybody, an admin on whoever is no admin,
// with a place or without one, and on an admin all of whose duties they have. Nobody else stands over anybody.
func standsOver(role string, duties []string, otherRole string, otherDuties []string) bool {
	switch role {
	case identity.RoleOwner:
		return true
	case identity.RoleAdmin:
		return !holds(otherRole, identity.RoleAdmin) ||
			otherRole == identity.RoleAdmin && hasEveryDuty(duties, otherDuties)
	default:
		return false
	}
}

// byNonHuman says whether a non-human identity makes the call.
func byNonHuman(a asked) bool { return a.caller.Claims.Kind == identity.ClaimNonHuman }

// namesSelf says whether a request names its caller's own account. A machine credential has none to name.
func namesSelf(a asked) bool {
	return a.caller.UserID != "" && a.named.UserID == a.caller.UserID
}

// roleInTenant is the caller's role and duties in the tenant their token names, as the gate counts them: none without a
// place there that is open. A non-human admin counts as a member while its project lets none have such a role. One never
// counts as an owner, whom nobody but another owner may act on: one with that role is an admin with every duty.
func roleInTenant(a asked, f facts) (role string, duties []string) {
	switch {
	case !byNonHuman(a) || !holds(f.CallerRole, identity.RoleAdmin):
		return f.CallerRole, f.CallerDuties
	case !f.AdminRolesAllowed:
		return identity.RoleMember, nil
	case f.CallerRole == identity.RoleOwner:
		return identity.RoleAdmin, nil
	default:
		return f.CallerRole, f.CallerDuties
	}
}

// projectRole is the caller's role in the token's own project, as the gate counts it: "admin", and empty for anybody
// else. A non-human admin has none while the project lets none have such a role.
func projectRole(a asked, f facts) string {
	if byNonHuman(a) && !f.AdminRolesAllowed {
		return ""
	}
	return f.CallerProjectRole
}

// mayActOn refuses acting on somebody who stands above the caller, and on oneself where the row says so. Somebody
// without a place stands above nobody, and what is true of them is the handler's to answer.
//
// A request that names nobody means everybody. It passes, and the handler leaves out whom the caller does not stand
// over, which it asks of StandsOver.
func mayActOn(a asked, v verdict, f facts) error {
	if a.rule.Other && namesSelf(a) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.CallerNamesThemself,
			"this call is not for the caller's own account")
	}
	nobody := a.named.UserID == "" && a.named.Address == "" && a.named.InvitationID == ""
	if !a.rule.Over || nobody || a.rule.Self && namesSelf(a) {
		return nil
	}
	if byNonHuman(a) && f.TargetNonHuman {
		return identity.Refuse(connect.CodePermissionDenied, refusal.CallerIsNonHuman,
			"a non-human identity may not act on another one")
	}
	if a.rule.Ask == identity.AskProject {
		if above(f.TargetProjectRole, v.ProjectRole) {
			return identity.Refuse(connect.CodePermissionDenied, refusal.NamedAboveCaller,
				"this account stands above the caller's in the project")
		}
		return nil
	}
	if !standsOver(v.Role, v.Duties, f.TargetRole, f.TargetDuties) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.NamedAboveCaller,
			"only an owner may act on an owner, and on an admin only somebody with every duty that admin has")
	}
	return nil
}

// StandsOver says whether somebody may act on somebody else in a tenant. A call that means everybody reaches those its
// caller stands over, and asks it here for each.
func StandsOver(role string, duties []string, otherRole string, otherDuties []string) bool {
	return standsOver(role, duties, otherRole, otherDuties)
}

// mayGive refuses giving more than the caller has. The role is read as whoever writes it reads it, so that neither a
// space nor a capital letter is a way round. No role, and a word that is none, passes here: the handler gives the least
// one for the first and refuses the second.
func mayGive(a asked, v verdict) error {
	if !a.rule.Grants {
		return nil
	}
	role := strings.ToLower(strings.TrimSpace(a.named.GrantRole))
	switch {
	case !above(role, identity.RoleMember):
		return nil
	case byNonHuman(a):
		return identity.Refuse(connect.CodePermissionDenied, refusal.GrantAboveCaller,
			"a non-human identity gives no role above member")
	case a.rule.Ask == identity.AskTenant && !standsOver(v.Role, v.Duties, role, nil):
		return identity.Refuse(connect.CodePermissionDenied, refusal.GrantAboveCaller,
			"only an owner, or an admin with every duty, may give the role admin, and only an owner the role owner")
	case a.rule.Ask != identity.AskTenant && above(role, v.ProjectRole):
		return identity.Refuse(connect.CodePermissionDenied, refusal.GrantAboveCaller,
			"the role is higher than the caller's own in the project")
	default:
		return nil
	}
}

// mayReach refuses touching an identity that somebody above the caller raised or suspended. It says neither which role
// that is nor who suspended it.
func mayReach(a asked, f facts) error {
	switch {
	case !a.rule.Reach:
		return nil
	case f.NonHumanOutranks:
		return identity.Refuse(connect.CodePermissionDenied, refusal.NamedIdentityAbove,
			"this non-human identity has a role above the caller's")
	case f.SuspendedFromAbove:
		return identity.Refuse(connect.CodePermissionDenied, refusal.NamedIdentityHeldAbove,
			"this non-human identity was suspended by somebody above the caller")
	default:
		return nil
	}
}

// outranks says whether an identity holds a role above the caller's, in the project or in any tenant. A caller without
// a role in the project counts as a member of it, as everybody with an account there is one.
func outranks(projectRole string, places []store.GatePlace, identityProjectRole string) bool {
	if above(identityProjectRole, identity.RoleMember) && above(identityProjectRole, projectRole) {
		return true
	}
	if holds(projectRole, identity.RoleAdmin) {
		return false
	}
	return slices.ContainsFunc(places, func(p store.GatePlace) bool {
		bothAdmins := p.CallerRole == identity.RoleAdmin && p.IdentityRole == identity.RoleAdmin
		return above(p.IdentityRole, p.CallerRole) || bothAdmins && !hasEveryDuty(p.CallerDuties, p.IdentityDuties)
	})
}

// ownsIdentity refuses bringing into a tenant an identity that is not the caller's to bring. One that is somebody
// else's and one that nobody has get the same answer.
func ownsIdentity(role string, duties []string, a asked, f facts) error {
	if f.NonHumanTenant != "" && f.NonHumanTenant == a.named.TenantID {
		if !hasDuty(role, duties, identity.DutyNonHuman) {
			return lacksDuty(identity.DutyNonHuman)
		}
		return nil
	}
	if f.NonHumanOwner == "" || f.NonHumanOwner != a.caller.UserID {
		return identityUnknown()
	}
	least := identity.RoleMember
	switch f.MayAddNonHuman {
	case identity.NonHumanAddMembers:
	case identity.NonHumanAddOwnersAdmins:
		least = identity.RoleAdmin
	default:
		return identity.Refuse(connect.CodePermissionDenied, refusal.TenantTakesNoNonHuman,
			"the tenant lets nobody bring in a non-human identity of their own")
	}
	if !holds(role, least) {
		return roleTooLow(least)
	}
	return nil
}

// fieldsKept refuses a field that is not the caller's to fill. A field that no part of the row names asks nothing. What
// a row keeps for some says who may do something, so a session that came in past the tenant's rule sets none of it.
func fieldsKept(a asked, v verdict, f facts) error {
	for _, field := range a.named.Sets {
		var whose string
		switch {
		case a.caller.Claims.BreakGlass && slices.Contains([]string{a.rule.OwnerSets, a.rule.StaffSets, a.rule.AdminSets}, field):
			return noRepair(field)
		case field == a.rule.OwnerSets && (v.Staff || v.Role != identity.RoleOwner):
			whose = "an owner of the tenant"
		case field == a.rule.StaffSets && !v.Staff:
			whose = "the product's staff"
		case field == a.rule.AdminSets && !holds(projectRole(a, f), identity.RoleAdmin):
			whose = "an admin of the project"
		case slices.Contains(a.rule.HumanSets, field) && byNonHuman(a):
			whose = "a person"
		default:
			continue
		}
		return identity.Refuse(connect.CodePermissionDenied, refusal.FieldNotCallers, field+" is only for "+whose+" to send")
	}
	return nil
}

// roleTooLow refuses a caller whose role in the tenant is lower than a call asks.
func roleTooLow(least string) *identity.Refusal {
	return identity.Refuse(connect.CodePermissionDenied, refusal.CallerTenantRole,
		"this call takes at least the role "+least+" in the tenant")
}

// lacksDuty refuses an admin without the duty a call asks.
func lacksDuty(duty string) *identity.Refusal {
	return identity.Refuse(connect.CodePermissionDenied, refusal.CallerTenantDuty,
		"this call takes an owner of the tenant, or an admin with the duty "+duty)
}

// identityUnknown is the one answer for an identity that is not the caller's to manage and for one that nobody has, so
// that an id cannot be tried.
func identityUnknown() *identity.Refusal {
	return identity.Refuse(connect.CodePermissionDenied, refusal.NamedIdentityUnknown,
		"caller may not manage this non-human identity")
}
