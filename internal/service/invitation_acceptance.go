package service

import "context"

// InvitationAcceptance is one acceptance of an account invitation, for a
// store to apply as a single unit (Repository.AcceptInvitation): the inviter
// is checked, the invitee activated and the invitation marked accepted
// together, so a change to the inviter's authority cannot fall between the
// check and the grant.
type InvitationAcceptance struct {
	// Invitation is the invitation as read; only an unaccepted one is taken.
	Invitation *InvitationRecord
	// UserID is the invitee's account.
	UserID string
	// Activation is what to write on the invitee, in the fields UpdateUser
	// takes: its password and status.
	Activation map[string]any
	// AcceptedAtMs is when the invitation is marked accepted.
	AcceptedAtMs int64
	// Inviter says whether the invitation's inviter may still give it.
	Inviter InviterAuthority
}

// InviterAuthority is the service's rule for whether an invitation's inviter
// may still give the role it carries. A store reads the inviter and applies
// it under a lock it holds until the acceptance commits, so the rule lives
// here and the store only supplies a consistent read.
type InviterAuthority struct {
	// ActingRole is the role an account of the project acts with now, ""
	// when it acts with none (not active, or merged away).
	ActingRole func(inviter *User) string
	// MayInvite reports whether an inviter acting with role may give the
	// invitation's role.
	MayInvite func(role string) bool
}

// Admits reports whether the inviter may still give the invitation. inviter
// is the project's account of that id, nil when there is none; consoleRole
// is the role a console account holds in the project, "" when it holds none.
// It is read only when inviter is nil, and an inviter that is neither holds
// nothing.
func (a InviterAuthority) Admits(inviter *User, consoleRole string) bool {
	held := consoleRole
	if inviter != nil {
		held = a.ActingRole(inviter)
	}
	return a.MayInvite(held)
}

// inviterAuthority is the rule for inv, an invitation of the request's
// project. An invitation is the inviter's act, and it takes effect when it is
// accepted, so it never gives more than they hold then: one sent as an admin
// is refused once its sender is demoted, removed or deactivated. Any
// invitation needs its inviter to hold the authority to invite at all, an
// admin's, so a demoted admin's invitation lapses whatever role it carries.
func inviterAuthority(ctx context.Context, inv *InvitationRecord) InviterAuthority {
	return InviterAuthority{
		ActingRole: func(inviter *User) string {
			if !InviterAccountStands(inviter) {
				return ""
			}
			return effectiveRole(ctx, inviter)
		},
		MayInvite: func(role string) bool {
			return roleRank(role) >= roleRank(RoleAdmin) && roleRank(role) >= roleRank(inv.Role)
		},
	}
}

// InviterAccountStands reports whether an account may still act as an
// invitation's inviter: it can sign in (active, or pending deletion, which a
// sign-in cancels), is not anonymous and has not been merged away. A deactivated
// account loses every invitation it sent, whatever its memberships still say.
// The open-invitation query that admits a sign-up holds an inviter to the same
// standing in SQL (the postgres store's inviterStanding), and a test pins the
// two together.
func InviterAccountStands(inviter *User) bool {
	return statusCanSignIn(inviter.Status) && !inviter.IsAnonymous && inviter.MergedIntoUserID == ""
}

// TenantInviterRule is the service's rule for whether the inviter of a tenant
// invitation may still give it, applied by a store while it holds the
// inviter's account and membership: nonHuman says the inviter is a non-human
// identity, and held is the role of its active membership of the tenant. The
// store has already checked the account's standing (InviterAccountStands).
type TenantInviterRule func(nonHuman bool, held string) bool

// tenantInviterRule is the rule for inv, a tenant invitation of the request's
// project. Like a project invitation it never gives more than its inviter acts
// with when it is accepted, and its inviter must act as an admin at least. A
// non-human identity acts as a member while the project does not allow it an
// admin role, as effectiveRole has it, and gives only the member role whatever
// it holds (tenantAdminCheck.refuseNonHumanAuthority).
func tenantInviterRule(ctx context.Context, inv *TenantInvitation) TenantInviterRule {
	return func(nonHuman bool, held string) bool {
		acting := held
		if nonHuman {
			if roleRank(inv.Role) > roleRank(RoleMember) {
				return false
			}
			if roleRank(held) > roleRank(RoleMember) && !adminRolesAllowed(ctx) {
				acting = RoleMember
			}
		}
		return roleRank(acting) >= roleRank(RoleAdmin) && roleRank(acting) >= roleRank(inv.Role)
	}
}
