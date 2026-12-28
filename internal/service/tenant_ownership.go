package service

// tenantOwnerFitness is whether an account may own a tenant and, when it may
// not, which part of the rule it fails, so each caller maps that to its own
// refusal.
type tenantOwnerFitness int

const (
	// fitToOwnTenant is an active human with a verified email.
	fitToOwnTenant tenantOwnerFitness = iota
	// notAnActiveHuman is a missing account, or one that is not an active,
	// permanent human (isActiveHuman).
	notAnActiveHuman
	// ownerEmailUnverified is an active human whose email nobody has proven.
	ownerEmailUnverified
)

// judgeTenantOwner applies the one rule for who may own a tenant, or be made
// its admin: an active, permanent human (an anonymous account is swept by
// retention, a non-human identity cannot hold what it would own, a merged
// account is gone) whose email is verified, since an owner or admin sends the
// tenant's invitations.
func judgeTenantOwner(u *User) tenantOwnerFitness {
	switch {
	case !isActiveHuman(u):
		return notAnActiveHuman
	case !u.EmailVerified:
		return ownerEmailUnverified
	default:
		return fitToOwnTenant
	}
}
