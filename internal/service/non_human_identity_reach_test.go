package service

import "context"

// ownerReach stands for AuthService where MembershipService tests need the
// authority over an identity: it admits the operator, and an identity's
// owner; every other caller, and every id that does not name an identity, is
// refused alike. The real chokepoint and reach rule are tested against
// AuthService (non_human_identity_reach_authority_test.go).
type ownerReach struct {
	users     *fakeUserDirectory
	projectID string
	// asked lists the ids authority was asked over, with the kind of write.
	asked []string
}

func newOwnerReach(users *fakeUserDirectory, projectID string) *ownerReach {
	return &ownerReach{users: users, projectID: projectID}
}

func (r *ownerReach) authorize(ctx context.Context, kind string, c NonHumanIdentityCaller, identityID string) (*User, error) {
	r.asked = append(r.asked, kind+":"+identityID)
	identity, err := r.users.GetUserInProject(ctx, r.projectID, identityID)
	if err != nil || identity == nil || !identity.IsNonHumanIdentity() {
		return nil, errNonHumanIdentityRefused
	}
	if !c.isOperator() && identity.OwnerUserID != c.UserID {
		return nil, errNonHumanIdentityRefused
	}
	return identity, nil
}

func (r *ownerReach) AuthorizeTenantMemberAdd(ctx context.Context, c NonHumanIdentityCaller, identityID string) (*User, error) {
	return r.authorize(ctx, "add", c, identityID)
}

func (r *ownerReach) AuthorizeTenantRoleRaise(ctx context.Context, c NonHumanIdentityCaller, identityID string) (*User, error) {
	return r.authorize(ctx, "raise", c, identityID)
}
