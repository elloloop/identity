package service

import (
	"context"
	"fmt"
	"strings"
)

// The operator's surface over a project's non-human identities. Each Admin*
// call names its project, is admitted by authorize (the admin secret, or a
// platform admin's token), and then runs the very method the project's own
// owners and admins call, through the same chokepoint, as an operator
// caller: one implementation and one audit trail, with the platform admin,
// or "operator" for the secret, as each record's actor. An identity a call
// answers with is described in the project the call names, never the one the
// request resolved to, so its effective role is the one it acts with there.

// nonHumanIdentityOperator is what the operator surface needs to reach a
// project's non-human identities.
type nonHumanIdentityOperator struct {
	auth        *AuthService
	memberships *MembershipService
	scopes      ProjectScopeReader
}

// WithNonHumanIdentities wires the services the operator's calls on a
// project's non-human identities run, and the reader that scopes each call
// to the project it names, and returns the service for chaining. Without
// them those calls are ErrUnimplemented.
func (s *ControlPlaneAdminService) WithNonHumanIdentities(auth *AuthService, memberships *MembershipService, scopes ProjectScopeReader) *ControlPlaneAdminService {
	s.nonHumanIdentities = nonHumanIdentityOperator{auth: auth, memberships: memberships, scopes: scopes}
	return s
}

// OperatorCall is what one operator call on a project presents: its
// credentials, the project it names, and the client's address and non-human
// identity for the records it writes.
type OperatorCall struct {
	Credentials OperatorCredentials
	ProjectID   string
	IP          string
	UserAgent   string
}

// operatorNonHumanIdentityCall admits an operator call on a project's
// non-human identities and returns the context scoped to that project, with
// the caller the project's methods are run as.
func (s *ControlPlaneAdminService) operatorNonHumanIdentityCall(ctx context.Context, call OperatorCall, access operatorAccess) (context.Context, NonHumanIdentityCaller, error) {
	op, err := s.authorize(ctx, call.Credentials, access)
	if err != nil {
		return nil, NonHumanIdentityCaller{}, err
	}
	if s.nonHumanIdentities.auth == nil || s.nonHumanIdentities.scopes == nil {
		return nil, NonHumanIdentityCaller{}, ErrUnimplemented
	}
	projectID := strings.TrimSpace(call.ProjectID)
	if projectID == "" {
		return nil, NonHumanIdentityCaller{}, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	resolved, err := s.nonHumanIdentities.scopes.ResolveByID(ctx, projectID)
	if err != nil {
		return nil, NonHumanIdentityCaller{}, err
	}
	if resolved == nil {
		return nil, NonHumanIdentityCaller{}, fmt.Errorf("%w: project", ErrNotFound)
	}
	ctx = op.bind(WithProjectScope(ctx, resolved.Scope()))
	return ctx, operatorCaller(op, call.Credentials.Staff.SignIn, call.IP, call.UserAgent), nil
}

// AdminCreateNonHumanIdentity creates a non-human identity in the call's
// project owned by ownerUserID, an active human of it
// (CreateNonHumanIdentity).
func (s *ControlPlaneAdminService) AdminCreateNonHumanIdentity(ctx context.Context, call OperatorCall, name, avatarURL, ownerUserID, clientRequestID string) (*User, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, err
	}
	return describedIn(ctx)(s.nonHumanIdentities.auth.CreateNonHumanIdentity(ctx, c, name, avatarURL, ownerUserID, clientRequestID))
}

// AdminListNonHumanIdentities lists the non-human identities ownerUserID
// owns in the call's project (ListNonHumanIdentities).
func (s *ControlPlaneAdminService) AdminListNonHumanIdentities(ctx context.Context, call OperatorCall, ownerUserID string) ([]*User, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorRead)
	if err != nil {
		return nil, err
	}
	identities, err := s.nonHumanIdentities.auth.ListNonHumanIdentities(ctx, c, ownerUserID)
	if err != nil {
		return nil, err
	}
	if err := s.nonHumanIdentities.auth.withNonHumanIdentityState(ctx, identities...); err != nil {
		return nil, err
	}
	DescribeUsers(ctx, identities...)
	return identities, nil
}

// AdminGetNonHumanIdentity returns one non-human identity of the call's
// project, with its state.
func (s *ControlPlaneAdminService) AdminGetNonHumanIdentity(ctx context.Context, call OperatorCall, identityID string) (*User, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorRead)
	if err != nil {
		return nil, err
	}
	identity, err := s.nonHumanIdentities.auth.GetNonHumanIdentity(ctx, c, identityID)
	if err != nil {
		return nil, err
	}
	if err := s.nonHumanIdentities.auth.withNonHumanIdentityState(ctx, identity); err != nil {
		return nil, err
	}
	DescribeUsers(ctx, identity)
	return identity, nil
}

// AdminUpdateNonHumanIdentity replaces an identity's name and avatar.
func (s *ControlPlaneAdminService) AdminUpdateNonHumanIdentity(ctx context.Context, call OperatorCall, identityID, name, avatarURL string) (*User, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, err
	}
	return describedIn(ctx)(s.nonHumanIdentities.auth.UpdateNonHumanIdentity(ctx, c, identityID, name, avatarURL))
}

// AdminDeactivateNonHumanIdentity suspends one identity and ends its
// sessions.
func (s *ControlPlaneAdminService) AdminDeactivateNonHumanIdentity(ctx context.Context, call OperatorCall, identityID, reason string) error {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return err
	}
	return s.nonHumanIdentities.auth.DeactivateNonHumanIdentity(ctx, c, identityID, reason)
}

// AdminReactivateNonHumanIdentity returns a suspended identity to active.
func (s *ControlPlaneAdminService) AdminReactivateNonHumanIdentity(ctx context.Context, call OperatorCall, identityID string) error {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return err
	}
	return s.nonHumanIdentities.auth.ReactivateNonHumanIdentity(ctx, c, identityID)
}

// AdminDeleteNonHumanIdentity erases an identity.
func (s *ControlPlaneAdminService) AdminDeleteNonHumanIdentity(ctx context.Context, call OperatorCall, identityID string) error {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return err
	}
	return s.nonHumanIdentities.auth.DeleteNonHumanIdentity(ctx, c, identityID)
}

// AdminTransferNonHumanIdentity offers an identity to newOwnerUserID, or
// gives an orphan to them at once (TransferNonHumanIdentity).
func (s *ControlPlaneAdminService) AdminTransferNonHumanIdentity(ctx context.Context, call OperatorCall, identityID, newOwnerUserID string) (*User, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, err
	}
	return describedIn(ctx)(s.nonHumanIdentities.auth.TransferNonHumanIdentity(ctx, c, identityID, newOwnerUserID))
}

// AdminAddNonHumanIdentityKey enrolls a key for an identity
// (AddNonHumanIdentityKey). A platform admin's sign-in must also be within
// the project's enrollment_reauth_max_age_seconds.
func (s *ControlPlaneAdminService) AdminAddNonHumanIdentityKey(ctx context.Context, call OperatorCall, req NonHumanIdentityKeyRequest) (*NonHumanIdentityKey, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, err
	}
	return s.nonHumanIdentities.auth.AddNonHumanIdentityKey(ctx, c, req)
}

// AdminListNonHumanIdentityKeys lists an identity's keys.
func (s *ControlPlaneAdminService) AdminListNonHumanIdentityKeys(ctx context.Context, call OperatorCall, identityID string) ([]*NonHumanIdentityKey, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorRead)
	if err != nil {
		return nil, err
	}
	return s.nonHumanIdentities.auth.ListNonHumanIdentityKeys(ctx, c, identityID)
}

// AdminRevokeNonHumanIdentityKey revokes one of an identity's keys.
func (s *ControlPlaneAdminService) AdminRevokeNonHumanIdentityKey(ctx context.Context, call OperatorCall, identityID, keyID, reason string) (*NonHumanIdentityKey, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, err
	}
	return s.nonHumanIdentities.auth.RevokeNonHumanIdentityKey(ctx, c, identityID, keyID, reason)
}

// AdminListNonHumanIdentitySessions lists an identity's live sessions.
func (s *ControlPlaneAdminService) AdminListNonHumanIdentitySessions(ctx context.Context, call OperatorCall, identityID string) ([]*NonHumanIdentitySession, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorRead)
	if err != nil {
		return nil, err
	}
	return s.nonHumanIdentities.auth.ListNonHumanIdentitySessions(ctx, c, identityID)
}

// AdminRevokeNonHumanIdentitySessions ends one or all of an identity's
// sessions.
func (s *ControlPlaneAdminService) AdminRevokeNonHumanIdentitySessions(ctx context.Context, call OperatorCall, identityID, sid string) (int, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return 0, err
	}
	return s.nonHumanIdentities.auth.RevokeNonHumanIdentitySessions(ctx, c, identityID, sid)
}

// AdminSetNonHumanIdentityRole sets an identity's project role.
func (s *ControlPlaneAdminService) AdminSetNonHumanIdentityRole(ctx context.Context, call OperatorCall, identityID, role string) (*User, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, err
	}
	return describedIn(ctx)(s.nonHumanIdentities.auth.SetNonHumanIdentityRole(ctx, c, identityID, role))
}

// AdminSetNonHumanIdentityAllowedNetworks confines the networks an identity
// may call from.
func (s *ControlPlaneAdminService) AdminSetNonHumanIdentityAllowedNetworks(ctx context.Context, call OperatorCall, identityID string, networks []string) (*User, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, err
	}
	return describedIn(ctx)(s.nonHumanIdentities.auth.SetNonHumanIdentityAllowedNetworks(ctx, c, identityID, networks))
}

// NonHumanIdentitySuspension is the scope of a kill switch: the whole
// project, one owner's identities, or one tenant's memberships of them.
// Exactly one is set.
type NonHumanIdentitySuspension struct {
	Project     bool
	OwnerUserID string
	TenantID    string
	Reason      string
}

// valid reports whether exactly one scope is set.
func (s NonHumanIdentitySuspension) valid() bool {
	set := 0
	for _, on := range []bool{s.Project, strings.TrimSpace(s.OwnerUserID) != "", strings.TrimSpace(s.TenantID) != ""} {
		if on {
			set++
		}
	}
	return set == 1
}

// SuspendNonHumanIdentitiesIn runs the kill switch scope names, for c: the
// project's or an owner's (AuthService.SuspendNonHumanIdentities), or a
// tenant's (MembershipService.SuspendNonHumanIdentityMemberships).
func SuspendNonHumanIdentitiesIn(ctx context.Context, auth *AuthService, memberships *MembershipService, c NonHumanIdentityCaller, scope NonHumanIdentitySuspension) ([]string, error) {
	if !scope.valid() {
		return nil, fmt.Errorf("%w: name exactly one of project, owner_user_id and tenant_id", ErrInvalidArgument)
	}
	if strings.TrimSpace(scope.TenantID) != "" {
		if memberships == nil {
			return nil, ErrUnimplemented
		}
		return memberships.SuspendNonHumanIdentityMemberships(ctx, c, scope.TenantID, scope.Reason)
	}
	return auth.SuspendNonHumanIdentities(ctx, c, scope.OwnerUserID, scope.Reason)
}

// AdminSuspendNonHumanIdentities runs a kill switch in the call's project.
func (s *ControlPlaneAdminService) AdminSuspendNonHumanIdentities(ctx context.Context, call OperatorCall, scope NonHumanIdentitySuspension) ([]string, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, err
	}
	return SuspendNonHumanIdentitiesIn(ctx, s.nonHumanIdentities.auth, s.nonHumanIdentities.memberships, c, scope)
}

// AdminAddNonHumanIdentityTenantMember adds an identity to a tenant of the
// call's project by its id.
func (s *ControlPlaneAdminService) AdminAddNonHumanIdentityTenantMember(ctx context.Context, call OperatorCall, tenantID, identityID string) (*TenantMembership, error) {
	ctx, c, err := s.operatorNonHumanIdentityCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, err
	}
	if s.nonHumanIdentities.memberships == nil {
		return nil, ErrUnimplemented
	}
	return s.nonHumanIdentities.memberships.AddNonHumanIdentityTenantMember(ctx, c, tenantID, identityID)
}
