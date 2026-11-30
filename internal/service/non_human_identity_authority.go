package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/elloloop/identity/pkg/audit"
)

// OperatorActorID is who a record names when the operator, by the admin
// secret, did what it records: the secret names nobody.
const OperatorActorID = "operator"

// NonHumanIdentityCaller is who acts on a non-human identity: a signed-in
// account of the request's project, or the operator. Only the operator
// surface (ControlPlaneAdminService) makes an operator caller, after
// authorize has admitted its credential; every other transport makes a
// human caller from the verified token, whatever account it names.
type NonHumanIdentityCaller struct {
	// UserID is the caller's account in the project; empty for the operator.
	UserID string
	// SignIn is what the caller's token says about its session: the human's,
	// or the platform admin's for an operator caller.
	SignIn    SessionSignIn
	IP        string
	UserAgent string

	operator *operatorPrincipal
}

// HumanCaller is the account userID acting from the session signIn
// describes.
func HumanCaller(userID string, signIn SessionSignIn, ip, userAgent string) NonHumanIdentityCaller {
	return NonHumanIdentityCaller{UserID: userID, SignIn: signIn, IP: ip, UserAgent: userAgent}
}

// operatorCaller is the operator op admitted, acting from the session
// signIn describes when op is a platform admin.
func operatorCaller(op operatorPrincipal, signIn SessionSignIn, ip, userAgent string) NonHumanIdentityCaller {
	return NonHumanIdentityCaller{SignIn: signIn, IP: ip, UserAgent: userAgent, operator: &op}
}

// isOperator reports whether the operator makes the call.
func (c NonHumanIdentityCaller) isOperator() bool { return c.operator != nil }

// actorID is who the call's records name: the caller's account, the
// platform admin's, or OperatorActorID for the admin secret.
func (c NonHumanIdentityCaller) actorID() string {
	switch {
	case c.operator == nil:
		return c.UserID
	case c.operator.actor != "":
		return c.operator.actor
	}
	return OperatorActorID
}

// nonHumanIdentityAuthority is what a caller was admitted as.
type nonHumanIdentityAuthority struct {
	NonHumanIdentityCaller
	// account is the caller's account; nil for the operator.
	account *User
	// admin reports a project admin, or the operator.
	admin bool
}

// errReachAboveCaller refuses a caller who would widen what an identity whose
// role is above their own may do.
var errReachAboveCaller = fmt.Errorf("%w: only a caller whose role is at least the identity's may widen what it can do", ErrPermissionDenied)

// mayExtendReach reports whether the caller may widen what identity can do:
// add a key, hand it on, reactivate it, widen its networks or raise its role.
// Nobody extends the reach of an identity whose effective role is above
// their own: the operator may; anyone else must hold, in the project and in
// every tenant where the identity holds an admin role, a role at least the
// identity's. A caller below it may still narrow it: revoke a key, end a
// session, suspend it.
func (s *AuthService) mayExtendReach(ctx context.Context, a nonHumanIdentityAuthority, identity *User) (bool, error) {
	if a.isOperator() {
		return true, nil
	}
	if roleRank(effectiveRole(ctx, a.account)) < roleRank(effectiveRole(ctx, identity)) {
		return false, nil
	}
	if !adminRolesAllowed(ctx) || s.tenantSelection == nil {
		return true, nil
	}
	projectID := s.projectID(ctx)
	tenants, err := s.tenantSelection.ListActiveTenantsForUser(ctx, projectID, identity.ID, "")
	if err != nil {
		return false, fmt.Errorf("read the identity's tenants: %w", err)
	}
	for _, t := range tenants {
		if roleRank(t.Role) <= roleRank(RoleMember) {
			continue
		}
		mine, err := s.tenantSelection.GetActiveTenantForUser(ctx, projectID, t.TenantID, a.account.ID, emailDomain(a.account.Email))
		if err != nil {
			return false, fmt.Errorf("read the caller's tenant: %w", err)
		}
		if mine == nil || roleRank(mine.Role) < roleRank(t.Role) {
			return false, nil
		}
	}
	return true, nil
}

// requireReach refuses, audited, a caller who may not widen identity's reach.
func (s *AuthService) requireReach(ctx context.Context, op agentOperation, a nonHumanIdentityAuthority, identity *User) error {
	ok, err := s.mayExtendReach(ctx, a, identity)
	if err != nil {
		return err
	}
	if !ok {
		s.auditAgentAction(ctx, op, a.NonHumanIdentityCaller, identity.ID, false, map[string]any{"step": "reach_above_caller"})
		return errReachAboveCaller
	}
	return nil
}

// governsManagedOwner reports whether caller is an active owner or admin of
// the tenant that manages ownerUserID's account. A suspended owner's
// identities keep running (ADR-0025, D9), so that tenant's governors are who
// may stop them without waiting on a project admin. An owner who does not
// exist, or whom no tenant manages, has no such governor.
func (s *AuthService) governsManagedOwner(ctx context.Context, caller *User, ownerUserID string) (bool, error) {
	if s.tenantSelection == nil {
		return false, nil
	}
	owner, err := s.repo(ctx).GetUser(ctx, ownerUserID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return false, fmt.Errorf("fetch owner: %w", err)
	}
	if owner == nil || owner.ManagedByTenantID == "" {
		return false, nil
	}
	held, err := s.tenantSelection.GetActiveTenantForUser(ctx, s.projectID(ctx), owner.ManagedByTenantID, caller.ID, emailDomain(caller.Email))
	if err != nil {
		return false, fmt.Errorf("read the caller's tenant: %w", err)
	}
	return held != nil && roleRank(held.Role) >= roleRank(RoleAdmin), nil
}

// owns reports whether the caller is identity's owner.
func (a nonHumanIdentityAuthority) owns(identity *User) bool {
	return a.account != nil && identity.OwnerUserID == a.account.ID
}

// roleRanks orders the roles a project or a tenant gives: a role outranks
// those below it.
var roleRanks = map[string]int{RoleMember: 0, RoleAdmin: 1, RoleOwner: 2}

func roleRank(role string) int { return roleRanks[strings.ToLower(role)] }

// adminRolesAllowed reports whether the request's project lets a non-human
// identity hold an admin role (non_human_identities.allow_admin_roles).
func adminRolesAllowed(ctx context.Context) bool {
	return nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).AllowAdminRoles
}

// effectiveRole is the role an account acts with: its stored role, except
// that a non-human identity acts as a member, whatever it holds, while its
// project does not allow it an admin role. The stored role is kept, and
// comes back when the setting does; nothing is written when it is switched
// off. Every check of what a role permits, and the role claim of a token,
// reads this.
func effectiveRole(ctx context.Context, u *User) string {
	if u.IsAgent() && roleRank(u.Role) > roleRank(RoleMember) && !adminRolesAllowed(ctx) {
		return RoleMember
	}
	return u.Role
}

// RecordRefusedNonHumanIdentityCall audits a non-human identity's token
// refused on a call it may not make (G11): the identity, the call and why,
// and nothing of the request.
func (s *AuthService) RecordRefusedNonHumanIdentityCall(ctx context.Context, identityID, procedure, ip, userAgent string) {
	s.audit.Log(ctx, audit.EventNonHumanIdentityCallRefused,
		audit.WithActor(identityID), audit.WithTarget(identityID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(false),
		audit.WithDetails(map[string]any{"procedure": procedure, "reason": "call_not_allowed"}))
}

// AccountKindAndRole is the kind and effective role of userID's account in
// the request's project, for a transport that judges a non-human identity's
// call from the account rather than from a token's claims (the native gRPC
// bridge, whose host verifies the token). An id that names no account is
// answered as a person with no role.
func (s *AuthService) AccountKindAndRole(ctx context.Context, userID string) (kind, role string, err error) {
	u, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", "", fmt.Errorf("fetch caller: %w", err)
	}
	if u == nil {
		return UserKindPerson, "", nil
	}
	kind = UserKindPerson
	if u.IsAgent() {
		kind = UserKindAgent
	}
	return kind, effectiveRole(ctx, u), nil
}

// DescribeUsers sets each account's EffectiveRole for a response: the role
// it acts with in the request's project.
func DescribeUsers(ctx context.Context, users ...*User) {
	for _, u := range users {
		if u != nil {
			u.EffectiveRole = effectiveRole(ctx, u)
		}
	}
}

// refuseNonHumanIdentity refuses, with ErrAgentCredential, a call a human
// makes on their own account when the token that makes it is a non-human
// identity's: one that would attach a sign-in method or an address to it,
// change who it is or answers for, or end it. A non-human identity holds an
// ordinary access token, so every such call asks; its owner, a project admin
// or the operator change it through the calls on non-human identities.
// An id that names no account passes, for the call's own check to refuse.
func refuseNonHumanIdentity(ctx context.Context, repo Repository, userID string) error {
	if userID == "" {
		return nil
	}
	u, err := repo.GetUser(ctx, userID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("fetch caller: %w", err)
	}
	if u.IsAgent() {
		return ErrAgentCredential
	}
	return nil
}

// errNonHumanIdentityRefused is the one refusal of a caller who may not act
// on an identity, whether the id names one, a human or nothing.
var errNonHumanIdentityRefused = fmt.Errorf("%w: %s", ErrPermissionDenied, agentRefusalNotAllowed)

// admitNonHumanIdentityCaller admits the caller of an operation on
// non-human identities, and is where every one is refused while the
// feature is off. The operator is admitted as it is. Anyone else must be an
// active permanent human of the project: a non-human identity has authority
// over none, and is refused as a stranger is.
func (s *AuthService) admitNonHumanIdentityCaller(ctx context.Context, op agentOperation, c NonHumanIdentityCaller, targetID string) (nonHumanIdentityAuthority, error) {
	if !s.cfg.AgentsEnabled {
		return nonHumanIdentityAuthority{}, ErrAgentsDisabled
	}
	if c.isOperator() {
		return nonHumanIdentityAuthority{NonHumanIdentityCaller: c, admin: true}, nil
	}
	if c.UserID == "" {
		return nonHumanIdentityAuthority{}, ErrUnauthenticated
	}
	account, err := s.repo(ctx).GetUser(ctx, c.UserID)
	if err != nil {
		return nonHumanIdentityAuthority{}, fmt.Errorf("fetch caller: %w", err)
	}
	if !isPermanentPerson(account) {
		s.auditAgentAction(ctx, op, c, targetID, false, map[string]any{"step": "caller_kind"})
		return nonHumanIdentityAuthority{}, errNonHumanIdentityRefused
	}
	if !isActiveStatus(account.Status) {
		s.auditAgentAction(ctx, op, c, targetID, false, map[string]any{"step": "caller_inactive"})
		return nonHumanIdentityAuthority{}, ErrAccountNotActive
	}
	// What a change does to a non-human identity outlasts the session, so a
	// session a recovery hold binds, or whose recovery email is gone, changes
	// nothing; it may still read.
	if !op.read {
		if err := s.refuseHeldSession(ctx, c.UserID, c.SignIn); err != nil {
			s.auditAgentAction(ctx, op, c, targetID, false, map[string]any{"step": "recovery_hold"})
			return nonHumanIdentityAuthority{}, err
		}
	}
	return nonHumanIdentityAuthority{NonHumanIdentityCaller: c, account: account, admin: strings.EqualFold(account.Role, RoleAdmin)}, nil
}

// authorizeNonHumanIdentity is the single chokepoint every operation on an
// existing non-human identity passes through. It admits the identity's
// owner, a project admin and the operator. Every other caller gets the
// identical refusal whether the id names an identity, a human or nothing,
// so the surface is no enumeration oracle; the operator, who may read every
// account, is told ErrNotFound.
func (s *AuthService) authorizeNonHumanIdentity(ctx context.Context, op agentOperation, c NonHumanIdentityCaller, identityID string) (nonHumanIdentityAuthority, *User, error) {
	identityID = strings.TrimSpace(identityID)
	authority, err := s.admitNonHumanIdentityCaller(ctx, op, c, identityID)
	if err != nil {
		return nonHumanIdentityAuthority{}, nil, err
	}
	if identityID == "" {
		return nonHumanIdentityAuthority{}, nil, fmt.Errorf("%w: non_human_identity_id is required", ErrInvalidArgument)
	}
	identity, err := s.repo(ctx).GetUser(ctx, identityID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nonHumanIdentityAuthority{}, nil, fmt.Errorf("fetch non-human identity: %w", err)
	}
	if identity == nil || !identity.IsAgent() {
		if authority.isOperator() {
			return nonHumanIdentityAuthority{}, nil, fmt.Errorf("%w: no non-human identity has that id", ErrNotFound)
		}
		s.auditAgentAction(ctx, op, c, identityID, false, map[string]any{"step": "not_permitted"})
		return nonHumanIdentityAuthority{}, nil, errNonHumanIdentityRefused
	}
	if !authority.admin && !authority.owns(identity) {
		s.auditAgentAction(ctx, op, c, identityID, false, map[string]any{"step": "not_permitted"})
		return nonHumanIdentityAuthority{}, nil, errNonHumanIdentityRefused
	}
	return authority, identity, nil
}
