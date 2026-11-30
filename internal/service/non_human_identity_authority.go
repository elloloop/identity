package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/pkg/audit"
)

// OperatorActorID is who a record names when the operator, by the admin
// secret, did what it records: the secret names nobody.
const OperatorActorID = "operator"

// NonHumanIdentityCaller is who acts on a non-human identity: a signed-in
// account of the request's project, the operator, or a console account that
// is a member of the project. Only the operator surface
// (ControlPlaneAdminService) makes an operator caller, after authorize has
// admitted its credential, and only the project console
// (ProjectConsoleService) makes a console caller, after it has admitted the
// account as a member; every other transport makes a human caller from the
// verified token, whatever account it names.
type NonHumanIdentityCaller struct {
	// UserID is the caller's account in the project; empty for the operator.
	UserID string
	// SignIn is what the caller's token says about its session: the human's,
	// or the platform admin's for an operator caller.
	SignIn    SessionSignIn
	IP        string
	UserAgent string

	operator *operatorPrincipal
	console  *consolePrincipal
}

// consolePrincipal is a console account acting on a project it is a member
// of. The account belongs to the developer project, not the project it acts
// on, so nothing about it can be read from the project's own store: what the
// console service learned from the developer project's store, once it had
// admitted the account, travels here.
type consolePrincipal struct {
	// accountID is the console account, the actor of the call's records.
	accountID string
	// projectRole is the account's role in the project it acts on
	// (ProjectRoleOwner or ProjectRoleAdmin), the rank it answers with.
	projectRole string
	// sessionLive reports that the console session the call came from was
	// read and is still held and unrevoked.
	sessionLive bool
	// secondFactor reports that the live session proved a second factor.
	secondFactor bool
	// reauthMaxAge is how recent a console sign-in must be for a change
	// (console.reauthentication_max_age_seconds). A key is enrolled within
	// the stricter of it and the project's enrollment window.
	reauthMaxAge time.Duration
	// standing reads again whether the account is still a member of the
	// project, for the write that must not outlive the membership.
	standing func() error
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

// consoleAccountCaller is the console account p names, admitted as a member
// of the project the call acts on, acting from the session signIn describes.
// It is not named consoleCaller: that is an account admitted to the console
// service, a different thing.
func consoleAccountCaller(p consolePrincipal, signIn SessionSignIn, ip, userAgent string) NonHumanIdentityCaller {
	return NonHumanIdentityCaller{SignIn: signIn, IP: ip, UserAgent: userAgent, console: &p}
}

// isOperator reports whether the operator makes the call.
func (c NonHumanIdentityCaller) isOperator() bool { return c.operator != nil }

// isConsole reports whether a console account makes the call.
func (c NonHumanIdentityCaller) isConsole() bool { return c.console != nil }

// isHuman reports whether an account of the request's project makes the
// call: the operator and a console account have none there.
func (c NonHumanIdentityCaller) isHuman() bool { return !c.isOperator() && !c.isConsole() }

// actorID is who the call's records name: the caller's account, the
// platform admin's or console account's, or OperatorActorID for the admin
// secret.
func (c NonHumanIdentityCaller) actorID() string {
	switch {
	case c.console != nil:
		return c.console.accountID
	case c.operator == nil:
		return c.UserID
	case c.operator.actor != "":
		return c.operator.actor
	}
	return OperatorActorID
}

// creationCallerID is the CallerID of the creations the caller makes, which
// keys their receipts: the caller's account id for a human, else the actor in
// the namespace of its kind (NonHumanIdentityCreation.WithoutAccount). account
// is the human's account, nil for a caller that has none.
func (c NonHumanIdentityCaller) creationCallerID(account *User) string {
	switch {
	case c.console != nil:
		return creationCallerConsole + c.console.accountID
	case c.operator != nil && c.operator.actor != "":
		return creationCallerOperator + c.operator.actor
	case c.operator != nil:
		return creationCallerOperator + creationCallerAdminSecret
	}
	return account.ID
}

// creationStanding is what a repository reads again, inside the write
// transaction, of a caller that has no account to read there: a console
// account's membership of the project. Nil for every other caller.
func (c NonHumanIdentityCaller) creationStanding() func() error {
	if c.console == nil {
		return nil
	}
	return c.console.standing
}

// sessionPastLife reports a session older than a refresh token lives. A
// session record carries no expiry and nothing revokes it when its refresh
// chain lapses, so a store read that finds it unrevoked does not say it is
// still held: the key enrollment, which a session's second factor approves for
// good, holds it to the life a session's grants are held to
// (NonHumanIdentityDelegationService.grantExpiry). A session whose start is
// unknown is not judged by it.
func (s *AuthService) sessionPastLife(session *SessionRecord) bool {
	return session.CreatedAtMs > 0 && s.nowMs() >= session.CreatedAtMs+s.cfg.RefreshExpiry().Milliseconds()
}

// EndConsoleCreations ends the replay of the creations a console account made
// in the request's project, when its membership of the project ends.
func (s *AuthService) EndConsoleCreations(ctx context.Context, accountID string) error {
	return s.repo(ctx).InvalidateCallerNonHumanIdentityCreations(ctx, creationCallerConsole+accountID)
}

// nonHumanIdentityAuthority is what a caller was admitted as.
type nonHumanIdentityAuthority struct {
	NonHumanIdentityCaller
	// account is the caller's account; nil for the operator and for a
	// console account, which has none in the project.
	account *User
	// admin reports a project admin, the operator, or a console member.
	admin bool
}

// errReachAboveCaller refuses a caller who would widen what an identity whose
// role is above their own may do.
var errReachAboveCaller = fmt.Errorf("%w: only a caller whose role is at least the identity's may widen what it can do", ErrPermissionDenied)

// mayExtendReach reports whether the caller may widen what identity can do:
// add a key, hand it on, reactivate it, widen its networks or raise its role.
// Nobody extends the reach of an identity whose role is above their own, in
// the project or in any tenant where it holds an admin role. Only the
// operator is exempt. A caller below the identity may still narrow it: revoke
// a key, end a session, suspend it.
//
// The rule judges what the identity holds, not what it may use at the moment:
// its stored project role, and every tenant role it holds whatever the status
// of the membership or of the tenant. The project's allow_admin_roles decides
// what an admin role lets the identity do (effectiveRole), never who may
// extend it: a key added while the setting is off outlives the setting being
// turned on, and a suspended membership comes back when it is restored, so
// both rank with the role they will hold again.
//
// A console member ranks in the project as its membership role does, but
// holds no account in the project and so is a member of none of its tenants:
// an identity that holds an admin role in a tenant is beyond its reach, as it
// is beyond a project admin who is no member of that tenant. Of the roles an
// identity holds in tenants, the caller must hold an active role at least as
// high in each.
//
// A tenant role counts against a caller only when it was granted by someone
// with authority over the identity (rolePlacedWithinReach): a tenant admin
// with no standing over the identity could otherwise take it out of the reach
// of its owner and of every project admin by raising its role there.
func (s *AuthService) mayExtendReach(ctx context.Context, a nonHumanIdentityAuthority, identity *User) (bool, error) {
	if a.isOperator() {
		return true, nil
	}
	if roleRank(a.projectRank(ctx)) < roleRank(identity.Role) {
		return false, nil
	}
	if s.tenantReach == nil {
		return true, nil
	}
	projectID := s.projectID(ctx)
	held, err := s.tenantReach.ListTenantRolesForUser(ctx, projectID, identity.ID)
	if err != nil {
		return false, fmt.Errorf("read the identity's tenant roles: %w", err)
	}
	for _, t := range held {
		if roleRank(t.Role) <= roleRank(RoleMember) {
			continue
		}
		counts, err := s.rolePlacedWithinReach(ctx, identity, t)
		if err != nil {
			return false, err
		}
		if !counts {
			continue
		}
		if a.account == nil {
			return false, nil
		}
		mine, err := s.tenantReach.GetActiveTenantForUser(ctx, projectID, t.TenantID, a.account.ID, emailDomain(a.account.Email))
		if err != nil {
			return false, fmt.Errorf("read the caller's tenant: %w", err)
		}
		if mine == nil || roleRank(mine.Role) < roleRank(t.Role) {
			return false, nil
		}
	}
	return true, nil
}

// rolePlacedWithinReach reports whether a tenant role of identity counts in
// the reach rule: it was granted by the operator, by the owner itself, or by
// an account that is a project admin when this is read, each of whom has
// authority over the identity. A role nobody is recorded as having granted
// (one that predates the record), or granted by an account with no such
// authority, holds back no caller: whoever placed it could otherwise lock the
// identity's owner and the project's admins out of it.
func (s *AuthService) rolePlacedWithinReach(ctx context.Context, identity *User, t *TenantRole) (bool, error) {
	switch t.RoleGrantedBy {
	case "":
		return false, nil
	case OperatorActorID, identity.OwnerUserID:
		return true, nil
	}
	granter, err := s.repo(ctx).GetUser(ctx, t.RoleGrantedBy)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("fetch who granted the identity's tenant role: %w", err)
	}
	return isActiveHuman(granter) && roleRank(granter.Role) >= roleRank(RoleAdmin), nil
}

// projectRank is the role the caller ranks with in the project: its account's
// effective role, or a console member's membership role.
func (a nonHumanIdentityAuthority) projectRank(ctx context.Context) string {
	if a.isConsole() {
		return a.console.projectRole
	}
	return effectiveRole(ctx, a.account)
}

// requireReach refuses, audited, a caller who may not widen identity's reach.
func (s *AuthService) requireReach(ctx context.Context, op nonHumanIdentityOperation, a nonHumanIdentityAuthority, identity *User) error {
	ok, err := s.mayExtendReach(ctx, a, identity)
	if err != nil {
		return err
	}
	if !ok {
		s.auditNonHumanIdentityAction(ctx, op, a.NonHumanIdentityCaller, identity.ID, false, map[string]any{"step": "reach_above_caller"})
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
// those below it. A guest ranks below a member; a name it does not know
// ranks as a member.
var roleRanks = map[string]int{roleGuest: -1, RoleMember: 0, RoleAdmin: 1, RoleOwner: 2}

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
	if u.IsNonHumanIdentity() && roleRank(u.Role) > roleRank(RoleMember) && !adminRolesAllowed(ctx) {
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
// answered as a human with no role.
func (s *AuthService) AccountKindAndRole(ctx context.Context, userID string) (kind, role string, err error) {
	u, err := s.repo(ctx).GetUser(ctx, userID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", "", fmt.Errorf("fetch caller: %w", err)
	}
	if u == nil {
		return UserKindHuman, "", nil
	}
	kind = UserKindHuman
	if u.IsNonHumanIdentity() {
		kind = UserKindNonHuman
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

// refuseNonHumanIdentity refuses, with ErrNonHumanIdentityCredential, a call a
// human makes on their own account when the token that makes it is a non-human
// identity's: one that would attach a sign-in method or an address to it,
// change who it is or answers for, or end it. A non-human identity holds an
// ordinary access token, so every such call asks; its owner, a project admin
// or the operator change it through the calls on non-human identities. An id
// that names no account passes, for the call's own check to refuse.
func refuseNonHumanIdentity(ctx context.Context, repo Repository, userID string) error {
	if userID == "" {
		return nil
	}
	u, err := repo.GetUser(ctx, userID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("fetch caller: %w", err)
	}
	if u.IsNonHumanIdentity() {
		return ErrNonHumanIdentityCredential
	}
	return nil
}

// errNonHumanIdentityRefused is the one refusal of a caller who may not act
// on an identity, whether the id names one, a human or nothing.
var errNonHumanIdentityRefused = fmt.Errorf("%w: %s", ErrPermissionDenied, nonHumanIdentityRefusalNotAllowed)

// admitNonHumanIdentityCaller admits the caller of an operation on
// non-human identities, and is where every one is refused while the
// feature is off. The operator, and a console account the console service
// admitted as a member of the project, are admitted as they are: neither has
// an account here to read. Anyone else must be an
// active permanent human of the project: a non-human identity has authority
// over none, and is refused as a stranger is.
func (s *AuthService) admitNonHumanIdentityCaller(ctx context.Context, op nonHumanIdentityOperation, c NonHumanIdentityCaller, targetID string) (nonHumanIdentityAuthority, error) {
	if !s.cfg.NonHumanIdentitiesEnabled {
		return nonHumanIdentityAuthority{}, ErrNonHumanIdentitiesDisabled
	}
	if !c.isHuman() {
		return nonHumanIdentityAuthority{NonHumanIdentityCaller: c, admin: true}, nil
	}
	if c.UserID == "" {
		return nonHumanIdentityAuthority{}, ErrUnauthenticated
	}
	account, err := s.repo(ctx).GetUser(ctx, c.UserID)
	if err != nil {
		return nonHumanIdentityAuthority{}, fmt.Errorf("fetch caller: %w", err)
	}
	if !isPermanentHuman(account) {
		s.auditNonHumanIdentityAction(ctx, op, c, targetID, false, map[string]any{"step": "caller_kind"})
		return nonHumanIdentityAuthority{}, errNonHumanIdentityRefused
	}
	if !isActiveStatus(account.Status) {
		s.auditNonHumanIdentityAction(ctx, op, c, targetID, false, map[string]any{"step": "caller_inactive"})
		return nonHumanIdentityAuthority{}, ErrAccountNotActive
	}
	// What a change does to a non-human identity outlasts the session, so a
	// session a recovery hold binds, or whose recovery email is gone, changes
	// nothing; it may still read.
	if !op.read {
		if err := s.refuseHeldSession(ctx, c.UserID, c.SignIn); err != nil {
			s.auditNonHumanIdentityAction(ctx, op, c, targetID, false, map[string]any{"step": "recovery_hold"})
			return nonHumanIdentityAuthority{}, err
		}
	}
	return nonHumanIdentityAuthority{NonHumanIdentityCaller: c, account: account, admin: strings.EqualFold(account.Role, RoleAdmin)}, nil
}

// authorizeNonHumanIdentity is the single chokepoint every operation on an
// existing non-human identity passes through. It admits the identity's
// owner, a project admin, the operator and a console member. Every other
// caller gets the identical refusal whether the id names an identity, a human
// or nothing, so the surface is no enumeration oracle; the operator and a
// console member, who may read every account of the project, are told
// ErrNotFound.
func (s *AuthService) authorizeNonHumanIdentity(ctx context.Context, op nonHumanIdentityOperation, c NonHumanIdentityCaller, identityID string) (nonHumanIdentityAuthority, *User, error) {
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
	if identity == nil || !identity.IsNonHumanIdentity() {
		if !authority.isHuman() {
			return nonHumanIdentityAuthority{}, nil, fmt.Errorf("%w: no non-human identity has that id", ErrNotFound)
		}
		s.auditNonHumanIdentityAction(ctx, op, c, identityID, false, map[string]any{"step": "not_permitted"})
		return nonHumanIdentityAuthority{}, nil, errNonHumanIdentityRefused
	}
	if !authority.admin && !authority.owns(identity) {
		s.auditNonHumanIdentityAction(ctx, op, c, identityID, false, map[string]any{"step": "not_permitted"})
		return nonHumanIdentityAuthority{}, nil, errNonHumanIdentityRefused
	}
	return authority, identity, nil
}
