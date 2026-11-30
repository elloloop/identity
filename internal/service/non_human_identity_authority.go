package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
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

// owns reports whether the caller is identity's owner.
func (a nonHumanIdentityAuthority) owns(identity *User) bool {
	return a.account != nil && identity.OwnerUserID == a.account.ID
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
