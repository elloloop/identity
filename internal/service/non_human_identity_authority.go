package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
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
	// sessionLive reports that the console session the call came from was
	// read and is still held and unrevoked.
	sessionLive bool
	// secondFactor reports that the live session proved a second factor.
	secondFactor bool
	// reauthMaxAge is how recent a console sign-in must be for a change
	// (console.reauthentication_max_age_seconds). A key is enrolled within
	// the stricter of it and the project's enrollment window.
	reauthMaxAge time.Duration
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
// keys their receipts: the caller's account id for a person, else the actor
// in the namespace of its kind (AgentCreation.WithoutAccount). account is
// the person's account, nil for a caller that has none.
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

// nonHumanIdentityAuthority is what a caller was admitted as.
type nonHumanIdentityAuthority struct {
	NonHumanIdentityCaller
	// account is the caller's account; nil for the operator and for a
	// console account, which has none in the project.
	account *User
	// admin reports a project admin, the operator, or a console member.
	admin bool
}

// owns reports whether the caller is identity's owner.
func (a nonHumanIdentityAuthority) owns(identity *User) bool {
	return a.account != nil && identity.OwnerUserID == a.account.ID
}

// errNonHumanIdentityRefused is the one refusal of a caller who may not act
// on an identity, whether the id names one, a human or nothing.
var errNonHumanIdentityRefused = fmt.Errorf("%w: %s", ErrPermissionDenied, agentRefusalNotAllowed)

// admitNonHumanIdentityCaller admits the caller of an operation on
// non-human identities, and is where every one is refused while the
// feature is off. The operator, and a console account the console service
// admitted as a member of the project, are admitted as they are: neither has
// an account here to read. Anyone else must be an
// active permanent human of the project: a non-human identity has authority
// over none, and is refused as a stranger is.
func (s *AuthService) admitNonHumanIdentityCaller(ctx context.Context, op agentOperation, c NonHumanIdentityCaller, targetID string) (nonHumanIdentityAuthority, error) {
	if !s.cfg.AgentsEnabled {
		return nonHumanIdentityAuthority{}, ErrAgentsDisabled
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
// owner, a project admin, the operator and a console member. Every other
// caller gets the identical refusal whether the id names an identity, a human
// or nothing, so the surface is no enumeration oracle; the operator and a
// console member, who may read every account of the project, are told
// ErrNotFound.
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
		if !authority.isHuman() {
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
