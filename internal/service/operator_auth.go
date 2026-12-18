package service

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/pkg/audit"
)

// OperatorKindPlatformAdmin names an operator call authorized by a platform
// admin's access token (ADR-0023), beside OperatorKindAdminSecret and
// OperatorKindTenantOperator.
const OperatorKindPlatformAdmin = "platform_admin"

// StaffCaller is the identity of a request's verified access token, as the
// auth middleware established it: the account and what the token says about
// its session. It is never anything the client asserted, since the middleware
// deletes every identity header a request arrives with.
type StaffCaller struct {
	UserID string
	SignIn SessionSignIn
}

// operatorAccess is whether an operator call changes anything. A platform
// admin's change needs a recent sign-in; a read does not.
type operatorAccess int

const (
	operatorRead operatorAccess = iota
	operatorWrite
)

// Reasons a platform admin's token is refused, recorded on the refusal's
// audit event and never told to the caller.
const (
	staffRefusedNotStaffProject = "not_staff_project"
	staffRefusedRecoverySession = "recovery_session"
	staffRefusedNoSignIn        = "no_sign_in"
	staffRefusedNoSession       = "no_session"
	staffRefusedNotEligible     = "account_not_eligible"
	staffRefusedSessionEnded    = "session_ended"
	staffRefusedNoSecondFactor  = "no_second_factor"
	staffRefusedNoGrant         = "no_grant"
	staffRefusedStaleSignIn     = "stale_sign_in"
)

// errPlatformAdminRefused is every refusal of a platform admin's token: the
// caller learns nothing about which check it failed.
var errPlatformAdminRefused = fmt.Errorf("%w: this account cannot act as the operator", ErrPermissionDenied)

// ErrOperatorSignInTooOld is returned when a platform admin's change is
// refused because their sign-in is older than
// GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS: they sign in again and retry. Mapped
// to CodeFailedPrecondition. It is told only to an account that passed
// every other check.
var ErrOperatorSignInTooOld = errors.New("reauthentication_required: sign in again to make this change")

// StaffAccess is what the operator RPCs need to admit a platform admin's
// token. A zero ProjectID leaves them admitting the admin secret (and
// tenant_operator credentials) only.
type StaffAccess struct {
	// ProjectID is the staff project (GATEWAY_STAFF_PROJECT_ID).
	ProjectID string
	// ReauthMaxAge is how recent a platform admin's sign-in must be for a
	// change (GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS).
	ReauthMaxAge time.Duration
	// Accounts is the boot repository; the staff project's accounts and
	// sessions are read through Accounts.WithProject(ProjectID).
	Accounts Repository
	// Config is the server configuration the staff project's access policy
	// is evaluated against when a change to it is checked for lockout.
	Config *config.Config
}

// WithStaff lets the operator RPCs admit platform admins of access.ProjectID.
func (s *ControlPlaneAdminService) WithStaff(access StaffAccess) *ControlPlaneAdminService {
	s.staff = access
	return s
}

// staffEnabled reports whether platform admins are admitted at all.
func (s *ControlPlaneAdminService) staffEnabled() bool {
	return s.staff.ProjectID != "" && s.admins != nil && s.staff.Accounts != nil
}

// operatorPrincipal is who an authorized operator call acts for.
type operatorPrincipal struct {
	// kind is what authorized the call, an OperatorKind.
	kind string
	// actor is the audit actor of the call's records: a platform admin's
	// user id, a tenant_operator credential's (credentialActor), or empty
	// for the admin secret, which names nobody.
	actor string
	// staff is the platform admin's account, nil for any other kind.
	staff *User
}

// isCredential reports whether a tenant_operator credential, not the admin
// secret or a platform admin, authorized the call.
func (op operatorPrincipal) isCredential() bool {
	return op.kind == OperatorKindTenantOperator
}

// isPlatformAdmin reports whether a platform admin's token authorized the
// call.
func (op operatorPrincipal) isPlatformAdmin() bool {
	return op.kind == OperatorKindPlatformAdmin
}

// bind returns ctx carrying the principal as the audit actor of every event
// the call records without naming one.
func (op operatorPrincipal) bind(ctx context.Context) context.Context {
	if op.actor == "" {
		return ctx
	}
	return audit.ContextWithActor(ctx, op.actor)
}

// authorize admits an operator call. The admin secret, when presented, is
// all that is checked. Otherwise a platform admin's verified token is
// checked by authorizeStaff. With neither the admin secret nor platform admins
// configured, the operator surface is off and every call is ErrUnimplemented.
func (s *ControlPlaneAdminService) authorize(ctx context.Context, caller OperatorCredentials, access operatorAccess) (operatorPrincipal, error) {
	if s.secret == "" && !s.staffEnabled() {
		return operatorPrincipal{}, ErrUnimplemented
	}
	switch {
	case caller.AdminSecret != "":
		if s.secret == "" || subtle.ConstantTimeCompare([]byte(caller.AdminSecret), []byte(s.secret)) != 1 {
			return operatorPrincipal{}, ErrPermissionDenied
		}
		observability.SetVerifiedCaller(ctx, "admin", "service:admin")
		return operatorPrincipal{kind: OperatorKindAdminSecret}, nil
	case caller.Staff.UserID != "" && s.staffEnabled():
		principal, err := s.authorizeStaff(ctx, caller.Staff, access)
		if err == nil {
			observability.SetVerifiedCaller(ctx, OperatorKindPlatformAdmin, "user:"+caller.Staff.UserID)
		}
		return principal, err
	default:
		return operatorPrincipal{}, ErrPermissionDenied
	}
}

// authorizeStaff admits a platform admin. Every check reads the store, so a
// revoked grant, an ended session or a deactivated account refuses the very
// next call, whatever the token still says:
//
//   - the request resolved to the staff project, so the token is one of its
//     accounts' (the project guard holds the token to the request's project);
//   - the session was not opened by a recovery email, nor is it one nobody
//     vouched for, and a sign-in opened it (auth_time is set);
//   - the account is an active human with a verified email, not one a
//     tenant manages;
//   - the session exists, is not revoked, is the account's, and was opened
//     with a second factor;
//   - the account holds a platform-admin grant in the staff project;
//   - for a change, the sign-in is no older than ReauthMaxAge.
//
// A refusal of a staff-project account is audited under the staff project,
// with its reason; a token of any other project records nothing, since it was
// never a candidate.
func (s *ControlPlaneAdminService) authorizeStaff(ctx context.Context, caller StaffCaller, access operatorAccess) (operatorPrincipal, error) {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil || scope.ProjectID != s.staff.ProjectID {
		return operatorPrincipal{}, errPlatformAdminRefused
	}
	refuse := func(reason string) (operatorPrincipal, error) {
		s.audit.Log(ctx, audit.EventPlatformAdminRefused,
			audit.WithActor(caller.UserID), audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"reason": reason}))
		return operatorPrincipal{}, errPlatformAdminRefused
	}
	switch {
	case caller.SignIn.mayBeRecoverySession():
		return refuse(staffRefusedRecoverySession)
	case caller.SignIn.AuthTimeSec <= 0:
		return refuse(staffRefusedNoSignIn)
	case caller.SignIn.SessionID == "":
		return refuse(staffRefusedNoSession)
	}

	repo := s.staff.Accounts.WithProject(s.staff.ProjectID)
	user, err := repo.GetUser(ctx, caller.UserID)
	if err != nil {
		return operatorPrincipal{}, fmt.Errorf("%w: reading the platform admin: %s", ErrServiceUnavailable, err.Error())
	}
	if !isActiveHuman(user) || !user.EmailVerified || user.ManagedByTenantID != "" {
		return refuse(staffRefusedNotEligible)
	}
	session, err := repo.GetSessionBySid(ctx, caller.SignIn.SessionID)
	if err != nil {
		return operatorPrincipal{}, fmt.Errorf("%w: reading the platform admin's session: %s", ErrServiceUnavailable, err.Error())
	}
	if session == nil || session.RevokedAtMs != 0 || session.UserID != caller.UserID {
		return refuse(staffRefusedSessionEnded)
	}
	if !session.SecondFactor {
		return refuse(staffRefusedNoSecondFactor)
	}
	held, err := s.admins.IsPlatformAdmin(ctx, s.staff.ProjectID, caller.UserID)
	if err != nil {
		return operatorPrincipal{}, fmt.Errorf("%w: reading the platform-admin grant: %s", ErrServiceUnavailable, err.Error())
	}
	if !held {
		return refuse(staffRefusedNoGrant)
	}
	if access == operatorWrite {
		signedIn := time.Unix(caller.SignIn.AuthTimeSec, 0)
		if time.UnixMilli(s.nowFunc()).Sub(signedIn) > s.staff.ReauthMaxAge {
			s.audit.Log(ctx, audit.EventPlatformAdminRefused,
				audit.WithActor(caller.UserID), audit.WithSuccess(false),
				audit.WithDetails(map[string]any{"reason": staffRefusedStaleSignIn}))
			return operatorPrincipal{}, ErrOperatorSignInTooOld
		}
	}
	return operatorPrincipal{kind: OperatorKindPlatformAdmin, actor: caller.UserID, staff: user}, nil
}
