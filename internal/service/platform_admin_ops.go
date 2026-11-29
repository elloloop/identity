package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/elloloop/identity/pkg/audit"
)

// ErrStaffLockout is returned when a platform admin's change to the staff
// project would end their own sign-in to it: an access policy that no longer
// admits them, or allowed sign-in methods that exclude every method their
// account has. The admin secret is not guarded, so it can still make the
// change, and repair one. Mapped to CodeFailedPrecondition.
var ErrStaffLockout = errors.New("this change would end your own sign-in to the staff project; only the admin secret can make it")

// PlatformAdminView is a platform admin as AdminListPlatformAdmins shows it.
type PlatformAdminView struct {
	UserID string
	// Email is the account's address, empty when the account can no longer
	// be read.
	Email string
	// GrantedBy is the user id of the platform admin who granted it, empty
	// for the admin secret.
	GrantedBy   string
	GrantedAtMs int64
}

// staffScope returns ctx bound to the staff project, so a record about a
// platform admin lands in the staff project's audit log whatever project the
// request resolved to.
func (s *ControlPlaneAdminService) staffScope(ctx context.Context) context.Context {
	return WithProjectScope(ctx, &ProjectScope{ProjectID: s.staff.ProjectID})
}

// requireGrantable returns userID's account in the staff project when it may
// hold a grant: an active person with a verified email, not one a tenant
// manages.
func (s *ControlPlaneAdminService) requireGrantable(ctx context.Context, userID string) (*User, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: missing user_id", ErrInvalidArgument)
	}
	user, err := s.staff.Accounts.WithProject(s.staff.ProjectID).GetUser(s.staffScope(ctx), userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, fmt.Errorf("%w: no account %q in the staff project", ErrNotFound, userID)
	}
	if !isActivePerson(user) || !user.EmailVerified || user.ManagedByTenantID != "" {
		return nil, fmt.Errorf("%w: only an active person with a verified email may be a platform admin", ErrInvalidArgument)
	}
	return user, nil
}

// AdminGrantPlatformAdmin makes userID, an account of the staff project, a
// platform admin. Granting an account that already holds a grant changes
// nothing and reports granted=false.
func (s *ControlPlaneAdminService) AdminGrantPlatformAdmin(ctx context.Context, caller OperatorCredentials, userID string) (bool, error) {
	op, err := s.authorize(ctx, caller, operatorWrite)
	if err != nil {
		return false, err
	}
	ctx = op.bind(ctx)
	if !s.staffEnabled() {
		return false, ErrStaffProjectNotConfigured
	}
	user, err := s.requireGrantable(ctx, userID)
	if err != nil {
		return false, err
	}
	granted, err := s.admins.GrantPlatformAdmin(ctx, PlatformAdminGrant{
		ProjectID:   s.staff.ProjectID,
		UserID:      user.ID,
		GrantedBy:   op.actor,
		CreatedAtMs: s.nowFunc(),
	}, false)
	if err != nil {
		return false, err
	}
	if granted {
		s.audit.Log(s.staffScope(ctx), audit.EventPlatformAdminGranted,
			audit.WithTarget(user.ID), audit.WithSuccess(true),
			audit.WithDetails(map[string]any{"operator_kind": op.kind}))
	}
	return granted, nil
}

// AdminRevokePlatformAdmin removes userID's grant. A platform admin may not
// revoke the last one (ErrLastPlatformAdmin); the admin secret may. The grant
// is read live on every call, so the account's next operator call is refused.
func (s *ControlPlaneAdminService) AdminRevokePlatformAdmin(ctx context.Context, caller OperatorCredentials, userID string) (bool, error) {
	op, err := s.authorize(ctx, caller, operatorWrite)
	if err != nil {
		return false, err
	}
	ctx = op.bind(ctx)
	if !s.staffEnabled() {
		return false, ErrStaffProjectNotConfigured
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return false, fmt.Errorf("%w: missing user_id", ErrInvalidArgument)
	}
	allowLast := op.kind == OperatorKindAdminSecret
	revoked, err := s.admins.RevokePlatformAdmin(ctx, s.staff.ProjectID, userID, allowLast)
	if err != nil {
		return false, err
	}
	if revoked {
		s.audit.Log(s.staffScope(ctx), audit.EventPlatformAdminRevoked,
			audit.WithTarget(userID), audit.WithSuccess(true),
			audit.WithDetails(map[string]any{"operator_kind": op.kind}))
	}
	return revoked, nil
}

// AdminListPlatformAdmins lists the staff project's platform admins, oldest
// grant first.
func (s *ControlPlaneAdminService) AdminListPlatformAdmins(ctx context.Context, caller OperatorCredentials) ([]*PlatformAdminView, error) {
	op, err := s.authorize(ctx, caller, operatorRead)
	if err != nil {
		return nil, err
	}
	ctx = op.bind(ctx)
	if !s.staffEnabled() {
		return nil, ErrStaffProjectNotConfigured
	}
	grants, err := s.admins.ListPlatformAdmins(ctx, s.staff.ProjectID)
	if err != nil {
		return nil, err
	}
	accounts := s.staff.Accounts.WithProject(s.staff.ProjectID)
	out := make([]*PlatformAdminView, 0, len(grants))
	for _, g := range grants {
		view := &PlatformAdminView{UserID: g.UserID, GrantedBy: g.GrantedBy, GrantedAtMs: g.CreatedAtMs}
		if user, err := accounts.GetUser(s.staffScope(ctx), g.UserID); err == nil && user != nil {
			view.Email = user.Email
		}
		out = append(out, view)
	}
	return out, nil
}

// refuseStaffLockout refuses, with ErrStaffLockout, a platform admin's
// config for the staff project that would end their own sign-in to it. It
// checks the two settings a sign-in is decided by before any credential is
// tried: the access policy, as it applies to signing in (accessPermits), and
// the allowed sign-in methods against the methods the caller's account has.
// A change by the admin secret is never checked.
func (s *ControlPlaneAdminService) refuseStaffLockout(ctx context.Context, op operatorPrincipal, projectID string, next ProjectConfig) error {
	if !op.isPlatformAdmin() || projectID != s.staff.ProjectID || op.staff == nil {
		return nil
	}
	caller := op.staff
	if !accessPermits(s.staff.Config, next.Access, canonicalize(caller.Email), false) {
		return ErrStaffLockout
	}
	methods := next.Login.AllowedMethods
	if strings.TrimSpace(methods) == "" {
		return nil
	}
	kept, err := s.keepsASignInMethod(ctx, caller, methods)
	if err != nil {
		return err
	}
	if !kept {
		return ErrStaffLockout
	}
	return nil
}

// keepsASignInMethod reports whether methods, a login.allowed_methods list,
// still allows a sign-in method user's account has.
func (s *ControlPlaneAdminService) keepsASignInMethod(ctx context.Context, user *User, methods string) (bool, error) {
	if user.PasswordHash != "" && allowedMethodsContains(methods, LoginMethodPassword) {
		return true, nil
	}
	accounts := s.staff.Accounts.WithProject(s.staff.ProjectID)
	if allowedMethodsContains(methods, LoginMethodPasskey) {
		passkeys, err := accounts.ListPasskeyCredentials(ctx, user.ID)
		if err != nil {
			return false, err
		}
		if len(passkeys) > 0 {
			return true, nil
		}
	}
	if allowedMethodsContains(methods, LoginMethodOAuth) {
		identities, err := accounts.ListOAuthIdentitiesForUser(ctx, user.ID)
		if err != nil {
			return false, err
		}
		if len(identities) > 0 {
			return true, nil
		}
	}
	return false, nil
}
