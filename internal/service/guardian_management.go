package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/elloloop/identity/pkg/agegate"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/passwords"
)

// ── Parental account management ─────────────────────────────────────────
//
// The guardian-authorized management surface over a child account: the
// day-to-day operations a parent owns once they created (or consented for)
// the account — read the profile, set the password, change the username, cut
// the sessions, deactivate, reactivate, erase. None of them requires the
// child's own credentials (a parent typing a young child's password teaches
// exactly the wrong habit) and none requires an admin credential (no parent
// has one, and none should).
//
// Every operation passes through ONE guard, authorizeGuardianAction, rather
// than re-implementing the checks per RPC — so an operation added later is
// gated by construction. The guard applies the project adult-profile policy and requires:
//
//  1. an ACTIVE guardianOf EDGE from the caller to the child. The caller is
//     the authenticated session user, never a request field. Revoking
//     parental consent deletes the edge, so revocation takes effect on the
//     very next call: no cached authorization, no grace period.
//  2. a STEP-UP RE-AUTHENTICATION at the moment of action — the same bar
//     GrantParentalConsent sets, for the same reason: a stolen session token
//     must not be enough to take over a child's account.
//
// A caller with no edge is refused with an account-agnostic
// ErrPermissionDenied — identical whether or not the child account exists,
// so the surface is not an enumeration oracle over children.

// ErrGuardianRightsExpired is returned when the target of a guardian
// management operation has aged past the adult threshold that applies to it.
// A guardian edge to an adult confers no management rights: an adult's
// account is their own. Mapped to CodeFailedPrecondition.
var ErrGuardianRightsExpired = errors.New("the managed account has reached the adult age band; guardian management rights no longer apply")

// GuardianDeletionParticipantsAllowed is the repository's final erasure gate.
// Re-gating a child on consent withdrawal must defeat a concurrent deletion.
func GuardianDeletionParticipantsAllowed(guardian, child *User) bool {
	return isActiveHuman(guardian) && isPermanentHuman(child) &&
		(isActiveStatus(child.Status) || strings.ToLower(child.Status) == StatusDeactivated || strings.ToLower(child.Status) == StatusPendingDeletion)
}

// guardianOperation pairs each operation with its audit event and proof binding.
type guardianOperation struct {
	event  audit.EventType
	action string
}

var (
	guardianOpViewProfile    = guardianOperation{audit.EventGuardianChildProfileViewed, "guardian.view_child"}
	guardianOpSetPassword    = guardianOperation{audit.EventGuardianChildPasswordSet, "guardian.set_child_password"}
	guardianOpSetUsername    = guardianOperation{audit.EventGuardianChildUsernameChanged, "guardian.set_child_username"}
	guardianOpRevokeSessions = guardianOperation{audit.EventGuardianChildSessionsRevoked, "guardian.revoke_child_sessions"}
	guardianOpDeactivate     = guardianOperation{audit.EventGuardianChildDeactivated, "guardian.deactivate_child"}
	guardianOpReactivate     = guardianOperation{audit.EventGuardianChildReactivated, "guardian.reactivate_child"}
	guardianOpDeleteChild    = guardianOperation{audit.EventGuardianChildDeleted, "guardian.delete_child"}

	// guardianRefusalNotAllowed is the ONE message every non-guardian refusal
	// carries, whether the child exists or not.
	guardianRefusalNotAllowed = "caller is not a guardian of this account"
)

// auditGuardianAction records one guardian management operation. Refusals
// carry the failing step so probing a child account is as visible in the
// trail as managing one.
func (s *AuthService) auditGuardianAction(
	ctx context.Context, op guardianOperation, guardianUserID, childUserID string, ok bool, ip, userAgent string, details map[string]any,
) {
	opts := []audit.Option{
		audit.WithActor(guardianUserID), audit.WithTarget(childUserID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(ok),
	}
	if len(details) > 0 {
		opts = append(opts, audit.WithDetails(details))
	}
	s.audit.Log(ctx, op.event, opts...)
}

// stepUp is the one guardian step-up rule. admitted is whether the caller may
// proceed; reauthenticated is whether they proved a password or bound passkey, which
// the consent record persists as evidence and so must never be inferred from
// admitted alone. The two differ when the project has taken the server's
// GuardianStepUpAllowNoPassword (guardian.source host_default) and does not
// require step-up; then a passwordless account may proceed without proof.
// Password proof still requires the matching stored hash.
func (s *AuthService) stepUp(ctx context.Context, user *User, stepUpPassword string, proof *PasskeyReauthentication, action, resourceID string) (admitted, reauthenticated bool) {
	if proof != nil {
		if stepUpPassword != "" {
			return false, false
		}
		ok := s.verifyPasskeyReauthentication(ctx, user, proof, action, resourceID) == nil
		return ok, ok
	}
	if user.PasswordHash == "" {
		return s.guardianMayActWithoutPassword(ctx), false
	}
	ok := stepUpPassword != "" && passwords.Verify(stepUpPassword, user.PasswordHash)
	return ok, ok
}

// guardianMayActWithoutPassword is whether a guardian with no password may act
// without proof. The server's GATEWAY_GUARDIAN_STEPUP_ALLOW_NO_PASSWORD is a
// host default, so a project that has not taken it requires proof of a
// passkey whatever the server says, and a project that requires step-up never
// lets one through.
func (s *AuthService) guardianMayActWithoutPassword(ctx context.Context) bool {
	if !s.cfg.GuardianStepUpAllowNoPassword {
		return false
	}
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return true
	}
	return usesHostDefault(scope.Guardian.Source) && !scope.Guardian.RequireStepUp
}

func (s *AuthService) guardianProfileAllowed(ctx context.Context, user *User) bool {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil || !scope.Guardian.RequireAdultProfile {
		return true
	}
	return s.isKnownAdultHuman(ctx, user)
}

// isKnownAdultHuman is shared by strict guardian admission and machine proofs.
func (s *AuthService) isKnownAdultHuman(ctx context.Context, user *User) bool {
	return isActiveHuman(user) && s.determinerForUser(ctx, user).Determine(user.DateOfBirthMs, s.nowFunc()).Band == agegate.BandAdult
}

var errGuardianAdultProfileRequired = fmt.Errorf("%w: a known adult profile is required", ErrPermissionDenied)

// authorizeGuardianAction is the single chokepoint every guardian management
// operation passes through. It returns the resolved policy context and child on
// success; on refusal it audits the failing step and returns the error the
// caller propagates unchanged.
//
// The order of checks is deliberate. A session a recovery hold binds, or
// whose recovery email is gone, is refused first (refuseHeldSession): a
// guardian's control over a child outlasts the session, and the refusal is
// about the caller's own account, so it says nothing about the child. The
// edge lookup runs next and keys on (caller, child) without touching the
// users table, so a stranger probing a child id — real or invented — gets
// the identical ErrPermissionDenied and learns nothing. Only a caller who
// already holds the edge reaches the adult-profile and step-up checks, and only an admitted
// guardian reaches the band check.
func (s *AuthService) authorizeGuardianAction(
	ctx context.Context, op guardianOperation, guardianUserID string, signIn SessionSignIn, childUserID, stepUpPassword string, stepUpPasskey *PasskeyReauthentication, ip, userAgent string,
) (context.Context, *User, error) {
	if guardianUserID == "" {
		return nil, nil, ErrUnauthenticated
	}
	if err := s.refuseHeldSession(ctx, guardianUserID, signIn); err != nil {
		return nil, nil, err
	}
	childUserID = strings.TrimSpace(childUserID)
	if childUserID == "" {
		return nil, nil, fmt.Errorf("%w: child_user_id is required", ErrInvalidArgument)
	}
	var err error
	ctx, err = s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, nil, err
	}
	repo := s.repo(ctx)

	// (1) The guardian edge. Its absence is the account-agnostic denial.
	edge, err := repo.GetGuardianEdge(ctx, guardianUserID, childUserID)
	if err != nil {
		return nil, nil, fmt.Errorf("check guardian edge: %w", err)
	}
	if edge == nil {
		s.auditGuardianAction(ctx, op, guardianUserID, childUserID, false, ip, userAgent,
			map[string]any{"step": "not_guardian"})
		return nil, nil, fmt.Errorf("%w: %s", ErrPermissionDenied, guardianRefusalNotAllowed)
	}

	guardian, err := repo.GetUser(ctx, guardianUserID)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch guardian: %w", err)
	}
	// An edge whose guardian account no longer exists authorizes nothing, and
	// the refusal stays account-agnostic.
	if guardian == nil {
		s.auditGuardianAction(ctx, op, guardianUserID, childUserID, false, ip, userAgent,
			map[string]any{"step": "not_guardian"})
		return nil, nil, fmt.Errorf("%w: %s", ErrPermissionDenied, guardianRefusalNotAllowed)
	}
	if !isActiveStatus(guardian.Status) {
		s.auditGuardianAction(ctx, op, guardianUserID, childUserID, false, ip, userAgent,
			map[string]any{"step": "guardian_inactive"})
		return nil, nil, ErrAccountNotActive
	}

	if !s.guardianProfileAllowed(ctx, guardian) {
		s.auditGuardianAction(ctx, op, guardianUserID, childUserID, false, ip, userAgent, map[string]any{"step": "adult_profile"})
		return nil, nil, errGuardianAdultProfileRequired
	}

	// (2) Step-up re-authentication, verified before any state change.
	if admitted, _ := s.stepUp(ctx, guardian, stepUpPassword, stepUpPasskey, op.action, childUserID); !admitted {
		s.auditGuardianAction(ctx, op, guardianUserID, childUserID, false, ip, userAgent,
			map[string]any{"step": "step_up"})
		return nil, nil, ErrParentalConsentStepUpFailed
	}

	child, err := repo.GetUser(ctx, childUserID)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch managed child: %w", err)
	}
	if child == nil {
		// The FK cascade removes edges with the account; a stale edge
		// authorizes nothing and discloses nothing.
		s.auditGuardianAction(ctx, op, guardianUserID, childUserID, false, ip, userAgent,
			map[string]any{"step": "not_guardian"})
		return nil, nil, fmt.Errorf("%w: %s", ErrPermissionDenied, guardianRefusalNotAllowed)
	}

	// (3) Scope: minors only. The band is re-derived on every call — no
	// cached authorization — so rights lapse on the birthday itself. Only a
	// DEFINITIVE adult band refuses: an unknown band (no date of birth on
	// file, or the age gate off) leaves the edge as the authority, which is
	// the same "unknown age passes" posture the product age gate takes.
	if dec := s.determinerForUser(ctx, child).Determine(child.DateOfBirthMs, s.nowFunc()); dec.Band == agegate.BandAdult {
		s.auditGuardianAction(ctx, op, guardianUserID, childUserID, false, ip, userAgent,
			map[string]any{"step": "aged_out"})
		return nil, nil, ErrGuardianRightsExpired
	}

	return ctx, child, nil
}

// GetManagedChildProfile returns the managed child's stored account record.
// Nothing is added to what is stored: a COPPA-protected child's record
// deliberately holds very little (minor data-minimization suppresses the
// optional PII at every write path), and the guardian sees exactly that.
func (s *AuthService) GetManagedChildProfile(
	ctx context.Context, guardianUserID string, signIn SessionSignIn, childUserID, stepUpPassword string, stepUpPasskey *PasskeyReauthentication, ip, userAgent string,
) (*User, error) {
	ctx, child, err := s.authorizeGuardianAction(ctx, guardianOpViewProfile, guardianUserID, signIn, childUserID, stepUpPassword, stepUpPasskey, ip, userAgent)
	if err != nil {
		return nil, err
	}
	s.stampAgeBand(ctx, child)
	s.auditGuardianAction(ctx, guardianOpViewProfile, guardianUserID, child.ID, true, ip, userAgent, nil)
	return child, nil
}

// SetManagedChildPassword sets the child's password directly — no email
// round-trip, because a managed child account may have no email of its own.
// The new password is validated against the same policy the self-service
// paths enforce, and the child's sessions are cut so a device the guardian
// is locking out cannot keep using an old token.
func (s *AuthService) SetManagedChildPassword(
	ctx context.Context, guardianUserID string, signIn SessionSignIn, childUserID, newPassword, stepUpPassword string, stepUpPasskey *PasskeyReauthentication, ip, userAgent string,
) error {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return err
	}
	ctx, child, err := s.authorizeGuardianAction(ctx, guardianOpSetPassword, guardianUserID, signIn, childUserID, stepUpPassword, stepUpPasskey, ip, userAgent)
	if err != nil {
		return err
	}
	// The username stands in for the email in the policy's
	// identifier-similarity check, exactly as at account creation.
	if err := s.validatePasswordStrengthForEmail(ctx, child.Username, newPassword); err != nil {
		return err
	}
	hash, err := passwords.Hash(newPassword)
	if err != nil {
		return fmt.Errorf("hashing password: %w", err)
	}
	now := s.nowMs()
	repo := s.repo(ctx)
	if err := repo.UpdateUser(ctx, child.ID, map[string]any{
		"password_hash": hash,
		// The guardian chose this password; an administrator did not issue
		// it, so it owes no change at the child's next sign-in.
		"password_change_required": false,
		"updated_at":               now,
		// Clear the lockout with the credential, exactly as the self-service
		// ResetPassword does: whoever tripped it is usually the human the
		// new password is for, and this is the ONLY recovery path an
		// email-less managed child has — leaving the lockout would keep the
		// account unusable behind a password that is already correct.
		"failed_login_count": 0,
		"locked_until":       int64(0),
	}); err != nil {
		return fmt.Errorf("set managed child password: %w", err)
	}
	if err := revokeAllUserSessions(ctx, repo, child.ID, now); err != nil {
		return fmt.Errorf("set managed child password: %w", err)
	}
	s.auditGuardianAction(ctx, guardianOpSetPassword, guardianUserID, child.ID, true, ip, userAgent, nil)
	return nil
}

// SetManagedChildUsername changes the child's project-unique handle. Format
// and uniqueness are the ones CreateManagedChildAccount enforces — one rule,
// one implementation. A duplicate is ErrAlreadyExists whether the
// pre-check or the storage unique index catches it.
func (s *AuthService) SetManagedChildUsername(
	ctx context.Context, guardianUserID string, signIn SessionSignIn, childUserID, username, stepUpPassword string, stepUpPasskey *PasskeyReauthentication, ip, userAgent string,
) (*User, error) {
	ctx, child, err := s.authorizeGuardianAction(ctx, guardianOpSetUsername, guardianUserID, signIn, childUserID, stepUpPassword, stepUpPasskey, ip, userAgent)
	if err != nil {
		return nil, err
	}
	username = normalizeUsername(username)
	repo := s.repo(ctx)
	if username == child.Username {
		// Idempotent: the handle is already this account's — including one
		// created before today's username rules, which stays valid as kept.
		s.stampAgeBand(ctx, child)
		s.auditGuardianAction(ctx, guardianOpSetUsername, guardianUserID, child.ID, true, ip, userAgent,
			map[string]any{"username": username, "unchanged": true})
		return child, nil
	}
	if err := validateUsernameFormat(username); err != nil {
		return nil, err
	}
	existing, err := repo.FindUserByUsername(ctx, username)
	if err != nil {
		return nil, fmt.Errorf("check username: %w", err)
	}
	if existing != nil {
		s.auditGuardianAction(ctx, guardianOpSetUsername, guardianUserID, child.ID, false, ip, userAgent,
			map[string]any{"step": "duplicate_username"})
		return nil, fmt.Errorf("%w: username %q is already taken", ErrAlreadyExists, username)
	}

	previous := child.Username
	now := s.nowMs()
	if err := repo.UpdateUser(ctx, child.ID, map[string]any{
		"username":   username,
		"updated_at": now,
	}); err != nil {
		if errors.Is(err, ErrAlreadyExists) {
			// A racing create/rename won the unique index.
			s.auditGuardianAction(ctx, guardianOpSetUsername, guardianUserID, child.ID, false, ip, userAgent,
				map[string]any{"step": "duplicate_username"})
			return nil, fmt.Errorf("%w: username %q is already taken", ErrAlreadyExists, username)
		}
		return nil, fmt.Errorf("set managed child username: %w", err)
	}
	child.Username = username
	child.UpdatedAt = msToTime(now)
	reissueAccountAddress(ctx, repo, s.logger, child)
	s.stampAgeBand(ctx, child)
	s.auditGuardianAction(ctx, guardianOpSetUsername, guardianUserID, child.ID, true, ip, userAgent,
		map[string]any{"previous_username": previous, "username": username})
	return child, nil
}

// RevokeManagedChildSessions invalidates every session and refresh token of
// the child immediately — the lost-tablet case. A revoked session cannot
// refresh: the refresh tokens are deleted, not merely expired.
func (s *AuthService) RevokeManagedChildSessions(
	ctx context.Context, guardianUserID string, signIn SessionSignIn, childUserID, stepUpPassword string, stepUpPasskey *PasskeyReauthentication, ip, userAgent string,
) error {
	ctx, child, err := s.authorizeGuardianAction(ctx, guardianOpRevokeSessions, guardianUserID, signIn, childUserID, stepUpPassword, stepUpPasskey, ip, userAgent)
	if err != nil {
		return err
	}
	if err := revokeAllUserSessions(ctx, s.repo(ctx), child.ID, s.nowMs()); err != nil {
		return fmt.Errorf("revoke managed child sessions: %w", err)
	}
	s.auditGuardianAction(ctx, guardianOpRevokeSessions, guardianUserID, child.ID, true, ip, userAgent, nil)
	return nil
}

// DeactivateManagedChildAccount suspends the child's account and cuts its
// access at once. It is reversible by the same guardian via
// ReactivateManagedChildAccount. Deactivating an already-deactivated account
// is a no-op; an account in any other non-active state (awaiting parental
// consent, pending deletion) is refused rather than having its state machine
// overwritten.
func (s *AuthService) DeactivateManagedChildAccount(
	ctx context.Context, guardianUserID string, signIn SessionSignIn, childUserID, reason, stepUpPassword string, stepUpPasskey *PasskeyReauthentication, ip, userAgent string,
) error {
	ctx, child, err := s.authorizeGuardianAction(ctx, guardianOpDeactivate, guardianUserID, signIn, childUserID, stepUpPassword, stepUpPasskey, ip, userAgent)
	if err != nil {
		return err
	}
	// Case-folded like isActiveStatus, but never trimmed: a padded status is
	// a corrupt row and must be refused, not matched.
	status := strings.ToLower(child.Status)
	switch {
	case status == StatusDeactivated:
		// Already deactivated — but the status write and the session cut are
		// separate statements, so a first attempt can have stored the status
		// and then failed to revoke. Re-run the revocation (it is idempotent)
		// rather than reporting success on a child whose old token still
		// works: session-mode auth reads the session row, not the status.
		if err := RevokeUserAccess(ctx, s.repo(ctx), child.ID, s.nowMs()); err != nil {
			return fmt.Errorf("deactivate managed child account: %w", err)
		}
		s.auditGuardianAction(ctx, guardianOpDeactivate, guardianUserID, child.ID, true, ip, userAgent,
			map[string]any{"reason": reason, "unchanged": true})
		return nil
	case !isActiveStatus(status):
		s.auditGuardianAction(ctx, guardianOpDeactivate, guardianUserID, child.ID, false, ip, userAgent,
			map[string]any{"step": "child_status", "status": child.Status})
		return fmt.Errorf("%w: account is %s", ErrAccountNotActive, child.Status)
	}

	now := s.nowMs()
	repo := s.repo(ctx)
	if err := repo.UpdateUser(ctx, child.ID, map[string]any{
		"status":     StatusDeactivated,
		"updated_at": now,
	}); err != nil {
		return fmt.Errorf("deactivate managed child account: %w", err)
	}
	if err := RevokeUserAccess(ctx, repo, child.ID, now); err != nil {
		return fmt.Errorf("deactivate managed child account: %w", err)
	}
	s.auditGuardianAction(ctx, guardianOpDeactivate, guardianUserID, child.ID, true, ip, userAgent,
		map[string]any{"reason": reason})
	return nil
}

// ReactivateManagedChildAccount returns a guardian-deactivated child account
// to active. It refuses to move an account out of
// pending_parental_consent — the only valid exit from that state is
// GrantParentalConsent, so reactivation can never bypass the consent gate
// (the same rule the admin reactivation path enforces).
func (s *AuthService) ReactivateManagedChildAccount(
	ctx context.Context, guardianUserID string, signIn SessionSignIn, childUserID, stepUpPassword string, stepUpPasskey *PasskeyReauthentication, ip, userAgent string,
) error {
	ctx, child, err := s.authorizeGuardianAction(ctx, guardianOpReactivate, guardianUserID, signIn, childUserID, stepUpPassword, stepUpPasskey, ip, userAgent)
	if err != nil {
		return err
	}
	// Case-folded like isActiveStatus, but never trimmed: a padded status is
	// a corrupt row and must be refused, not matched.
	status := strings.ToLower(child.Status)
	switch {
	case isActiveStatus(status):
		s.auditGuardianAction(ctx, guardianOpReactivate, guardianUserID, child.ID, true, ip, userAgent,
			map[string]any{"unchanged": true})
		return nil
	case status == StatusDeactivated:
		// eligible — fall through
	case status == StatusPendingParentalConsent:
		s.auditGuardianAction(ctx, guardianOpReactivate, guardianUserID, child.ID, false, ip, userAgent,
			map[string]any{"step": "child_status", "status": child.Status})
		return ErrParentalConsentRequired
	default:
		s.auditGuardianAction(ctx, guardianOpReactivate, guardianUserID, child.ID, false, ip, userAgent,
			map[string]any{"step": "child_status", "status": child.Status})
		return fmt.Errorf("%w: account is %s", ErrAccountNotActive, child.Status)
	}

	if err := s.repo(ctx).UpdateUser(ctx, child.ID, map[string]any{
		"status":     StatusActive,
		"updated_at": s.nowMs(),
	}); err != nil {
		return fmt.Errorf("reactivate managed child account: %w", err)
	}
	s.auditGuardianAction(ctx, guardianOpReactivate, guardianUserID, child.ID, true, ip, userAgent, nil)
	return nil
}

// DeleteManagedChildAccount erases the child account — the parent exercising
// the right to erasure on their child's behalf. It runs the SAME hard-delete
// cascade as the admin DeleteUser RPC and the account-deletion sweeper (the
// injected AccountPurger), so the three can never drift: sessions and refresh
// tokens die first, then the account and its owned records. The parental
// consent record and the audit trail survive by design — they are the
// evidence that the consent, and this erasure, happened.
func (s *AuthService) DeleteManagedChildAccount(
	ctx context.Context, guardianUserID string, signIn SessionSignIn, childUserID, stepUpPassword string, stepUpPasskey *PasskeyReauthentication, ip, userAgent string,
) error {
	if guardianUserID == "" {
		return ErrUnauthenticated
	}
	childUserID = strings.TrimSpace(childUserID)
	if childUserID == "" {
		return fmt.Errorf("%w: child_user_id is required", ErrInvalidArgument)
	}
	if err := s.refuseHeldSession(ctx, guardianUserID, signIn); err != nil {
		return err
	}
	var err error
	ctx, err = s.activeProjectPolicyContext(ctx)
	if err != nil {
		return err
	}
	completed, err := s.repo(ctx).HasGuardianDeletionReceipt(ctx, guardianUserID, childUserID)
	if err != nil {
		return fmt.Errorf("check managed child erasure: %w", err)
	}
	if completed {
		remaining, err := s.repo(ctx).GetUser(ctx, childUserID)
		if err != nil {
			return fmt.Errorf("check completed erasure: %w", err)
		}
		if remaining != nil {
			return fmt.Errorf("%w: completed erasure does not match current account state", ErrServiceUnavailable)
		}
		if stepUpPassword != "" {
			return ErrParentalConsentStepUpFailed
		}
		if err := s.VerifyReauthentication(ctx, guardianUserID, signIn, stepUpPasskey, guardianOpDeleteChild.action, childUserID); err != nil {
			return err
		}
		s.auditGuardianAction(ctx, guardianOpDeleteChild, guardianUserID, childUserID, true, ip, userAgent,
			map[string]any{"completion_replayed": true})
		return nil
	}
	ctx, child, err := s.authorizeGuardianAction(ctx, guardianOpDeleteChild, guardianUserID, signIn, childUserID, stepUpPassword, stepUpPasskey, ip, userAgent)
	if err != nil {
		return err
	}
	guardian, err := s.repo(ctx).GetUser(ctx, guardianUserID)
	if err != nil {
		return fmt.Errorf("check erasure participants: %w", err)
	}
	if !GuardianDeletionParticipantsAllowed(guardian, child) {
		return fmt.Errorf("%w: %s", ErrPermissionDenied, guardianRefusalNotAllowed)
	}
	if s.purger == nil {
		return fmt.Errorf("%w: account erasure is not wired on this deployment", ErrServiceUnavailable)
	}
	if err := s.purger.PurgeManagedChildAccount(ctx, guardianUserID, child); err != nil {
		return fmt.Errorf("delete managed child account: %w", err)
	}
	s.auditGuardianAction(ctx, guardianOpDeleteChild, guardianUserID, child.ID, true, ip, userAgent, nil)
	return nil
}
