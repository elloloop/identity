package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// ── Non-human identities: the accounts ──────────────────────────────────
//
// A non-human identity (a non-human identity) is an account that is not a
// human's: a service, a job, an automation. It is a user row like any other,
// with a stable id, a display name, an avatar, a status, a role and
// memberships, and an owner: a human of the same project who answers for it
// (ADR-0025).
//
// Its only credentials are keys (non_human_identity_keys.go). Every sign-in
// method a human has refuses it at issueSignInTokens, the one chokepoint
// every human sign-in reaches, whatever credential a corrupt row might hold,
// and no refresh-token session is ever issued to it
// (issueTokensWithSessionStart).
//
// The owner is accountability, not runtime: the owner's sign-in state,
// standing and admission do not reach the identity's own sessions. They stay
// on the delegated path alone (non_human_identity_delegation.go), where the
// identity borrows a human's authority and the human must still have it.
//
// Who may act on an identity is decided at one chokepoint,
// authorizeNonHumanIdentity: its owner, a project admin, or the operator.

const (
	// UserKindHuman is the kind of every account a human signs in to.
	UserKindHuman = "human"
	// UserKindNonHuman is the kind of a non-human identity.
	UserKindNonHuman = "non_human"
)

// IsNonHumanIdentity reports whether u is a non-human identity.
func (u *User) IsNonHumanIdentity() bool { return u != nil && u.Kind == UserKindNonHuman }

const (
	// nonHumanIdentityNameMaxRunes bounds a non-human identity's display name.
	nonHumanIdentityNameMaxRunes = 200
	// nonHumanIdentityAvatarURLMaxBytes bounds a non-human identity's avatar
	// URL.
	nonHumanIdentityAvatarURLMaxBytes         = 2048
	nonHumanIdentityCreationKeyMaxBytes       = 128
	nonHumanIdentityCreationFingerprintDomain = "agent-create-v1"
)

var (
	// ErrNonHumanIdentitiesDisabled is returned by every operation on
	// non-human identities when the deployment has not turned them on
	// (GATEWAY_NON_HUMAN_IDENTITIES_ENABLED). Mapped to
	// CodeFailedPrecondition.
	ErrNonHumanIdentitiesDisabled = errors.New("non-human identities are not enabled on this server")
	// ErrNonHumanIdentitySignIn is returned when a human's sign-in, or a
	// refresh-token session, resolves to a non-human identity. Mapped to
	// CodePermissionDenied.
	ErrNonHumanIdentitySignIn = errors.New("non-human identities cannot sign in")
	// ErrNonHumanIdentityCredential is returned when a sign-in credential
	// would be attached to a non-human identity. Mapped to
	// CodeFailedPrecondition.
	ErrNonHumanIdentityCredential = errors.New("non-human identities hold no sign-in credentials")
	// ErrNonHumanIdentityLimitReached is returned when an owner already holds
	// the project's non_human_identities.max_per_owner. Mapped to
	// CodeResourceExhausted.
	ErrNonHumanIdentityLimitReached = errors.New("the owner already holds the maximum number of non-human identities")
	// errNonHumanIdentityOwnerNotEligible is the one message every refused
	// owner carries, so the answer does not say which check failed.
	errNonHumanIdentityOwnerNotEligible = fmt.Errorf("%w: the owner must be an active human account in this project", ErrInvalidArgument)
	// errNonHumanIdentityOwnerNotActive is the refusal of an owner who may not
	// stand behind a non-human identity: not an active permanent human.
	errNonHumanIdentityOwnerNotActive = fmt.Errorf("%w: the non-human identity's owner is not active", ErrAccountNotActive)
)

// nonHumanIdentityRefusalNotAllowed is the ONE message every unauthorized
// non-human identity operation carries, whether the non-human identity exists
// or not.
const nonHumanIdentityRefusalNotAllowed = "caller may not manage this non-human identity"

// nonHumanIdentityOperation is one non-human identity management operation,
// named by the audit event it emits on success and on refusal.
type nonHumanIdentityOperation struct {
	event audit.EventType
	// read marks an operation that changes nothing, which a session a
	// recovery hold binds may still make.
	read bool
}

var (
	nonHumanIdentityOpCreate   = nonHumanIdentityOperation{event: audit.EventNonHumanIdentityCreated}
	nonHumanIdentityOpUpdate   = nonHumanIdentityOperation{event: audit.EventNonHumanIdentityUpdated}
	nonHumanIdentityOpTransfer = nonHumanIdentityOperation{event: audit.EventNonHumanIdentityTransferred}
	// The offer, decline and cancel steps of a transfer; the transfer itself
	// (an accepted offer, or an orphan reassigned) is
	// nonHumanIdentityOpTransfer.
	nonHumanIdentityOpTransferRequest = nonHumanIdentityOperation{event: audit.EventNonHumanIdentityTransferRequested}
	nonHumanIdentityOpTransferDecline = nonHumanIdentityOperation{event: audit.EventNonHumanIdentityTransferDeclined}
	nonHumanIdentityOpTransferCancel  = nonHumanIdentityOperation{event: audit.EventNonHumanIdentityTransferCancelled}
	nonHumanIdentityOpDeactivate      = nonHumanIdentityOperation{event: audit.EventNonHumanIdentityDeactivated}
	nonHumanIdentityOpReactivate      = nonHumanIdentityOperation{event: audit.EventNonHumanIdentityReactivated}
	nonHumanIdentityOpDelete          = nonHumanIdentityOperation{event: audit.EventNonHumanIdentityDeleted}
	nonHumanIdentityOpList            = nonHumanIdentityOperation{event: audit.EventNonHumanIdentitiesListed, read: true}
)

// auditNonHumanIdentityAction records one operation on a non-human identity,
// with the caller as actor. Refusals carry the failing step, so probing
// someone else's identity shows in the trail.
func (s *AuthService) auditNonHumanIdentityAction(
	ctx context.Context, op nonHumanIdentityOperation, c NonHumanIdentityCaller, targetID string, ok bool, details map[string]any,
) {
	opts := []audit.Option{
		audit.WithActor(c.actorID()), audit.WithTarget(targetID),
		audit.WithIP(c.IP), audit.WithUserAgent(c.UserAgent), audit.WithSuccess(ok),
	}
	if len(details) > 0 {
		opts = append(opts, audit.WithDetails(details))
	}
	s.audit.Log(ctx, op.event, opts...)
}

// isPermanentHuman reports whether u is a human who may take part in non-human
// identity management at all: not a non-human identity, not anonymous (the
// retention sweep would orphan what it owns), not merged away.
func isPermanentHuman(u *User) bool {
	return u != nil && !u.IsNonHumanIdentity() && !u.IsAnonymous && u.MergedIntoUserID == ""
}

// isActiveHuman reports whether u is a permanent human whose account is
// active: who may own a non-human identity, and, with a verified email, a
// tenant.
func isActiveHuman(u *User) bool {
	return isPermanentHuman(u) && isActiveStatus(u.Status)
}

// isEligibleNonHumanIdentityOwner reports whether u may own a non-human
// identity: an active permanent human. The same rule backs creation, transfer,
// an offer's acceptance, an orphan's reassignment and delegated access, so an
// identity is never handed to an account that may not answer for it; an
// account a tenant manages must also stand in its tenant
// (nonHumanIdentityOwnerStanding).
func isEligibleNonHumanIdentityOwner(u *User) bool {
	return isActiveHuman(u)
}

// refuseNonHumanIdentitySignIn is the interactive sign-in refusal, run at the
// sign-in chokepoint before any state is touched.
func (s *AuthService) refuseNonHumanIdentitySignIn(ctx context.Context, user *User, ip, userAgent string) error {
	if !user.IsNonHumanIdentity() {
		return nil
	}
	s.audit.Log(ctx, audit.EventNonHumanIdentityInteractiveSignInRefused,
		audit.WithActor(user.ID), audit.WithTarget(user.ID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(false))
	return s.refuse(ctx, refusal.NonHumanIdentitySignIn, ErrNonHumanIdentitySignIn, refusal.UserID(user.ID))
}

// normalizeNonHumanIdentityProfile trims and validates a non-human identity's
// name and avatar URL.
func normalizeNonHumanIdentityProfile(name, avatarURL string) (string, string, error) {
	name, err := normalizeText("name", name, nonHumanIdentityNameMaxRunes)
	if err != nil {
		return "", "", err
	}
	avatarURL = strings.TrimSpace(avatarURL)
	if avatarURL == "" {
		return name, "", nil
	}
	if len(avatarURL) > nonHumanIdentityAvatarURLMaxBytes {
		return "", "", fmt.Errorf("%w: avatar_url is longer than %d bytes", ErrInvalidArgument, nonHumanIdentityAvatarURLMaxBytes)
	}
	u, err := url.Parse(avatarURL)
	// https only: other people's clients fetch it, and a plain-http fetch
	// would hand the viewer's address to whoever chose the URL in the clear.
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", "", fmt.Errorf("%w: avatar_url must be an absolute https URL", ErrInvalidArgument)
	}
	return name, avatarURL, nil
}

// checkNonHumanIdentityCapacity refuses when owner already holds the project's
// per-owner cap. The count and the write that follows are separate
// statements, so two racing requests can each pass it: the cap bounds an
// owner's identities, and the per-caller rate limit bounds the race.
func (s *AuthService) checkNonHumanIdentityCapacity(ctx context.Context, ownerID string) error {
	n, err := s.repo(ctx).CountUsers(ctx, UserListFilter{Kinds: UserKindsNonHuman, IncludeAnonymous: true, OwnerUserID: ownerID})
	if err != nil {
		return fmt.Errorf("count owner's non-human identities: %w", err)
	}
	if n >= nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).maxPerOwner() {
		return ErrNonHumanIdentityLimitReached
	}
	return nil
}

// emitNonHumanIdentityEvent publishes a lifecycle event for a non-human
// identity.
func (s *AuthService) emitNonHumanIdentityEvent(ctx context.Context, t events.EventType, nonHumanIdentity *User) {
	EmitUserEvent(ctx, s.publisher, s.logger, s.projectID(ctx), s.tenantID(ctx), t, nonHumanIdentity)
}

// CreateNonHumanIdentity creates a non-human identity owned by ownerUserID,
// which defaults to a human caller. Naming another owner takes a project admin
// or the operator, who must name one; the owner must be an active human of the
// project. Where the project's who_may_create is admins, only a project admin
// or the operator creates one. An account a tenant manages may own identities
// while it stands in its tenant (nonHumanIdentityOwnerStanding); one creating
// its own must also ask from a session that has not ended
// (fenceManagedSession), so a token outliving a reset, suspension or removal
// makes none.
func (s *AuthService) CreateNonHumanIdentity(ctx context.Context, c NonHumanIdentityCaller, name, avatarURL, ownerUserID, clientRequestID string) (*User, error) {
	authority, err := s.admitNonHumanIdentityCaller(ctx, nonHumanIdentityOpCreate, c, "")
	if err != nil {
		return nil, err
	}
	refuse := func(step string, err error, details map[string]any) (*User, error) {
		if details == nil {
			details = map[string]any{}
		}
		details["step"] = step
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpCreate, c, "", false, details)
		return nil, err
	}
	if !authority.admin && nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).whoMayCreate() == NonHumanIdentityCreatorsAdmins {
		return refuse("admins_only", errNonHumanIdentityRefused, nil)
	}
	// An identity is made a member, and no account makes a role above its own.
	if authority.account != nil && roleRank(effectiveRole(ctx, authority.account)) < roleRank(RoleMember) {
		return refuse("below_member", errNonHumanIdentityRefused, nil)
	}
	if authority.account != nil {
		if err := fenceManagedSession(ctx, s.repo(ctx), s.logger, authority.account, c.SignIn, "create_non_human_identity"); err != nil {
			return refuse("managed_session_fenced", err, nil)
		}
	}
	name, avatarURL, err = normalizeNonHumanIdentityProfile(name, avatarURL)
	if err != nil {
		return nil, err
	}
	owner, err := s.creationOwner(ctx, authority, strings.TrimSpace(ownerUserID))
	if err != nil {
		if errors.Is(err, errNonHumanIdentityRefused) {
			return refuse("not_permitted", err, nil)
		}
		return nil, err
	}
	if err := s.nonHumanIdentityOwnerStanding(ctx, owner); err != nil {
		step, refusal := "owner_not_eligible", errNonHumanIdentityOwnerNotEligible
		if isManagedStandingUnread(err) {
			step, refusal = "owner_standing_unread", err
		} else if authority.account != nil && owner.ID == authority.account.ID {
			refusal = err
		}
		return refuse(step, refusal, map[string]any{"owner_user_id": owner.ID})
	}
	if err := validateNonHumanIdentityCreationKey(clientRequestID); err != nil {
		return nil, err
	}
	now := time.UnixMilli(s.nowMs())
	nonHumanIdentity := &User{
		Kind:        UserKindNonHuman,
		OwnerUserID: owner.ID,
		Name:        name,
		AvatarURL:   avatarURL,
		Role:        RoleMember,
		Status:      StatusActive,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	// A caller with no account in the project, the operator or a console
	// member, is checked by the surface that admitted it, and its receipts
	// are in its own namespace (NonHumanIdentityCreation.WithoutAccount).
	nonHumanIdentity, created, err := s.repo(ctx).CreateNonHumanIdentity(ctx, NonHumanIdentityCreation{
		CallerID: c.creationCallerID(authority.account), RequestID: clientRequestID,
		Fingerprint:      nonHumanIdentityCreationFingerprint(name, avatarURL, owner.ID),
		NonHumanIdentity: nonHumanIdentity, OwnerLimit: nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).maxPerOwner(),
		CallerStanding: c.creationStanding(),
	})
	if err != nil {
		step := "storage_failed"
		switch {
		case errors.Is(err, ErrNonHumanIdentityLimitReached):
			step = "limit_reached"
		case errors.Is(err, ErrPermissionDenied):
			step = "authority_revoked"
		case errors.Is(err, ErrAlreadyExists):
			step = "request_id_conflict"
		}
		return refuse(step, fmt.Errorf("create non-human identity: %w", err), map[string]any{"owner_user_id": owner.ID, "has_request_id": clientRequestID != ""})
	}
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpCreate, c, nonHumanIdentity.ID, true, map[string]any{"owner_user_id": owner.ID, "replayed": !created})
	if created {
		s.emitNonHumanIdentityEvent(ctx, events.EventUserCreated, nonHumanIdentity)
	}
	return nonHumanIdentity, nil
}

// creationOwner is the owner a creation names: the human caller when it
// names none or itself, else an account only a project admin or the operator
// may name. The operator, who is nobody's account, must name one.
func (s *AuthService) creationOwner(ctx context.Context, authority nonHumanIdentityAuthority, ownerID string) (*User, error) {
	if authority.account != nil && (ownerID == "" || ownerID == authority.account.ID) {
		return authority.account, nil
	}
	if ownerID == "" {
		return nil, fmt.Errorf("%w: owner_user_id is required", ErrInvalidArgument)
	}
	if !authority.admin {
		return nil, errNonHumanIdentityRefused
	}
	owner, err := s.repo(ctx).GetUser(ctx, ownerID)
	if errors.Is(err, ErrNotFound) || (err == nil && owner == nil) {
		return nil, errNonHumanIdentityOwnerNotEligible
	}
	if err != nil {
		return nil, fmt.Errorf("fetch owner: %w", err)
	}
	return owner, nil
}

// ListNonHumanIdentities returns the identities ownerUserID owns, which
// defaults to a human caller. Listing another owner's takes a project admin or
// the operator, who must name one; the owner need not exist, so an admin can
// find the identities a deleted owner left.
func (s *AuthService) ListNonHumanIdentities(ctx context.Context, c NonHumanIdentityCaller, ownerUserID string) ([]*User, error) {
	authority, err := s.admitNonHumanIdentityCaller(ctx, nonHumanIdentityOpList, c, "")
	if err != nil {
		return nil, err
	}
	ownerID := strings.TrimSpace(ownerUserID)
	if ownerID == "" {
		if authority.account == nil {
			return nil, fmt.Errorf("%w: owner_user_id is required", ErrInvalidArgument)
		}
		ownerID = authority.account.ID
	}
	if authority.account == nil || ownerID != authority.account.ID {
		if !authority.admin {
			s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpList, c, ownerID, false, map[string]any{"step": "not_permitted"})
			return nil, errNonHumanIdentityRefused
		}
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpList, c, ownerID, true, nil)
	}
	return listOwnedNonHumanIdentities(ctx, s.repo(ctx), ownerID)
}

// GetNonHumanIdentity returns a non-human identity, for its owner, a project
// admin or the operator.
func (s *AuthService) GetNonHumanIdentity(ctx context.Context, c NonHumanIdentityCaller, nonHumanIdentityID string) (*User, error) {
	_, nonHumanIdentity, err := s.authorizeNonHumanIdentity(ctx, nonHumanIdentityOpList, c, nonHumanIdentityID)
	return nonHumanIdentity, err
}

// UpdateNonHumanIdentity replaces a non-human identity's display name and
// avatar URL.
func (s *AuthService) UpdateNonHumanIdentity(ctx context.Context, c NonHumanIdentityCaller, nonHumanIdentityID, name, avatarURL string) (*User, error) {
	_, nonHumanIdentity, err := s.authorizeNonHumanIdentity(ctx, nonHumanIdentityOpUpdate, c, nonHumanIdentityID)
	if err != nil {
		return nil, err
	}
	name, avatarURL, err = normalizeNonHumanIdentityProfile(name, avatarURL)
	if err != nil {
		return nil, err
	}
	now := s.nowMs()
	if err := s.repo(ctx).UpdateUser(ctx, nonHumanIdentity.ID, map[string]any{
		"name":       name,
		"avatar_url": avatarURL,
		"updated_at": now,
	}); err != nil {
		return nil, fmt.Errorf("update non-human identity: %w", err)
	}
	nonHumanIdentity.Name, nonHumanIdentity.AvatarURL, nonHumanIdentity.UpdatedAt = name, avatarURL, time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpUpdate, c, nonHumanIdentity.ID, true, nil)
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// TransferNonHumanIdentity offers a non-human identity to another owner: an
// active human in this project. Ownership does not change here. The offer is
// recorded as the non-human identity's pending owner, and the non-human
// identity stays with its current owner until the recipient accepts it
// (AcceptNonHumanIdentityTransfer) or declines it, or the owner, a project
// admin or the operator cancels it. A new offer replaces an earlier one. The
// per-owner cap is checked when the recipient accepts, not here, because the
// recipient's count can change in between.
//
// The one exception is an orphan: a non-human identity whose owner no longer
// exists. Nobody is left to make or take part in the handover, so a project
// admin's or the operator's transfer of an orphan takes effect at once, under
// the recipient's cap.
//
// Transferring to the current owner is a no-op and leaves any pending offer
// as it is.
//
// A recipient who cannot own an identity is refused with one answer,
// errNonHumanIdentityOwnerNotEligible, whether no such account exists, it is
// another project's, a non-human identity, anonymous, merged away or not
// active, so the call does not tell which ids are accounts. The audit event
// names the specific reason.
//
// The recipient answers for the non-human identity for good, so a human's
// session a recovery hold binds, or whose recovery email is gone, may offer
// none, and nobody may offer an identity whose role is above their own
// (mayExtendReach).
func (s *AuthService) TransferNonHumanIdentity(ctx context.Context, c NonHumanIdentityCaller, nonHumanIdentityID, newOwnerID string) (*User, error) {
	authority, nonHumanIdentity, err := s.authorizeNonHumanIdentity(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentityID)
	if err != nil {
		return nil, err
	}
	if err := s.requireReach(ctx, nonHumanIdentityOpTransfer, authority, nonHumanIdentity); err != nil {
		return nil, err
	}
	newOwnerID = strings.TrimSpace(newOwnerID)
	if newOwnerID == "" {
		return nil, fmt.Errorf("%w: new_owner_user_id is required", ErrInvalidArgument)
	}
	if newOwnerID == nonHumanIdentity.OwnerUserID {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity.ID, true, map[string]any{"owner_user_id": newOwnerID, "unchanged": true})
		return nonHumanIdentity, nil
	}
	repo := s.repo(ctx)
	newOwner, err := repo.GetUser(ctx, newOwnerID)
	if errors.Is(err, ErrNotFound) || (err == nil && newOwner == nil) {
		// The same answer as for an account that exists and may not own an
		// identity, so the call does not say which ids are accounts.
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity.ID, false, map[string]any{"step": "owner_not_found"})
		return nil, errNonHumanIdentityOwnerNotEligible
	}
	if err != nil {
		return nil, fmt.Errorf("fetch new owner: %w", err)
	}
	if err := s.nonHumanIdentityOwnerStanding(ctx, newOwner); err != nil {
		if isManagedStandingUnread(err) {
			s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity.ID, false, map[string]any{"step": "owner_standing_unread", "owner_user_id": newOwner.ID})
			return nil, err
		}
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity.ID, false, map[string]any{"step": "owner_not_eligible"})
		return nil, errNonHumanIdentityOwnerNotEligible
	}
	orphan, err := s.isOrphanNonHumanIdentity(ctx, nonHumanIdentity)
	if err != nil {
		return nil, err
	}
	// authorizeNonHumanIdentity admitted the caller as the owner, an admin
	// or the operator; an orphan has no owner, so only the last two reach
	// this branch.
	if orphan {
		return s.reassignOrphanNonHumanIdentity(ctx, c, nonHumanIdentity, newOwner.ID)
	}
	now := s.nowMs()
	if _, err := s.setNonHumanIdentityOwnership(ctx, nonHumanIdentityOpTransferRequest, c, nonHumanIdentity, nonHumanIdentity.OwnerUserID, newOwner.ID, now); err != nil {
		return nil, err
	}
	replaced := nonHumanIdentity.PendingOwnerUserID
	nonHumanIdentity.PendingOwnerUserID, nonHumanIdentity.UpdatedAt = newOwner.ID, time.UnixMilli(now)
	details := map[string]any{"owner_user_id": nonHumanIdentity.OwnerUserID, "pending_owner_user_id": newOwner.ID}
	if replaced != "" && replaced != newOwner.ID {
		details["replaced_pending_owner_user_id"] = replaced
	}
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransferRequest, c, nonHumanIdentity.ID, true, details)
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// isOrphanNonHumanIdentity reports whether the non-human identity's owner no
// longer exists as a human in this project. A suspended or deletion-scheduled
// owner still exists (and may come back), so their non-human identities are
// not orphans.
func (s *AuthService) isOrphanNonHumanIdentity(ctx context.Context, nonHumanIdentity *User) (bool, error) {
	if nonHumanIdentity.OwnerUserID == "" {
		return true, nil
	}
	owner, err := s.repo(ctx).GetUser(ctx, nonHumanIdentity.OwnerUserID)
	if errors.Is(err, ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("fetch non-human identity owner: %w", err)
	}
	return !isPermanentHuman(owner), nil
}

// reassignOrphanNonHumanIdentity gives an orphaned non-human identity to
// newOwnerID at once. It clears any pending offer, revokes the non-human
// identity's keys and ends its sessions, so the identity starts anew under the
// owner who now answers for it, with keys that owner enrolls.
func (s *AuthService) reassignOrphanNonHumanIdentity(ctx context.Context, c NonHumanIdentityCaller, nonHumanIdentity *User, newOwnerID string) (*User, error) {
	if err := s.checkNonHumanIdentityCapacity(ctx, newOwnerID); err != nil {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity.ID, false, map[string]any{"step": "limit_reached", "owner_user_id": newOwnerID})
		return nil, err
	}
	repo := s.repo(ctx)
	now := s.nowMs()
	revokedKeys, err := s.setNonHumanIdentityOwnership(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity, newOwnerID, "", now)
	if err != nil {
		return nil, err
	}
	if err := revokeAllUserSessions(ctx, repo, nonHumanIdentity.ID, now); err != nil {
		return nil, fmt.Errorf("transfer non-human identity: %w", err)
	}
	previous := nonHumanIdentity.OwnerUserID
	nonHumanIdentity.OwnerUserID, nonHumanIdentity.PendingOwnerUserID, nonHumanIdentity.UpdatedAt = newOwnerID, "", time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity.ID, true, map[string]any{"previous_owner_user_id": previous, "owner_user_id": newOwnerID, "orphan": true, "revoked_key_ids": revokedKeys})
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// setNonHumanIdentityOwnership writes the non-human identity's owner and
// pending owner only while the non-human identity is still owned by the owner
// the caller was authorized against. When the owner changed in between (an
// offer accepted concurrently), the write is refused with the uniform refusal:
// the caller's authority came from an owner the non-human identity no longer
// has. It returns the ids of the keys the store revoked with the owner change.
func (s *AuthService) setNonHumanIdentityOwnership(ctx context.Context, op nonHumanIdentityOperation, c NonHumanIdentityCaller, nonHumanIdentity *User, ownerID, pendingOwnerID string, now int64) ([]string, error) {
	ok, revokedKeys, err := s.repo(ctx).SetNonHumanIdentityOwnership(ctx, nonHumanIdentity.ID, nonHumanIdentity.OwnerUserID, ownerID, pendingOwnerID, now)
	if err != nil {
		return nil, fmt.Errorf("write non-human identity owner: %w", err)
	}
	if !ok {
		s.auditNonHumanIdentityAction(ctx, op, c, nonHumanIdentity.ID, false, map[string]any{"step": "owner_changed"})
		return nil, errNonHumanIdentityRefused
	}
	return revokedKeys, nil
}

// pendingTransferTo resolves a non-human identity offered to the caller. Every
// other case (no such non-human identity, not a non-human identity, no offer,
// an offer to someone else) gets the identical refusal, so the recipient
// operations are not an enumeration oracle either. Neither a project admin nor
// the operator can answer an offer on someone else's behalf: consent is the
// recipient's.
func (s *AuthService) pendingTransferTo(ctx context.Context, op nonHumanIdentityOperation, c NonHumanIdentityCaller, nonHumanIdentityID string) (*User, *User, error) {
	nonHumanIdentityID = strings.TrimSpace(nonHumanIdentityID)
	authority, err := s.admitNonHumanIdentityCaller(ctx, op, c, nonHumanIdentityID)
	if err != nil {
		return nil, nil, err
	}
	if authority.account == nil {
		return nil, nil, errNonHumanIdentityRefused
	}
	if nonHumanIdentityID == "" {
		return nil, nil, fmt.Errorf("%w: non_human_identity_id is required", ErrInvalidArgument)
	}
	nonHumanIdentity, err := s.repo(ctx).GetUser(ctx, nonHumanIdentityID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, nil, fmt.Errorf("fetch non-human identity: %w", err)
	}
	if !nonHumanIdentity.IsNonHumanIdentity() || nonHumanIdentity.PendingOwnerUserID == "" || nonHumanIdentity.PendingOwnerUserID != authority.account.ID {
		s.auditNonHumanIdentityAction(ctx, op, c, nonHumanIdentityID, false, map[string]any{"step": "not_permitted"})
		return nil, nil, errNonHumanIdentityRefused
	}
	return authority.account, nonHumanIdentity, nil
}

// settleNonHumanIdentityTransfer applies the recipient's or the sender's
// answer to an offer as one conditional write. It fails with the uniform
// refusal when the offer changed since it was read (cancelled, replaced or
// answered by a concurrent request), so an answer never lands on an offer it
// did not see. An acceptance returns the ids of the keys the store revoked
// with the owner change.
func (s *AuthService) settleNonHumanIdentityTransfer(ctx context.Context, op nonHumanIdentityOperation, c NonHumanIdentityCaller, nonHumanIdentity *User, accept bool, now int64) ([]string, error) {
	ok, revokedKeys, err := s.repo(ctx).SettleNonHumanIdentityTransfer(ctx, nonHumanIdentity.ID, nonHumanIdentity.PendingOwnerUserID, accept, now)
	if err != nil {
		return nil, fmt.Errorf("settle non-human identity transfer: %w", err)
	}
	if !ok {
		s.auditNonHumanIdentityAction(ctx, op, c, nonHumanIdentity.ID, false, map[string]any{"step": "offer_changed"})
		return nil, errNonHumanIdentityRefused
	}
	return revokedKeys, nil
}

// AcceptNonHumanIdentityTransfer takes ownership of a non-human identity
// offered to the caller, under the caller's per-owner cap. The non-human
// identity's keys are revoked and its sessions end, so the identity starts
// anew under the owner who now answers for it, with keys that owner enrolls.
func (s *AuthService) AcceptNonHumanIdentityTransfer(ctx context.Context, c NonHumanIdentityCaller, nonHumanIdentityID string) (*User, error) {
	caller, nonHumanIdentity, err := s.pendingTransferTo(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentityID)
	if err != nil {
		return nil, err
	}
	if err := s.nonHumanIdentityOwnerStanding(ctx, caller); err != nil {
		if isManagedStandingUnread(err) {
			s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity.ID, false, map[string]any{"step": "owner_standing_unread", "owner_user_id": caller.ID})
			return nil, err
		}
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity.ID, false, map[string]any{"step": "owner_not_eligible", "owner_user_id": caller.ID})
		return nil, errNonHumanIdentityOwnerNotEligible
	}
	if err := s.checkNonHumanIdentityCapacity(ctx, caller.ID); err != nil {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity.ID, false, map[string]any{"step": "limit_reached", "owner_user_id": caller.ID})
		return nil, err
	}
	if err := s.requireReach(ctx, nonHumanIdentityOpTransfer, nonHumanIdentityAuthority{NonHumanIdentityCaller: c, account: caller}, nonHumanIdentity); err != nil {
		return nil, err
	}
	now := s.nowMs()
	revokedKeys, err := s.settleNonHumanIdentityTransfer(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity, true, now)
	if err != nil {
		return nil, err
	}
	if err := revokeAllUserSessions(ctx, s.repo(ctx), nonHumanIdentity.ID, now); err != nil {
		return nil, fmt.Errorf("transfer non-human identity: %w", err)
	}
	previous := nonHumanIdentity.OwnerUserID
	nonHumanIdentity.OwnerUserID, nonHumanIdentity.PendingOwnerUserID, nonHumanIdentity.UpdatedAt = caller.ID, "", time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, c, nonHumanIdentity.ID, true, map[string]any{"previous_owner_user_id": previous, "owner_user_id": caller.ID, "revoked_key_ids": revokedKeys})
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// DeclineNonHumanIdentityTransfer refuses a non-human identity offered to the
// caller. The non-human identity stays with its owner.
func (s *AuthService) DeclineNonHumanIdentityTransfer(ctx context.Context, c NonHumanIdentityCaller, nonHumanIdentityID string) (*User, error) {
	_, nonHumanIdentity, err := s.pendingTransferTo(ctx, nonHumanIdentityOpTransferDecline, c, nonHumanIdentityID)
	if err != nil {
		return nil, err
	}
	now := s.nowMs()
	if _, err := s.settleNonHumanIdentityTransfer(ctx, nonHumanIdentityOpTransferDecline, c, nonHumanIdentity, false, now); err != nil {
		return nil, err
	}
	declined := nonHumanIdentity.PendingOwnerUserID
	nonHumanIdentity.PendingOwnerUserID, nonHumanIdentity.UpdatedAt = "", time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransferDecline, c, nonHumanIdentity.ID, true, map[string]any{"owner_user_id": nonHumanIdentity.OwnerUserID, "pending_owner_user_id": declined})
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// CancelNonHumanIdentityTransfer withdraws a non-human identity's pending
// offer. The owner, a project admin and the operator may cancel; a non-human
// identity with no offer is returned as it is.
func (s *AuthService) CancelNonHumanIdentityTransfer(ctx context.Context, c NonHumanIdentityCaller, nonHumanIdentityID string) (*User, error) {
	_, nonHumanIdentity, err := s.authorizeNonHumanIdentity(ctx, nonHumanIdentityOpTransferCancel, c, nonHumanIdentityID)
	if err != nil {
		return nil, err
	}
	if nonHumanIdentity.PendingOwnerUserID == "" {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransferCancel, c, nonHumanIdentity.ID, true, map[string]any{"unchanged": true})
		return nonHumanIdentity, nil
	}
	now := s.nowMs()
	if _, err := s.settleNonHumanIdentityTransfer(ctx, nonHumanIdentityOpTransferCancel, c, nonHumanIdentity, false, now); err != nil {
		return nil, err
	}
	cancelled := nonHumanIdentity.PendingOwnerUserID
	nonHumanIdentity.PendingOwnerUserID, nonHumanIdentity.UpdatedAt = "", time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransferCancel, c, nonHumanIdentity.ID, true, map[string]any{"owner_user_id": nonHumanIdentity.OwnerUserID, "pending_owner_user_id": cancelled})
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// ListIncomingNonHumanIdentityTransfers returns the non-human identities
// offered to the caller and not yet answered. It lists only the caller's own
// offers, so it is not logged, like an owner listing their own non-human
// identities.
func (s *AuthService) ListIncomingNonHumanIdentityTransfers(ctx context.Context, c NonHumanIdentityCaller) ([]*User, error) {
	authority, err := s.admitNonHumanIdentityCaller(ctx, nonHumanIdentityOpList, c, "")
	if err != nil {
		return nil, err
	}
	if authority.account == nil {
		return nil, errNonHumanIdentityRefused
	}
	return listNonHumanIdentities(ctx, s.repo(ctx), UserListFilter{PendingOwnerUserID: authority.account.ID})
}

// errSuspendedByHigherAuthority refuses a caller who would lift a suspension
// that someone above them made.
var errSuspendedByHigherAuthority = fmt.Errorf("%w: a higher authority suspended this non-human identity", ErrPermissionDenied)

// DeactivateNonHumanIdentity suspends a non-human identity and ends its
// sessions at once, recording the caller's authority with the status
// (NonHumanIdentityAuthority). It is reversible with
// ReactivateNonHumanIdentity, by a caller whose authority is at least that.
// Deactivating a deactivated non-human identity re-runs the session cut, and
// raises the recorded authority when the caller's is above it, so an admin's
// deactivation is not left for the owner who had deactivated it first to undo.
func (s *AuthService) DeactivateNonHumanIdentity(ctx context.Context, c NonHumanIdentityCaller, nonHumanIdentityID, reason string) error {
	authority, nonHumanIdentity, err := s.authorizeNonHumanIdentity(ctx, nonHumanIdentityOpDeactivate, c, nonHumanIdentityID)
	if err != nil {
		return err
	}
	repo := s.repo(ctx)
	now := s.nowMs()
	status := strings.ToLower(nonHumanIdentity.Status)
	wasActive := isActiveStatus(status)
	if !wasActive && status != StatusDeactivated {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpDeactivate, c, nonHumanIdentity.ID, false, map[string]any{"step": "non_human_identity_status", "status": nonHumanIdentity.Status})
		return fmt.Errorf("%w: non-human identity is %s", ErrAccountNotActive, nonHumanIdentity.Status)
	}
	by := authority.standing()
	changed, err := repo.SuspendNonHumanIdentity(ctx, nonHumanIdentity.ID, by)
	if err != nil {
		return fmt.Errorf("deactivate non-human identity: %w", err)
	}
	if err := revokeAllUserSessions(ctx, repo, nonHumanIdentity.ID, now); err != nil {
		return fmt.Errorf("deactivate non-human identity: %w", err)
	}
	details := map[string]any{"reason": reason, "authority": by.String()}
	if !changed {
		details["unchanged"] = true
	}
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpDeactivate, c, nonHumanIdentity.ID, true, details)
	if wasActive && changed {
		nonHumanIdentity.Status, nonHumanIdentity.UpdatedAt = StatusDeactivated, time.UnixMilli(now)
		s.emitNonHumanIdentityEvent(ctx, events.EventUserDeactivated, nonHumanIdentity)
	}
	return nil
}

// ReactivateNonHumanIdentity returns a deactivated non-human identity to
// active, when the caller's authority is at least that of whoever suspended
// it: the operator's lifts any suspension, a project admin's all but the
// operator's, and the owner's the owner's own and the sweep's. A caller below
// it is refused with ErrPermissionDenied, audited. An active one is refused
// with ErrAccountNotDeactivated, as ReactivateUser refuses an active user,
// and nothing is written. The write is conditional on the status and the
// recorded authority, so an identity that was reactivated, or suspended
// again by someone higher, since it was read is refused, not overwritten.
// Its owner's standing does not matter: the owner answers for the identity and
// does not run it. The store starts the identity's dormancy period anew; an
// orphan reactivated without a transfer is suspended again once its grace has
// run.
func (s *AuthService) ReactivateNonHumanIdentity(ctx context.Context, c NonHumanIdentityCaller, nonHumanIdentityID string) error {
	authority, nonHumanIdentity, err := s.authorizeNonHumanIdentity(ctx, nonHumanIdentityOpReactivate, c, nonHumanIdentityID)
	if err != nil {
		return err
	}
	if err := s.requireReach(ctx, nonHumanIdentityOpReactivate, authority, nonHumanIdentity); err != nil {
		return err
	}
	now := s.nowMs()
	by := authority.standing()
	reactivated, err := s.repo(ctx).ReactivateNonHumanIdentity(ctx, nonHumanIdentity.ID, by)
	if err != nil {
		return fmt.Errorf("reactivate non-human identity: %w", err)
	}
	if !reactivated {
		return s.refuseReactivation(ctx, c, nonHumanIdentity.ID)
	}
	nonHumanIdentity.Status, nonHumanIdentity.UpdatedAt = StatusActive, time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpReactivate, c, nonHumanIdentity.ID, true, map[string]any{"authority": by.String()})
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nil
}

// refuseReactivation says why the store did not reactivate identityID,
// reading it again: it is active, or in a status that has its own way back,
// or the authority that suspended it is above the caller's.
func (s *AuthService) refuseReactivation(ctx context.Context, c NonHumanIdentityCaller, identityID string) error {
	current, err := s.repo(ctx).GetUser(ctx, identityID)
	if err != nil {
		return fmt.Errorf("fetch non-human identity: %w", err)
	}
	status := strings.ToLower(current.Status)
	switch {
	case isActiveStatus(status):
		return fmt.Errorf("%w: the non-human identity is already active", ErrAccountNotDeactivated)
	case status != StatusDeactivated:
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpReactivate, c, identityID, false, map[string]any{"step": "non_human_identity_status", "status": current.Status})
		return fmt.Errorf("%w: non-human identity is %s", ErrAccountNotActive, current.Status)
	}
	states, err := s.repo(ctx).GetNonHumanIdentityStates(ctx, []string{identityID})
	if err != nil {
		return fmt.Errorf("read identity state: %w", err)
	}
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpReactivate, c, identityID, false,
		map[string]any{"step": "suspended_by_higher_authority", "suspended_by": states[identityID].SuspendedBy.String()})
	return errSuspendedByHigherAuthority
}

// DeleteNonHumanIdentity erases a non-human identity through the same
// hard-delete cascade the admin DeleteUser RPC runs (the injected
// AccountPurger), which ends its sessions first and emits user.deactivated and
// user.deleted.
func (s *AuthService) DeleteNonHumanIdentity(ctx context.Context, c NonHumanIdentityCaller, nonHumanIdentityID string) error {
	_, nonHumanIdentity, err := s.authorizeNonHumanIdentity(ctx, nonHumanIdentityOpDelete, c, nonHumanIdentityID)
	if err != nil {
		return err
	}
	if s.purger == nil {
		return fmt.Errorf("%w: account erasure is not wired on this deployment", ErrServiceUnavailable)
	}
	if err := s.purger.PurgeAccount(ctx, c.actorID(), nonHumanIdentity); err != nil {
		return fmt.Errorf("delete non-human identity: %w", err)
	}
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpDelete, c, nonHumanIdentity.ID, true, nil)
	return nil
}

// RevokeUserAccess ends a user's access at once: their sessions and refresh
// tokens, and with them the delegated grants their sessions back. The
// non-human identities they own keep their own sessions: an owner answers
// for an identity and does not run it (ADR-0025). Deleting the owner starts
// the identities' orphan grace instead.
//
// Exported so the inbound SCIM server deprovisions through the same
// implementation as the admin and self-service paths.
func RevokeUserAccess(ctx context.Context, repo Repository, userID string, nowMs int64) error {
	return revokeAllUserSessions(ctx, repo, userID, nowMs)
}

// listOwnedNonHumanIdentities returns every non-human identity ownerID owns.
func listOwnedNonHumanIdentities(ctx context.Context, repo Repository, ownerID string) ([]*User, error) {
	return listNonHumanIdentities(ctx, repo, UserListFilter{OwnerUserID: ownerID})
}

// listNonHumanIdentities returns every non-human identity matching filter (an
// owner or a pending owner), page by page: a merge can leave an account
// holding more than the per-owner cap, so no single page is assumed to be all
// of them.
func listNonHumanIdentities(ctx context.Context, repo Repository, filter UserListFilter) ([]*User, error) {
	// A non-human identity is never anonymous; including anonymous accounts
	// keeps the query to the owner indexes alone.
	filter.Kinds, filter.IncludeAnonymous, filter.Limit = UserKindsNonHuman, true, MaxUserListLimit
	var out []*User
	for {
		filter.Offset = len(out)
		page, err := repo.ListUsers(ctx, filter)
		if err != nil {
			return nil, fmt.Errorf("list non-human identities: %w", err)
		}
		out = append(out, page...)
		if len(page) < MaxUserListLimit {
			return out, nil
		}
	}
}
