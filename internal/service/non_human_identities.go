package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// ── Non-human identities ──────────────────────────────────────────────────────
//
// A non-human identity is a non-human account (an assistant, a bot, an
// automation) that a person owns. It is a user row like any other — it has
// a stable id other records can name, a display name and an avatar — with
// two differences that everything below follows from:
//
//  1. It has no sign-in method. No password, passkey, provider identity,
//     email, phone, TOTP or username is ever attached to it, and every
//     interactive sign-in into it is refused at issueSignInTokens, the one
//     chokepoint every sign-in reaches, whatever credential a corrupt row
//     might hold.
// 2. Its standing is DERIVED from its owner's. A non-human identity is usable
// only
//     while it is active AND its owner is an active person in the same
//     project. Suspending, scheduling for deletion or deleting the owner
//     makes every non-human identity they own unusable at once, without a write to the
//     non-human identities: the check runs wherever a token pair is issued, refresh
//     included, so it cannot be skipped by a path added later. A token a
//     non-human identity gets outside a session (a delegated grant, a machine's exchange,
//     a non-human identity key's) is issued under admitNonHumanIdentityOwner, which
//     holds the owner to the same standing and to their whole admission.
//
// Who may act on a non-human identity is the owner or a project admin —
// nothing else. Identity holds no notion of what a non-human identity may do
// inside an application: that is the application's to decide.

const (
	// UserKindHuman is the kind of every account a human signs in to.
	UserKindHuman = "human"
	// UserKindNonHuman is the kind of a non-human account a person owns.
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
	nonHumanIdentityCreationFingerprintDomain = "non-human-identity-create-v1"
)

var (
	// ErrNonHumanIdentitiesDisabled is returned by every non-human identity
	// management operation when the deployment has not turned non-human
	// identities on (GATEWAY_NON_HUMAN_IDENTITIES_ENABLED). Mapped to
	// CodeFailedPrecondition.
	ErrNonHumanIdentitiesDisabled = errors.New("non-human identities are not enabled on this server")
	// ErrNonHumanIdentitySignIn is returned when an interactive sign-in
	// resolves to a non-human identity. Mapped to CodePermissionDenied.
	ErrNonHumanIdentitySignIn = errors.New("non-human identities cannot sign in")
	// ErrNonHumanIdentityCredential is returned when a sign-in credential
	// would be attached to a non-human identity. Mapped to
	// CodeFailedPrecondition.
	ErrNonHumanIdentityCredential = errors.New("non-human identities hold no sign-in credentials")
	// ErrNonHumanIdentityLimitReached is returned when an owner already holds
	// the configured maximum number of non-human identities
	// (GATEWAY_NON_HUMAN_IDENTITIES_MAX_PER_OWNER). Mapped to
	// CodeResourceExhausted.
	ErrNonHumanIdentityLimitReached = errors.New("the owner already holds the maximum number of non-human identities")
	// errNonHumanIdentityOwnerNotEligible is the one message every refused
	// owner carries, so the answer does not say which check failed.
	errNonHumanIdentityOwnerNotEligible = fmt.Errorf("%w: the owner must be an active person account in this project", ErrInvalidArgument)
	// errNonHumanIdentityOwnerNotActive is the standing refusal for a
	// non-human identity whose owner may not hold a session.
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
}

var (
	nonHumanIdentityOpCreate   = nonHumanIdentityOperation{audit.EventNonHumanIdentityCreated}
	nonHumanIdentityOpUpdate   = nonHumanIdentityOperation{audit.EventNonHumanIdentityUpdated}
	nonHumanIdentityOpTransfer = nonHumanIdentityOperation{audit.EventNonHumanIdentityTransferred}
	// The offer, decline and cancel steps of a transfer; the transfer itself
	// (an accepted offer, or an orphan reassigned) is
	// nonHumanIdentityOpTransfer.
	nonHumanIdentityOpTransferRequest = nonHumanIdentityOperation{audit.EventNonHumanIdentityTransferRequested}
	nonHumanIdentityOpTransferDecline = nonHumanIdentityOperation{audit.EventNonHumanIdentityTransferDeclined}
	nonHumanIdentityOpTransferCancel  = nonHumanIdentityOperation{audit.EventNonHumanIdentityTransferCancelled}
	nonHumanIdentityOpDeactivate      = nonHumanIdentityOperation{audit.EventNonHumanIdentityDeactivated}
	nonHumanIdentityOpReactivate      = nonHumanIdentityOperation{audit.EventNonHumanIdentityReactivated}
	nonHumanIdentityOpDelete          = nonHumanIdentityOperation{audit.EventNonHumanIdentityDeleted}
	nonHumanIdentityOpList            = nonHumanIdentityOperation{audit.EventNonHumanIdentitiesListed}
)

// auditNonHumanIdentityAction records one non-human identity management
// operation. Refusals carry the failing step, so probing someone else's
// non-human identity shows in the trail.
func (s *AuthService) auditNonHumanIdentityAction(
	ctx context.Context, op nonHumanIdentityOperation, callerID, nonHumanIdentityID string, ok bool, ip, userAgent string, details map[string]any,
) {
	opts := []audit.Option{
		audit.WithActor(callerID), audit.WithTarget(nonHumanIdentityID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(ok),
	}
	if len(details) > 0 {
		opts = append(opts, audit.WithDetails(details))
	}
	s.audit.Log(ctx, op.event, opts...)
}

// isPermanentPerson reports whether u is a person who may take part in
// non-human identity management at all: not a non-human identity, not
// anonymous (the retention sweep would orphan what it owns), not merged away.
func isPermanentPerson(u *User) bool {
	return u != nil && !u.IsNonHumanIdentity() && !u.IsAnonymous && u.MergedIntoUserID == ""
}

// isActivePerson reports whether u is a permanent person whose account is
// active: who may own a non-human identity, and, with a verified email, a
// tenant.
func isActivePerson(u *User) bool {
	return isPermanentPerson(u) && isActiveStatus(u.Status)
}

// isEligibleNonHumanIdentityOwner reports whether u may own a non-human
// identity: an active permanent person. The same rule backs creation,
// transfer, an offer's acceptance, an orphan's reassignment, non-human
// identity OAuth and machine validity, and the standing check, so a non-human
// identity can never be handed to an account it would be unusable under; an
// account a tenant manages must also stand in its tenant
// (nonHumanIdentityOwnerStanding), and its suspension, removal or reset
// deactivates its non-human identities.
func isEligibleNonHumanIdentityOwner(u *User) bool {
	return isActivePerson(u)
}

// checkNonHumanIdentityStanding returns nil when the non-human identity may
// hold a session now. It refuses (ErrAccountNotActive) when the non-human
// identity itself is not active or its owner is missing, not active, merged
// away, anonymous or not a person.
//
// A non-human identity can never do more than its owner, so it is ADMITTED as
// its owner is: the project's access mode and deny layer judge the owner, and
// where the deployment requires identity verification the owner's verification
// is the one that counts (a non-human identity cannot verify anyone). It is
// evaluated on every token issue, so a change to the owner's standing or
// admission takes effect at the non-human identity's next refresh at the
// latest.
func (s *AuthService) checkNonHumanIdentityStanding(ctx context.Context, nonHumanIdentity *User) error {
	if !isActiveStatus(nonHumanIdentity.Status) {
		return ErrAccountNotActive
	}
	owner, err := s.nonHumanIdentityOwner(ctx, nonHumanIdentity)
	if err != nil {
		return err
	}
	if s.needsEmailVerification(owner) {
		return ErrEmailVerificationRequired
	}
	if err := s.enforceAccountAccessLogin(ctx, owner); err != nil {
		return err
	}
	if s.cfg != nil && s.cfg.IDVRequired && !owner.IDVVerified {
		return fmt.Errorf("%w: the non-human identity's owner has not completed identity verification", ErrIDVRequired)
	}
	return nil
}

// nonHumanIdentityOwner returns the non-human identity's owner when that owner
// may stand behind a session now (nonHumanIdentityOwnerStanding), and its
// refusal otherwise.
func (s *AuthService) nonHumanIdentityOwner(ctx context.Context, nonHumanIdentity *User) (*User, error) {
	if nonHumanIdentity.OwnerUserID == "" {
		return nil, errNonHumanIdentityOwnerNotActive
	}
	owner, err := s.repo(ctx).GetUser(ctx, nonHumanIdentity.OwnerUserID)
	if err != nil {
		return nil, fmt.Errorf("fetch non-human identity owner: %w", err)
	}
	if err := s.nonHumanIdentityOwnerStanding(ctx, owner); err != nil {
		return nil, err
	}
	return owner, nil
}

// refuseNonHumanIdentitySignIn is the interactive sign-in refusal, run at the
// sign-in chokepoint before any state is touched.
func (s *AuthService) refuseNonHumanIdentitySignIn(ctx context.Context, user *User, ip, userAgent string) error {
	if !user.IsNonHumanIdentity() {
		return nil
	}
	s.audit.Log(ctx, audit.EventNonHumanIdentitySignInRefused,
		audit.WithActor(user.ID), audit.WithTarget(user.ID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(false))
	return ErrNonHumanIdentitySignIn
}

// nonHumanIdentityCaller resolves the authenticated caller of a non-human
// identity operation, and is where every operation is refused while non-human
// identities are off. Only an active permanent person may manage non-human
// identities.
func (s *AuthService) nonHumanIdentityCaller(ctx context.Context, op nonHumanIdentityOperation, callerID, nonHumanIdentityID, ip, userAgent string) (*User, bool, error) {
	if !s.cfg.NonHumanIdentitiesEnabled {
		return nil, false, ErrNonHumanIdentitiesDisabled
	}
	if callerID == "" {
		return nil, false, ErrUnauthenticated
	}
	caller, err := s.repo(ctx).GetUser(ctx, callerID)
	if err != nil {
		return nil, false, fmt.Errorf("fetch caller: %w", err)
	}
	if !isPermanentPerson(caller) {
		s.auditNonHumanIdentityAction(ctx, op, callerID, nonHumanIdentityID, false, ip, userAgent,
			map[string]any{"step": "caller_kind"})
		return nil, false, fmt.Errorf("%w: %s", ErrPermissionDenied, nonHumanIdentityRefusalNotAllowed)
	}
	if !isActiveStatus(caller.Status) {
		s.auditNonHumanIdentityAction(ctx, op, callerID, nonHumanIdentityID, false, ip, userAgent,
			map[string]any{"step": "caller_inactive"})
		return nil, false, ErrAccountNotActive
	}
	return caller, strings.EqualFold(caller.Role, RoleAdmin), nil
}

// authorizeNonHumanIdentityAction is the single chokepoint every operation on
// an existing non-human identity passes through. It admits the non-human
// identity's owner and a project admin. Every other caller gets the identical
// ErrPermissionDenied whether the id names a non-human identity, a person, or
// nothing, so the surface is not an enumeration oracle.
func (s *AuthService) authorizeNonHumanIdentityAction(
	ctx context.Context, op nonHumanIdentityOperation, callerID, nonHumanIdentityID, ip, userAgent string,
) (*User, error) {
	nonHumanIdentityID = strings.TrimSpace(nonHumanIdentityID)
	caller, _, err := s.nonHumanIdentityCaller(ctx, op, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	if nonHumanIdentityID == "" {
		return nil, fmt.Errorf("%w: non_human_identity_id is required", ErrInvalidArgument)
	}
	nonHumanIdentity, err := s.repo(ctx).GetUser(ctx, nonHumanIdentityID)
	if err != nil {
		return nil, fmt.Errorf("fetch non-human identity: %w", err)
	}
	if !mayActOnNonHumanIdentity(caller, nonHumanIdentity) {
		s.auditNonHumanIdentityAction(ctx, op, callerID, nonHumanIdentityID, false, ip, userAgent,
			map[string]any{"step": "not_permitted"})
		return nil, fmt.Errorf("%w: %s", ErrPermissionDenied, nonHumanIdentityRefusalNotAllowed)
	}
	return nonHumanIdentity, nil
}

// mayActOnNonHumanIdentity is who may act on a non-human identity: the person
// who owns it, or a project admin. Whatever else a caller must be (active,
// signed in) is for the path that asks.
func mayActOnNonHumanIdentity(person, nonHumanIdentity *User) bool {
	return nonHumanIdentity.IsNonHumanIdentity() && (nonHumanIdentity.OwnerUserID == person.ID || strings.EqualFold(person.Role, RoleAdmin))
}

// normalizeNonHumanIdentityProfile trims and validates a non-human identity's
// name and avatar URL.
func normalizeNonHumanIdentityProfile(name, avatarURL string) (string, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", fmt.Errorf("%w: name is required", ErrInvalidArgument)
	}
	if utf8.RuneCountInString(name) > nonHumanIdentityNameMaxRunes {
		return "", "", fmt.Errorf("%w: name is longer than %d characters", ErrInvalidArgument, nonHumanIdentityNameMaxRunes)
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

// checkNonHumanIdentityCapacity refuses when owner already holds the per-owner
// cap. The count and the write that follows are separate statements, so two
// racing requests can each pass it: the cap bounds an owner's non-human
// identities, and the per-caller rate limit bounds the race.
func (s *AuthService) checkNonHumanIdentityCapacity(ctx context.Context, ownerID string) error {
	n, err := s.repo(ctx).CountUsers(ctx, UserListFilter{IncludeNonHumanIdentities: true, IncludeAnonymous: true, OwnerUserID: ownerID})
	if err != nil {
		return fmt.Errorf("count owner's non-human identities: %w", err)
	}
	if n >= s.cfg.NonHumanIdentitiesPerOwnerLimit() {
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
// which defaults to the caller. Naming another owner requires a project admin,
// and that owner must be an active person in this project. An account a tenant
// manages may own non-human identities while it stands in its tenant
// (nonHumanIdentityOwnerStanding); one creating its own non-human identity
// must also ask from a session that has not ended (fenceManagedSession), so a
// token outliving a reset, suspension or removal makes none.
func (s *AuthService) CreateNonHumanIdentity(
	ctx context.Context, callerID string, signIn SessionSignIn, name, avatarURL, ownerUserID, ip, userAgent, clientRequestID string,
) (*User, error) {
	caller, isAdmin, err := s.nonHumanIdentityCaller(ctx, nonHumanIdentityOpCreate, callerID, "", ip, userAgent)
	if err != nil {
		return nil, err
	}
	if err := fenceManagedSession(ctx, s.repo(ctx), s.logger, caller, signIn, "create_non_human_identity"); err != nil {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpCreate, callerID, "", false, ip, userAgent,
			map[string]any{"step": "managed_session_fenced"})
		return nil, err
	}
	name, avatarURL, err = normalizeNonHumanIdentityProfile(name, avatarURL)
	if err != nil {
		return nil, err
	}
	repo := s.repo(ctx)
	owner := caller
	if id := strings.TrimSpace(ownerUserID); id != "" && id != caller.ID {
		if !isAdmin {
			s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpCreate, callerID, "", false, ip, userAgent,
				map[string]any{"step": "not_permitted"})
			return nil, fmt.Errorf("%w: %s", ErrPermissionDenied, nonHumanIdentityRefusalNotAllowed)
		}
		if owner, err = repo.GetUser(ctx, id); err != nil {
			return nil, fmt.Errorf("fetch owner: %w", err)
		}
	}
	if owner != caller {
		if err := s.nonHumanIdentityOwnerStanding(ctx, owner); err != nil {
			if isManagedStandingUnread(err) {
				s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpCreate, callerID, "", false, ip, userAgent,
					map[string]any{"step": "owner_standing_unread", "owner_user_id": strings.TrimSpace(ownerUserID)})
				return nil, err
			}
			s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpCreate, callerID, "", false, ip, userAgent,
				map[string]any{"step": "owner_not_eligible", "owner_user_id": strings.TrimSpace(ownerUserID)})
			return nil, errNonHumanIdentityOwnerNotEligible
		}
	} else if err := s.nonHumanIdentityOwnerStanding(ctx, owner); err != nil {
		step := "owner_not_eligible"
		if isManagedStandingUnread(err) {
			step = "owner_standing_unread"
		}
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpCreate, callerID, "", false, ip, userAgent,
			map[string]any{"step": step})
		return nil, err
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

	nonHumanIdentity, created, err := repo.CreateNonHumanIdentity(ctx, NonHumanIdentityCreation{
		CallerID: caller.ID, RequestID: clientRequestID,
		Fingerprint: nonHumanIdentityCreationFingerprint(name, avatarURL, owner.ID),
		NonHumanIdentity:       nonHumanIdentity, OwnerLimit: s.cfg.NonHumanIdentitiesPerOwnerLimit(),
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
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpCreate, callerID, "", false, ip, userAgent,
			map[string]any{"step": step, "owner_user_id": owner.ID, "has_request_id": clientRequestID != ""})
		return nil, fmt.Errorf("create non-human identity: %w", err)
	}

	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpCreate, callerID, nonHumanIdentity.ID, true, ip, userAgent,
		map[string]any{"owner_user_id": owner.ID, "replayed": !created})
	if created {
		s.emitNonHumanIdentityEvent(ctx, events.EventUserCreated, nonHumanIdentity)
	}
	return nonHumanIdentity, nil
}

// ListNonHumanIdentities returns the non-human identities ownerUserID owns,
// which defaults to the caller. Listing another owner's non-human identities
// requires a project admin; the owner need not exist, so an admin can find the
// non-human identities a deleted owner left.
func (s *AuthService) ListNonHumanIdentities(ctx context.Context, callerID, ownerUserID string) ([]*User, error) {
	caller, isAdmin, err := s.nonHumanIdentityCaller(ctx, nonHumanIdentityOpList, callerID, "", "", "")
	if err != nil {
		return nil, err
	}
	ownerID := strings.TrimSpace(ownerUserID)
	if ownerID == "" {
		ownerID = caller.ID
	}
	if ownerID != caller.ID {
		if !isAdmin {
			s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpList, callerID, ownerID, false, "", "",
				map[string]any{"step": "not_permitted"})
			return nil, fmt.Errorf("%w: %s", ErrPermissionDenied, nonHumanIdentityRefusalNotAllowed)
		}
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpList, callerID, ownerID, true, "", "", nil)
	}
	return listOwnedNonHumanIdentities(ctx, s.repo(ctx), ownerID)
}

// UpdateNonHumanIdentity replaces a non-human identity's display name and
// avatar URL.
func (s *AuthService) UpdateNonHumanIdentity(
	ctx context.Context, callerID, nonHumanIdentityID, name, avatarURL, ip, userAgent string,
) (*User, error) {
	nonHumanIdentity, err := s.authorizeNonHumanIdentityAction(ctx, nonHumanIdentityOpUpdate, callerID, nonHumanIdentityID, ip, userAgent)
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
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpUpdate, callerID, nonHumanIdentity.ID, true, ip, userAgent, nil)
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// TransferNonHumanIdentity offers a non-human identity to another owner: an
// active person in this project. Ownership does not change here. The offer is
// recorded as the non-human identity's pending owner, and the non-human
// identity stays with its current owner, usable under their standing, until
// the recipient accepts it (AcceptNonHumanIdentityTransfer) or declines it, or
// the owner or a project admin cancels it. A new offer replaces an earlier
// one. The per-owner cap is checked when the recipient accepts, not here,
// because the recipient's count can change in between.
//
// The one exception is an orphan: a non-human identity whose owner no longer
// exists. Nobody is left to make or take part in the handover, so a project
// admin's transfer of an orphan takes effect at once, under the recipient's
// cap.
//
// Transferring to the current owner is a no-op and leaves any pending offer
// as it is.
//
// The recipient keeps the non-human identity, and whatever it may do, for
// good, so a session a recovery hold binds, or whose recovery email is gone,
// may offer none (refuseHeldSession).
func (s *AuthService) TransferNonHumanIdentity(
	ctx context.Context, callerID string, signIn SessionSignIn, nonHumanIdentityID, newOwnerID, ip, userAgent string,
) (*User, error) {
	if err := s.refuseHeldSession(ctx, callerID, signIn); err != nil {
		return nil, err
	}
	nonHumanIdentity, err := s.authorizeNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	newOwnerID = strings.TrimSpace(newOwnerID)
	if newOwnerID == "" {
		return nil, fmt.Errorf("%w: new_owner_user_id is required", ErrInvalidArgument)
	}
	if newOwnerID == nonHumanIdentity.OwnerUserID {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity.ID, true, ip, userAgent,
			map[string]any{"owner_user_id": newOwnerID, "unchanged": true})
		return nonHumanIdentity, nil
	}
	repo := s.repo(ctx)
	newOwner, err := repo.GetUser(ctx, newOwnerID)
	if err != nil {
		return nil, fmt.Errorf("fetch new owner: %w", err)
	}
	if err := s.nonHumanIdentityOwnerStanding(ctx, newOwner); err != nil {
		if isManagedStandingUnread(err) {
			s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity.ID, false, ip, userAgent,
				map[string]any{"step": "owner_standing_unread", "owner_user_id": newOwner.ID})
			return nil, err
		}
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity.ID, false, ip, userAgent,
			map[string]any{"step": "owner_not_eligible"})
		return nil, errNonHumanIdentityOwnerNotEligible
	}
	orphan, err := s.isOrphanNonHumanIdentity(ctx, nonHumanIdentity)
	if err != nil {
		return nil, err
	}
	// authorizeNonHumanIdentityAction admitted the caller as the owner or an
	// admin; an orphan has no owner, so only an admin reaches this branch.
	if orphan {
		return s.reassignOrphanNonHumanIdentity(ctx, callerID, nonHumanIdentity, newOwner.ID, ip, userAgent)
	}
	now := s.nowMs()
	if err := s.setNonHumanIdentityOwnership(ctx, nonHumanIdentityOpTransferRequest, callerID, nonHumanIdentity, nonHumanIdentity.OwnerUserID, newOwner.ID, now, ip, userAgent); err != nil {
		return nil, err
	}
	replaced := nonHumanIdentity.PendingOwnerUserID
	nonHumanIdentity.PendingOwnerUserID, nonHumanIdentity.UpdatedAt = newOwner.ID, time.UnixMilli(now)
	details := map[string]any{"owner_user_id": nonHumanIdentity.OwnerUserID, "pending_owner_user_id": newOwner.ID}
	if replaced != "" && replaced != newOwner.ID {
		details["replaced_pending_owner_user_id"] = replaced
	}
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransferRequest, callerID, nonHumanIdentity.ID, true, ip, userAgent, details)
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// isOrphanNonHumanIdentity reports whether the non-human identity's owner no
// longer exists as a person in this project. A suspended or deletion-scheduled
// owner still exists (and may come back), so their non-human identities are
// not orphans.
func (s *AuthService) isOrphanNonHumanIdentity(ctx context.Context, nonHumanIdentity *User) (bool, error) {
	if nonHumanIdentity.OwnerUserID == "" {
		return true, nil
	}
	owner, err := s.repo(ctx).GetUser(ctx, nonHumanIdentity.OwnerUserID)
	if err != nil {
		return false, fmt.Errorf("fetch non-human identity owner: %w", err)
	}
	return !isPermanentPerson(owner), nil
}

// reassignOrphanNonHumanIdentity gives an orphaned non-human identity to
// newOwnerID at once. It clears any pending offer and ends the non-human
// identity's sessions, so nothing set up before the reassignment acts under
// the new owner's standing.
func (s *AuthService) reassignOrphanNonHumanIdentity(
	ctx context.Context, callerID string, nonHumanIdentity *User, newOwnerID, ip, userAgent string,
) (*User, error) {
	if err := s.checkNonHumanIdentityCapacity(ctx, newOwnerID); err != nil {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity.ID, false, ip, userAgent,
			map[string]any{"step": "limit_reached", "owner_user_id": newOwnerID})
		return nil, err
	}
	repo := s.repo(ctx)
	now := s.nowMs()
	if err := s.setNonHumanIdentityOwnership(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity, newOwnerID, "", now, ip, userAgent); err != nil {
		return nil, err
	}
	if err := revokeAllUserSessions(ctx, repo, nonHumanIdentity.ID, now); err != nil {
		return nil, fmt.Errorf("transfer non-human identity: %w", err)
	}
	previous := nonHumanIdentity.OwnerUserID
	nonHumanIdentity.OwnerUserID, nonHumanIdentity.PendingOwnerUserID, nonHumanIdentity.UpdatedAt = newOwnerID, "", time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity.ID, true, ip, userAgent,
		map[string]any{"previous_owner_user_id": previous, "owner_user_id": newOwnerID, "orphan": true})
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// setNonHumanIdentityOwnership writes the non-human identity's owner and
// pending owner only while the non-human identity is still owned by the owner
// the caller was authorized against. When the owner changed in between (an
// offer accepted concurrently), the write is refused with the uniform refusal:
// the caller's authority came from an owner the non-human identity no longer
// has.
func (s *AuthService) setNonHumanIdentityOwnership(
	ctx context.Context, op nonHumanIdentityOperation, callerID string, nonHumanIdentity *User, ownerID, pendingOwnerID string, now int64, ip, userAgent string,
) error {
	ok, err := s.repo(ctx).SetNonHumanIdentityOwnership(ctx, nonHumanIdentity.ID, nonHumanIdentity.OwnerUserID, ownerID, pendingOwnerID, now)
	if err != nil {
		return fmt.Errorf("write non-human identity owner: %w", err)
	}
	if !ok {
		s.auditNonHumanIdentityAction(ctx, op, callerID, nonHumanIdentity.ID, false, ip, userAgent,
			map[string]any{"step": "owner_changed"})
		return fmt.Errorf("%w: %s", ErrPermissionDenied, nonHumanIdentityRefusalNotAllowed)
	}
	return nil
}

// pendingTransferTo resolves a non-human identity offered to the caller. Every
// other case (no such non-human identity, not a non-human identity, no offer,
// an offer to someone else) gets the identical ErrPermissionDenied, so the
// recipient operations are not an enumeration oracle either. A project admin
// cannot answer an offer on someone else's behalf: consent is the recipient's.
func (s *AuthService) pendingTransferTo(
	ctx context.Context, op nonHumanIdentityOperation, callerID, nonHumanIdentityID, ip, userAgent string,
) (*User, *User, error) {
	nonHumanIdentityID = strings.TrimSpace(nonHumanIdentityID)
	caller, _, err := s.nonHumanIdentityCaller(ctx, op, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return nil, nil, err
	}
	if nonHumanIdentityID == "" {
		return nil, nil, fmt.Errorf("%w: non_human_identity_id is required", ErrInvalidArgument)
	}
	nonHumanIdentity, err := s.repo(ctx).GetUser(ctx, nonHumanIdentityID)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch non-human identity: %w", err)
	}
	if !nonHumanIdentity.IsNonHumanIdentity() || nonHumanIdentity.PendingOwnerUserID == "" || nonHumanIdentity.PendingOwnerUserID != caller.ID {
		s.auditNonHumanIdentityAction(ctx, op, callerID, nonHumanIdentityID, false, ip, userAgent,
			map[string]any{"step": "not_permitted"})
		return nil, nil, fmt.Errorf("%w: %s", ErrPermissionDenied, nonHumanIdentityRefusalNotAllowed)
	}
	return caller, nonHumanIdentity, nil
}

// settleNonHumanIdentityTransfer applies the recipient's or the sender's
// answer to an offer as one conditional write. It fails with the uniform
// refusal when the offer changed since it was read (cancelled, replaced or
// answered by a concurrent request), so an answer never lands on an offer it
// did not see.
func (s *AuthService) settleNonHumanIdentityTransfer(
	ctx context.Context, op nonHumanIdentityOperation, callerID string, nonHumanIdentity *User, accept bool, now int64, ip, userAgent string,
) error {
	ok, err := s.repo(ctx).SettleNonHumanIdentityTransfer(ctx, nonHumanIdentity.ID, nonHumanIdentity.PendingOwnerUserID, accept, now)
	if err != nil {
		return fmt.Errorf("settle non-human identity transfer: %w", err)
	}
	if !ok {
		s.auditNonHumanIdentityAction(ctx, op, callerID, nonHumanIdentity.ID, false, ip, userAgent,
			map[string]any{"step": "offer_changed"})
		return fmt.Errorf("%w: %s", ErrPermissionDenied, nonHumanIdentityRefusalNotAllowed)
	}
	return nil
}

// AcceptNonHumanIdentityTransfer takes ownership of a non-human identity
// offered to the caller, under the caller's per-owner cap. The non-human
// identity's sessions end, so nothing the previous owner set up keeps acting
// under the new owner's standing.
func (s *AuthService) AcceptNonHumanIdentityTransfer(ctx context.Context, callerID, nonHumanIdentityID, ip, userAgent string) (*User, error) {
	caller, nonHumanIdentity, err := s.pendingTransferTo(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	if err := s.nonHumanIdentityOwnerStanding(ctx, caller); err != nil {
		if isManagedStandingUnread(err) {
			s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity.ID, false, ip, userAgent,
				map[string]any{"step": "owner_standing_unread", "owner_user_id": caller.ID})
			return nil, err
		}
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity.ID, false, ip, userAgent,
			map[string]any{"step": "owner_not_eligible", "owner_user_id": caller.ID})
		return nil, errNonHumanIdentityOwnerNotEligible
	}
	if err := s.checkNonHumanIdentityCapacity(ctx, caller.ID); err != nil {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity.ID, false, ip, userAgent,
			map[string]any{"step": "limit_reached", "owner_user_id": caller.ID})
		return nil, err
	}
	now := s.nowMs()
	if err := s.settleNonHumanIdentityTransfer(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity, true, now, ip, userAgent); err != nil {
		return nil, err
	}
	if err := revokeAllUserSessions(ctx, s.repo(ctx), nonHumanIdentity.ID, now); err != nil {
		return nil, fmt.Errorf("transfer non-human identity: %w", err)
	}
	previous := nonHumanIdentity.OwnerUserID
	nonHumanIdentity.OwnerUserID, nonHumanIdentity.PendingOwnerUserID, nonHumanIdentity.UpdatedAt = caller.ID, "", time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransfer, callerID, nonHumanIdentity.ID, true, ip, userAgent,
		map[string]any{"previous_owner_user_id": previous, "owner_user_id": caller.ID})
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// DeclineNonHumanIdentityTransfer refuses a non-human identity offered to the
// caller. The non-human identity stays with its owner.
func (s *AuthService) DeclineNonHumanIdentityTransfer(ctx context.Context, callerID, nonHumanIdentityID, ip, userAgent string) (*User, error) {
	_, nonHumanIdentity, err := s.pendingTransferTo(ctx, nonHumanIdentityOpTransferDecline, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	now := s.nowMs()
	if err := s.settleNonHumanIdentityTransfer(ctx, nonHumanIdentityOpTransferDecline, callerID, nonHumanIdentity, false, now, ip, userAgent); err != nil {
		return nil, err
	}
	declined := nonHumanIdentity.PendingOwnerUserID
	nonHumanIdentity.PendingOwnerUserID, nonHumanIdentity.UpdatedAt = "", time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransferDecline, callerID, nonHumanIdentity.ID, true, ip, userAgent,
		map[string]any{"owner_user_id": nonHumanIdentity.OwnerUserID, "pending_owner_user_id": declined})
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// CancelNonHumanIdentityTransfer withdraws a non-human identity's pending
// offer. The owner and a project admin may cancel; a non-human identity with
// no offer is returned as it is.
func (s *AuthService) CancelNonHumanIdentityTransfer(ctx context.Context, callerID, nonHumanIdentityID, ip, userAgent string) (*User, error) {
	nonHumanIdentity, err := s.authorizeNonHumanIdentityAction(ctx, nonHumanIdentityOpTransferCancel, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	if nonHumanIdentity.PendingOwnerUserID == "" {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransferCancel, callerID, nonHumanIdentity.ID, true, ip, userAgent,
			map[string]any{"unchanged": true})
		return nonHumanIdentity, nil
	}
	now := s.nowMs()
	if err := s.settleNonHumanIdentityTransfer(ctx, nonHumanIdentityOpTransferCancel, callerID, nonHumanIdentity, false, now, ip, userAgent); err != nil {
		return nil, err
	}
	cancelled := nonHumanIdentity.PendingOwnerUserID
	nonHumanIdentity.PendingOwnerUserID, nonHumanIdentity.UpdatedAt = "", time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpTransferCancel, callerID, nonHumanIdentity.ID, true, ip, userAgent,
		map[string]any{"owner_user_id": nonHumanIdentity.OwnerUserID, "pending_owner_user_id": cancelled})
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nonHumanIdentity, nil
}

// ListIncomingNonHumanIdentityTransfers returns the non-human identities
// offered to the caller and not yet answered. It lists only the caller's own
// offers, so it is not logged, like an owner listing their own non-human
// identities.
func (s *AuthService) ListIncomingNonHumanIdentityTransfers(ctx context.Context, callerID string) ([]*User, error) {
	caller, _, err := s.nonHumanIdentityCaller(ctx, nonHumanIdentityOpList, callerID, "", "", "")
	if err != nil {
		return nil, err
	}
	return listNonHumanIdentities(ctx, s.repo(ctx), UserListFilter{PendingOwnerUserID: caller.ID})
}

// DeactivateNonHumanIdentity suspends a non-human identity and ends its
// sessions at once. It is reversible with ReactivateNonHumanIdentity.
// Deactivating a deactivated non-human identity re-runs the session cut (the
// status write and the cut are separate statements, so an earlier attempt may
// have stored one and not the other).
func (s *AuthService) DeactivateNonHumanIdentity(ctx context.Context, callerID, nonHumanIdentityID, reason, ip, userAgent string) error {
	nonHumanIdentity, err := s.authorizeNonHumanIdentityAction(ctx, nonHumanIdentityOpDeactivate, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return err
	}
	repo := s.repo(ctx)
	now := s.nowMs()
	status := strings.ToLower(nonHumanIdentity.Status)
	switch {
	case status == StatusDeactivated:
		if err := revokeAllUserSessions(ctx, repo, nonHumanIdentity.ID, now); err != nil {
			return fmt.Errorf("deactivate non-human identity: %w", err)
		}
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpDeactivate, callerID, nonHumanIdentity.ID, true, ip, userAgent,
			map[string]any{"reason": reason, "unchanged": true})
		return nil
	case !isActiveStatus(status):
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpDeactivate, callerID, nonHumanIdentity.ID, false, ip, userAgent,
			map[string]any{"step": "non_human_identity_status", "status": nonHumanIdentity.Status})
		return fmt.Errorf("%w: non-human identity is %s", ErrAccountNotActive, nonHumanIdentity.Status)
	}
	if err := repo.UpdateUser(ctx, nonHumanIdentity.ID, map[string]any{
		"status":     StatusDeactivated,
		"updated_at": now,
	}); err != nil {
		return fmt.Errorf("deactivate non-human identity: %w", err)
	}
	if err := revokeAllUserSessions(ctx, repo, nonHumanIdentity.ID, now); err != nil {
		return fmt.Errorf("deactivate non-human identity: %w", err)
	}
	nonHumanIdentity.Status, nonHumanIdentity.UpdatedAt = StatusDeactivated, time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpDeactivate, callerID, nonHumanIdentity.ID, true, ip, userAgent,
		map[string]any{"reason": reason})
	s.emitNonHumanIdentityEvent(ctx, events.EventUserDeactivated, nonHumanIdentity)
	return nil
}

// ReactivateNonHumanIdentity returns a deactivated non-human identity to
// active. An active non-human identity is left as it is. It does not make the
// non-human identity usable on its own: a non-human identity whose owner is
// not active stays unusable until the owner is.
func (s *AuthService) ReactivateNonHumanIdentity(ctx context.Context, callerID, nonHumanIdentityID, ip, userAgent string) error {
	nonHumanIdentity, err := s.authorizeNonHumanIdentityAction(ctx, nonHumanIdentityOpReactivate, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return err
	}
	status := strings.ToLower(nonHumanIdentity.Status)
	switch {
	case isActiveStatus(status):
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpReactivate, callerID, nonHumanIdentity.ID, true, ip, userAgent,
			map[string]any{"unchanged": true})
		return nil
	case status != StatusDeactivated:
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpReactivate, callerID, nonHumanIdentity.ID, false, ip, userAgent,
			map[string]any{"step": "non_human_identity_status", "status": nonHumanIdentity.Status})
		return fmt.Errorf("%w: non-human identity is %s", ErrAccountNotActive, nonHumanIdentity.Status)
	}
	if err := s.reactivationOwnerStands(ctx, callerID, nonHumanIdentity, ip, userAgent); err != nil {
		return err
	}
	now := s.nowMs()
	if err := s.repo(ctx).UpdateUser(ctx, nonHumanIdentity.ID, map[string]any{
		"status":     StatusActive,
		"updated_at": now,
	}); err != nil {
		return fmt.Errorf("reactivate non-human identity: %w", err)
	}
	nonHumanIdentity.Status, nonHumanIdentity.UpdatedAt = StatusActive, time.UnixMilli(now)
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpReactivate, callerID, nonHumanIdentity.ID, true, ip, userAgent, nil)
	s.emitNonHumanIdentityEvent(ctx, events.EventUserUpdated, nonHumanIdentity)
	return nil
}

// reactivationOwnerStands refuses to reactivate a non-human identity whose
// owner does not stand behind it (nonHumanIdentityOwnerStanding): a managed
// owner that is suspended, removed or unset-up, or an owner that is not
// active, gets no non-human identity back. An orphan, whose owner is gone, is
// left to the admin, as it holds no session either way. A standing that cannot
// be read is refused with that error, so the caller may retry.
func (s *AuthService) reactivationOwnerStands(ctx context.Context, callerID string, nonHumanIdentity *User, ip, userAgent string) error {
	if nonHumanIdentity.OwnerUserID == "" {
		return nil
	}
	owner, err := s.repo(ctx).GetUser(ctx, nonHumanIdentity.OwnerUserID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("fetch non-human identity owner: %w", err)
	}
	if !isPermanentPerson(owner) {
		return nil
	}
	err = s.nonHumanIdentityOwnerStanding(ctx, owner)
	if err == nil {
		return nil
	}
	if isManagedStandingUnread(err) {
		s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpReactivate, callerID, nonHumanIdentity.ID, false, ip, userAgent,
			map[string]any{"step": "owner_standing_unread", "owner_user_id": owner.ID})
		return err
	}
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpReactivate, callerID, nonHumanIdentity.ID, false, ip, userAgent,
		map[string]any{"step": "owner_not_eligible", "owner_user_id": owner.ID})
	return errNonHumanIdentityOwnerNotActive
}

// DeleteNonHumanIdentity erases a non-human identity through the same
// hard-delete cascade the admin DeleteUser RPC runs (the injected
// AccountPurger), which ends its sessions first and emits user.deactivated and
// user.deleted.
func (s *AuthService) DeleteNonHumanIdentity(ctx context.Context, callerID, nonHumanIdentityID, ip, userAgent string) error {
	nonHumanIdentity, err := s.authorizeNonHumanIdentityAction(ctx, nonHumanIdentityOpDelete, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return err
	}
	if s.purger == nil {
		return fmt.Errorf("%w: account erasure is not wired on this deployment", ErrServiceUnavailable)
	}
	if err := s.purger.PurgeAccount(ctx, callerID, nonHumanIdentity); err != nil {
		return fmt.Errorf("delete non-human identity: %w", err)
	}
	s.auditNonHumanIdentityAction(ctx, nonHumanIdentityOpDelete, callerID, nonHumanIdentity.ID, true, ip, userAgent, nil)
	return nil
}

// RevokeUserAccess ends a user's access at once: it revokes their sessions and
// refresh tokens and those of every non-human identity they own, so a change
// to the user's standing (deactivation, a scheduled or completed deletion)
// takes effect for the non-human identities too, rather than at their next
// refresh. A credential change, which leaves the owner's standing intact, uses
// revokeAllUserSessions and leaves the non-human identities alone.
//
// Exported so the inbound SCIM server deprovisions through the same
// implementation as the admin and self-service paths.
func RevokeUserAccess(ctx context.Context, repo Repository, userID string, nowMs int64) error {
	if err := revokeAllUserSessions(ctx, repo, userID, nowMs); err != nil {
		return err
	}
	nonHumanIdentities, err := listOwnedNonHumanIdentities(ctx, repo, userID)
	if err != nil {
		return err
	}
	for _, a := range nonHumanIdentities {
		if err := revokeAllUserSessions(ctx, repo, a.ID, nowMs); err != nil {
			return fmt.Errorf("revoke owned non-human identity: %w", err)
		}
	}
	return nil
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
	filter.IncludeNonHumanIdentities, filter.IncludeAnonymous, filter.Limit = true, true, MaxUserListLimit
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
