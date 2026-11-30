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

// ── Non-human identities: the accounts ──────────────────────────────────
//
// A non-human identity (an agent account) is an account that is not a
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
// standing and admission do not reach the identity's own sessions. They
// stay on the delegated path alone (agent_oauth.go), where the identity
// borrows a human's authority and the human must still have it.
//
// Who may act on an identity is decided at one chokepoint,
// authorizeNonHumanIdentity: its owner, a project admin, or the operator.

const (
	// UserKindPerson is the kind of every account a human signs in to.
	UserKindPerson = "person"
	// UserKindAgent is the kind of a non-human identity.
	UserKindAgent = "agent"
)

// IsAgent reports whether u is a non-human identity.
func (u *User) IsAgent() bool { return u != nil && u.Kind == UserKindAgent }

const (
	// agentNameMaxRunes bounds an agent's display name.
	agentNameMaxRunes = 200
	// agentAvatarURLMaxBytes bounds an agent's avatar URL.
	agentAvatarURLMaxBytes         = 2048
	agentCreationKeyMaxBytes       = 128
	agentCreationFingerprintDomain = "agent-create-v1"
)

var (
	// ErrAgentsDisabled is returned by every operation on non-human
	// identities when the deployment has not turned them on
	// (GATEWAY_AGENTS_ENABLED). Mapped to CodeFailedPrecondition.
	ErrAgentsDisabled = errors.New("agent accounts are not enabled on this server")
	// ErrAgentSignIn is returned when a human's sign-in, or a refresh-token
	// session, resolves to a non-human identity. Mapped to
	// CodePermissionDenied.
	ErrAgentSignIn = errors.New("agent accounts cannot sign in")
	// ErrAgentCredential is returned when a sign-in credential would be
	// attached to an agent account. Mapped to CodeFailedPrecondition.
	ErrAgentCredential = errors.New("agent accounts hold no sign-in credentials")
	// ErrAgentLimitReached is returned when an owner already holds the
	// project's non_human_identities.max_per_owner. Mapped to
	// CodeResourceExhausted.
	ErrAgentLimitReached = errors.New("the owner already holds the maximum number of agent accounts")
	// errAgentOwnerNotEligible is the one message every refused owner
	// carries, so the answer does not say which check failed.
	errAgentOwnerNotEligible = fmt.Errorf("%w: the owner must be an active person account in this project", ErrInvalidArgument)
	// errAgentOwnerNotActive is the refusal of an owner who may not stand
	// behind an agent: not an active permanent person.
	errAgentOwnerNotActive = fmt.Errorf("%w: the agent's owner is not active", ErrAccountNotActive)
)

// agentRefusalNotAllowed is the ONE message every unauthorized agent
// operation carries, whether the agent exists or not.
const agentRefusalNotAllowed = "caller may not manage this agent"

// agentOperation is one agent management operation, named by the audit
// event it emits on success and on refusal.
type agentOperation struct {
	event audit.EventType
	// read marks an operation that changes nothing, which a session a
	// recovery hold binds may still make.
	read bool
}

var (
	agentOpCreate   = agentOperation{event: audit.EventAgentCreated}
	agentOpUpdate   = agentOperation{event: audit.EventAgentUpdated}
	agentOpTransfer = agentOperation{event: audit.EventAgentTransferred}
	// The offer, decline and cancel steps of a transfer; the transfer
	// itself (an accepted offer, or an orphan reassigned) is agentOpTransfer.
	agentOpTransferRequest = agentOperation{event: audit.EventAgentTransferRequested}
	agentOpTransferDecline = agentOperation{event: audit.EventAgentTransferDeclined}
	agentOpTransferCancel  = agentOperation{event: audit.EventAgentTransferCancelled}
	agentOpDeactivate      = agentOperation{event: audit.EventAgentDeactivated}
	agentOpReactivate      = agentOperation{event: audit.EventAgentReactivated}
	agentOpDelete          = agentOperation{event: audit.EventAgentDeleted}
	agentOpList            = agentOperation{event: audit.EventAgentsListed, read: true}
)

// auditAgentAction records one operation on a non-human identity, with the
// caller as actor. Refusals carry the failing step, so probing someone
// else's identity shows in the trail.
func (s *AuthService) auditAgentAction(
	ctx context.Context, op agentOperation, c NonHumanIdentityCaller, targetID string, ok bool, details map[string]any,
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

// isPermanentPerson reports whether u is a person who may take part in
// agent management at all: not an agent, not anonymous (the retention sweep
// would orphan what it owns), not merged away.
func isPermanentPerson(u *User) bool {
	return u != nil && !u.IsAgent() && !u.IsAnonymous && u.MergedIntoUserID == ""
}

// isActivePerson reports whether u is a permanent person whose account is
// active: who may own an agent, and, with a verified email, a tenant.
func isActivePerson(u *User) bool {
	return isPermanentPerson(u) && isActiveStatus(u.Status)
}

// isEligibleAgentOwner reports whether u may own a non-human identity: an
// active permanent person. The same rule backs creation, transfer, an
// offer's acceptance, an orphan's reassignment and delegated access, so an
// identity is never handed to an account that may not answer for it; an
// account a tenant manages must also stand in its tenant
// (agentOwnerStanding).
func isEligibleAgentOwner(u *User) bool {
	return isActivePerson(u)
}

// refuseAgentSignIn is the interactive sign-in refusal, run at the sign-in
// chokepoint before any state is touched.
func (s *AuthService) refuseAgentSignIn(ctx context.Context, user *User, ip, userAgent string) error {
	if !user.IsAgent() {
		return nil
	}
	s.audit.Log(ctx, audit.EventAgentSignInRefused,
		audit.WithActor(user.ID), audit.WithTarget(user.ID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(false))
	return ErrAgentSignIn
}

// normalizeAgentProfile trims and validates an agent's name and avatar URL.
func normalizeAgentProfile(name, avatarURL string) (string, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", fmt.Errorf("%w: name is required", ErrInvalidArgument)
	}
	if utf8.RuneCountInString(name) > agentNameMaxRunes {
		return "", "", fmt.Errorf("%w: name is longer than %d characters", ErrInvalidArgument, agentNameMaxRunes)
	}
	avatarURL = strings.TrimSpace(avatarURL)
	if avatarURL == "" {
		return name, "", nil
	}
	if len(avatarURL) > agentAvatarURLMaxBytes {
		return "", "", fmt.Errorf("%w: avatar_url is longer than %d bytes", ErrInvalidArgument, agentAvatarURLMaxBytes)
	}
	u, err := url.Parse(avatarURL)
	// https only: other people's clients fetch it, and a plain-http fetch
	// would hand the viewer's address to whoever chose the URL in the clear.
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", "", fmt.Errorf("%w: avatar_url must be an absolute https URL", ErrInvalidArgument)
	}
	return name, avatarURL, nil
}

// checkAgentCapacity refuses when owner already holds the project's
// per-owner cap. The count and the write that follows are separate
// statements, so two racing requests can each pass it: the cap bounds an
// owner's identities, and the per-caller rate limit bounds the race.
func (s *AuthService) checkAgentCapacity(ctx context.Context, ownerID string) error {
	n, err := s.repo(ctx).CountUsers(ctx, UserListFilter{Kinds: UserKindsNonHuman, IncludeAnonymous: true, OwnerUserID: ownerID})
	if err != nil {
		return fmt.Errorf("count owner's agents: %w", err)
	}
	if n >= nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).maxPerOwner() {
		return ErrAgentLimitReached
	}
	return nil
}

// emitAgentEvent publishes a lifecycle event for an agent.
func (s *AuthService) emitAgentEvent(ctx context.Context, t events.EventType, agent *User) {
	EmitUserEvent(ctx, s.publisher, s.logger, s.projectID(ctx), s.tenantID(ctx), t, agent)
}

// CreateAgent creates a non-human identity owned by ownerUserID, which
// defaults to a human caller. Naming another owner takes a project admin or
// the operator, who must name one; the owner must be an active person of
// the project. Where the project's who_may_create is admins, only a project
// admin or the operator creates one. An account a tenant manages may own
// identities while it stands in its tenant (agentOwnerStanding); one
// creating its own must also ask from a session that has not ended
// (fenceManagedSession), so a token outliving a reset, suspension or removal
// makes none.
func (s *AuthService) CreateAgent(ctx context.Context, c NonHumanIdentityCaller, name, avatarURL, ownerUserID, clientRequestID string) (*User, error) {
	authority, err := s.admitNonHumanIdentityCaller(ctx, agentOpCreate, c, "")
	if err != nil {
		return nil, err
	}
	refuse := func(step string, err error, details map[string]any) (*User, error) {
		if details == nil {
			details = map[string]any{}
		}
		details["step"] = step
		s.auditAgentAction(ctx, agentOpCreate, c, "", false, details)
		return nil, err
	}
	if !authority.admin && nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).whoMayCreate() == NonHumanIdentityCreatorsAdmins {
		return refuse("admins_only", errNonHumanIdentityRefused, nil)
	}
	if authority.account != nil {
		if err := fenceManagedSession(ctx, s.repo(ctx), s.logger, authority.account, c.SignIn, "create_agent"); err != nil {
			return refuse("managed_session_fenced", err, nil)
		}
	}
	name, avatarURL, err = normalizeAgentProfile(name, avatarURL)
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
	if err := s.agentOwnerStanding(ctx, owner); err != nil {
		step, refusal := "owner_not_eligible", error(errAgentOwnerNotEligible)
		if isManagedStandingUnread(err) {
			step, refusal = "owner_standing_unread", err
		} else if authority.account != nil && owner.ID == authority.account.ID {
			refusal = err
		}
		return refuse(step, refusal, map[string]any{"owner_user_id": owner.ID})
	}
	if err := validateAgentCreationKey(clientRequestID); err != nil {
		return nil, err
	}
	now := time.UnixMilli(s.nowMs())
	agent := &User{
		Kind:        UserKindAgent,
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
	// are in its own namespace (AgentCreation.WithoutAccount).
	agent, created, err := s.repo(ctx).CreateAgent(ctx, AgentCreation{
		CallerID: c.creationCallerID(authority.account), RequestID: clientRequestID,
		Fingerprint: agentCreationFingerprint(name, avatarURL, owner.ID),
		Agent:       agent, OwnerLimit: nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).maxPerOwner(),
		CallerStanding: c.creationStanding(),
	})
	if err != nil {
		step := "storage_failed"
		switch {
		case errors.Is(err, ErrAgentLimitReached):
			step = "limit_reached"
		case errors.Is(err, ErrPermissionDenied):
			step = "authority_revoked"
		case errors.Is(err, ErrAlreadyExists):
			step = "request_id_conflict"
		}
		return refuse(step, fmt.Errorf("create agent: %w", err), map[string]any{"owner_user_id": owner.ID, "has_request_id": clientRequestID != ""})
	}
	s.auditAgentAction(ctx, agentOpCreate, c, agent.ID, true, map[string]any{"owner_user_id": owner.ID, "replayed": !created})
	if created {
		s.emitAgentEvent(ctx, events.EventUserCreated, agent)
	}
	return agent, nil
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
		return nil, errAgentOwnerNotEligible
	}
	if err != nil {
		return nil, fmt.Errorf("fetch owner: %w", err)
	}
	return owner, nil
}

// ListAgents returns the identities ownerUserID owns, which defaults to a
// human caller. Listing another owner's takes a project admin or the
// operator, who must name one; the owner need not exist, so an admin can
// find the identities a deleted owner left.
func (s *AuthService) ListAgents(ctx context.Context, c NonHumanIdentityCaller, ownerUserID string) ([]*User, error) {
	authority, err := s.admitNonHumanIdentityCaller(ctx, agentOpList, c, "")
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
			s.auditAgentAction(ctx, agentOpList, c, ownerID, false, map[string]any{"step": "not_permitted"})
			return nil, errNonHumanIdentityRefused
		}
		s.auditAgentAction(ctx, agentOpList, c, ownerID, true, nil)
	}
	return listOwnedAgents(ctx, s.repo(ctx), ownerID)
}

// GetAgent returns a non-human identity, for its owner, a project admin or
// the operator.
func (s *AuthService) GetAgent(ctx context.Context, c NonHumanIdentityCaller, agentID string) (*User, error) {
	_, agent, err := s.authorizeNonHumanIdentity(ctx, agentOpList, c, agentID)
	return agent, err
}

// UpdateAgent replaces an agent's display name and avatar URL.
func (s *AuthService) UpdateAgent(ctx context.Context, c NonHumanIdentityCaller, agentID, name, avatarURL string) (*User, error) {
	_, agent, err := s.authorizeNonHumanIdentity(ctx, agentOpUpdate, c, agentID)
	if err != nil {
		return nil, err
	}
	name, avatarURL, err = normalizeAgentProfile(name, avatarURL)
	if err != nil {
		return nil, err
	}
	now := s.nowMs()
	if err := s.repo(ctx).UpdateUser(ctx, agent.ID, map[string]any{
		"name":       name,
		"avatar_url": avatarURL,
		"updated_at": now,
	}); err != nil {
		return nil, fmt.Errorf("update agent: %w", err)
	}
	agent.Name, agent.AvatarURL, agent.UpdatedAt = name, avatarURL, time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpUpdate, c, agent.ID, true, nil)
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// TransferAgent offers an agent to another owner: an active person in this
// project. Ownership does not change here. The offer is recorded as the
// agent's pending owner, and the agent stays with its current owner until
// the recipient accepts it (AcceptAgentTransfer) or declines it, or the
// owner, a project admin or the operator cancels it. A new offer replaces an
// earlier one. The per-owner cap is checked when the recipient accepts, not
// here, because the recipient's count can change in between.
//
// The one exception is an orphan: an agent whose owner no longer exists.
// Nobody is left to make or take part in the handover, so a project admin's
// or the operator's transfer of an orphan takes effect at once, under the
// recipient's cap.
//
// Transferring to the current owner is a no-op and leaves any pending offer
// as it is.
//
// The recipient answers for the agent for good, so a human's session a
// recovery hold binds, or whose recovery email is gone, may offer none, and
// nobody may offer an identity whose role is above their own
// (mayExtendReach).
func (s *AuthService) TransferAgent(ctx context.Context, c NonHumanIdentityCaller, agentID, newOwnerID string) (*User, error) {
	authority, agent, err := s.authorizeNonHumanIdentity(ctx, agentOpTransfer, c, agentID)
	if err != nil {
		return nil, err
	}
	if err := s.requireReach(ctx, agentOpTransfer, authority, agent); err != nil {
		return nil, err
	}
	newOwnerID = strings.TrimSpace(newOwnerID)
	if newOwnerID == "" {
		return nil, fmt.Errorf("%w: new_owner_user_id is required", ErrInvalidArgument)
	}
	if newOwnerID == agent.OwnerUserID {
		s.auditAgentAction(ctx, agentOpTransfer, c, agent.ID, true, map[string]any{"owner_user_id": newOwnerID, "unchanged": true})
		return agent, nil
	}
	repo := s.repo(ctx)
	newOwner, err := repo.GetUser(ctx, newOwnerID)
	if err != nil {
		return nil, fmt.Errorf("fetch new owner: %w", err)
	}
	if err := s.agentOwnerStanding(ctx, newOwner); err != nil {
		if isManagedStandingUnread(err) {
			s.auditAgentAction(ctx, agentOpTransfer, c, agent.ID, false, map[string]any{"step": "owner_standing_unread", "owner_user_id": newOwner.ID})
			return nil, err
		}
		s.auditAgentAction(ctx, agentOpTransfer, c, agent.ID, false, map[string]any{"step": "owner_not_eligible"})
		return nil, errAgentOwnerNotEligible
	}
	orphan, err := s.isOrphanAgent(ctx, agent)
	if err != nil {
		return nil, err
	}
	// authorizeNonHumanIdentity admitted the caller as the owner, an admin
	// or the operator; an orphan has no owner, so only the last two reach
	// this branch.
	if orphan {
		return s.reassignOrphanAgent(ctx, c, agent, newOwner.ID)
	}
	now := s.nowMs()
	if err := s.setAgentOwnership(ctx, agentOpTransferRequest, c, agent, agent.OwnerUserID, newOwner.ID, now); err != nil {
		return nil, err
	}
	replaced := agent.PendingOwnerUserID
	agent.PendingOwnerUserID, agent.UpdatedAt = newOwner.ID, time.UnixMilli(now)
	details := map[string]any{"owner_user_id": agent.OwnerUserID, "pending_owner_user_id": newOwner.ID}
	if replaced != "" && replaced != newOwner.ID {
		details["replaced_pending_owner_user_id"] = replaced
	}
	s.auditAgentAction(ctx, agentOpTransferRequest, c, agent.ID, true, details)
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// isOrphanAgent reports whether the agent's owner no longer exists as a
// person in this project. A suspended or deletion-scheduled owner still
// exists (and may come back), so their agents are not orphans.
func (s *AuthService) isOrphanAgent(ctx context.Context, agent *User) (bool, error) {
	if agent.OwnerUserID == "" {
		return true, nil
	}
	owner, err := s.repo(ctx).GetUser(ctx, agent.OwnerUserID)
	if errors.Is(err, ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("fetch agent owner: %w", err)
	}
	return !isPermanentPerson(owner), nil
}

// reassignOrphanAgent gives an orphaned agent to newOwnerID at once. It
// clears any pending offer and ends the agent's sessions, so the identity
// starts anew under the owner who now answers for it.
func (s *AuthService) reassignOrphanAgent(ctx context.Context, c NonHumanIdentityCaller, agent *User, newOwnerID string) (*User, error) {
	if err := s.checkAgentCapacity(ctx, newOwnerID); err != nil {
		s.auditAgentAction(ctx, agentOpTransfer, c, agent.ID, false, map[string]any{"step": "limit_reached", "owner_user_id": newOwnerID})
		return nil, err
	}
	repo := s.repo(ctx)
	now := s.nowMs()
	if err := s.setAgentOwnership(ctx, agentOpTransfer, c, agent, newOwnerID, "", now); err != nil {
		return nil, err
	}
	if err := revokeAllUserSessions(ctx, repo, agent.ID, now); err != nil {
		return nil, fmt.Errorf("transfer agent: %w", err)
	}
	previous := agent.OwnerUserID
	agent.OwnerUserID, agent.PendingOwnerUserID, agent.UpdatedAt = newOwnerID, "", time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpTransfer, c, agent.ID, true, map[string]any{"previous_owner_user_id": previous, "owner_user_id": newOwnerID, "orphan": true})
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// setAgentOwnership writes the agent's owner and pending owner only while
// the agent is still owned by the owner the caller was authorized against.
// When the owner changed in between (an offer accepted concurrently), the
// write is refused with the uniform refusal: the caller's authority came
// from an owner the agent no longer has.
func (s *AuthService) setAgentOwnership(ctx context.Context, op agentOperation, c NonHumanIdentityCaller, agent *User, ownerID, pendingOwnerID string, now int64) error {
	ok, err := s.repo(ctx).SetAgentOwnership(ctx, agent.ID, agent.OwnerUserID, ownerID, pendingOwnerID, now)
	if err != nil {
		return fmt.Errorf("write agent owner: %w", err)
	}
	if !ok {
		s.auditAgentAction(ctx, op, c, agent.ID, false, map[string]any{"step": "owner_changed"})
		return errNonHumanIdentityRefused
	}
	return nil
}

// pendingTransferTo resolves an agent offered to the caller. Every other
// case (no such agent, not an agent, no offer, an offer to someone else)
// gets the identical refusal, so the recipient operations are not an
// enumeration oracle either. Neither a project admin nor the operator can
// answer an offer on someone else's behalf: consent is the recipient's.
func (s *AuthService) pendingTransferTo(ctx context.Context, op agentOperation, c NonHumanIdentityCaller, agentID string) (*User, *User, error) {
	agentID = strings.TrimSpace(agentID)
	authority, err := s.admitNonHumanIdentityCaller(ctx, op, c, agentID)
	if err != nil {
		return nil, nil, err
	}
	if authority.account == nil {
		return nil, nil, errNonHumanIdentityRefused
	}
	if agentID == "" {
		return nil, nil, fmt.Errorf("%w: agent_user_id is required", ErrInvalidArgument)
	}
	agent, err := s.repo(ctx).GetUser(ctx, agentID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, nil, fmt.Errorf("fetch agent: %w", err)
	}
	if !agent.IsAgent() || agent.PendingOwnerUserID == "" || agent.PendingOwnerUserID != authority.account.ID {
		s.auditAgentAction(ctx, op, c, agentID, false, map[string]any{"step": "not_permitted"})
		return nil, nil, errNonHumanIdentityRefused
	}
	return authority.account, agent, nil
}

// settleAgentTransfer applies the recipient's or the sender's answer to an
// offer as one conditional write. It fails with the uniform refusal when
// the offer changed since it was read (cancelled, replaced or answered by a
// concurrent request), so an answer never lands on an offer it did not see.
func (s *AuthService) settleAgentTransfer(ctx context.Context, op agentOperation, c NonHumanIdentityCaller, agent *User, accept bool, now int64) error {
	ok, err := s.repo(ctx).SettleAgentTransfer(ctx, agent.ID, agent.PendingOwnerUserID, accept, now)
	if err != nil {
		return fmt.Errorf("settle agent transfer: %w", err)
	}
	if !ok {
		s.auditAgentAction(ctx, op, c, agent.ID, false, map[string]any{"step": "offer_changed"})
		return errNonHumanIdentityRefused
	}
	return nil
}

// AcceptAgentTransfer takes ownership of an agent offered to the caller,
// under the caller's per-owner cap. The agent's sessions end, so the
// identity starts anew under the owner who now answers for it.
func (s *AuthService) AcceptAgentTransfer(ctx context.Context, c NonHumanIdentityCaller, agentID string) (*User, error) {
	caller, agent, err := s.pendingTransferTo(ctx, agentOpTransfer, c, agentID)
	if err != nil {
		return nil, err
	}
	if err := s.agentOwnerStanding(ctx, caller); err != nil {
		if isManagedStandingUnread(err) {
			s.auditAgentAction(ctx, agentOpTransfer, c, agent.ID, false, map[string]any{"step": "owner_standing_unread", "owner_user_id": caller.ID})
			return nil, err
		}
		s.auditAgentAction(ctx, agentOpTransfer, c, agent.ID, false, map[string]any{"step": "owner_not_eligible", "owner_user_id": caller.ID})
		return nil, errAgentOwnerNotEligible
	}
	if err := s.checkAgentCapacity(ctx, caller.ID); err != nil {
		s.auditAgentAction(ctx, agentOpTransfer, c, agent.ID, false, map[string]any{"step": "limit_reached", "owner_user_id": caller.ID})
		return nil, err
	}
	if err := s.requireReach(ctx, agentOpTransfer, nonHumanIdentityAuthority{NonHumanIdentityCaller: c, account: caller}, agent); err != nil {
		return nil, err
	}
	now := s.nowMs()
	if err := s.settleAgentTransfer(ctx, agentOpTransfer, c, agent, true, now); err != nil {
		return nil, err
	}
	if err := revokeAllUserSessions(ctx, s.repo(ctx), agent.ID, now); err != nil {
		return nil, fmt.Errorf("transfer agent: %w", err)
	}
	previous := agent.OwnerUserID
	agent.OwnerUserID, agent.PendingOwnerUserID, agent.UpdatedAt = caller.ID, "", time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpTransfer, c, agent.ID, true, map[string]any{"previous_owner_user_id": previous, "owner_user_id": caller.ID})
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// DeclineAgentTransfer refuses an agent offered to the caller. The agent
// stays with its owner.
func (s *AuthService) DeclineAgentTransfer(ctx context.Context, c NonHumanIdentityCaller, agentID string) (*User, error) {
	_, agent, err := s.pendingTransferTo(ctx, agentOpTransferDecline, c, agentID)
	if err != nil {
		return nil, err
	}
	now := s.nowMs()
	if err := s.settleAgentTransfer(ctx, agentOpTransferDecline, c, agent, false, now); err != nil {
		return nil, err
	}
	declined := agent.PendingOwnerUserID
	agent.PendingOwnerUserID, agent.UpdatedAt = "", time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpTransferDecline, c, agent.ID, true, map[string]any{"owner_user_id": agent.OwnerUserID, "pending_owner_user_id": declined})
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// CancelAgentTransfer withdraws an agent's pending offer. The owner, a
// project admin and the operator may cancel; an agent with no offer is
// returned as it is.
func (s *AuthService) CancelAgentTransfer(ctx context.Context, c NonHumanIdentityCaller, agentID string) (*User, error) {
	_, agent, err := s.authorizeNonHumanIdentity(ctx, agentOpTransferCancel, c, agentID)
	if err != nil {
		return nil, err
	}
	if agent.PendingOwnerUserID == "" {
		s.auditAgentAction(ctx, agentOpTransferCancel, c, agent.ID, true, map[string]any{"unchanged": true})
		return agent, nil
	}
	now := s.nowMs()
	if err := s.settleAgentTransfer(ctx, agentOpTransferCancel, c, agent, false, now); err != nil {
		return nil, err
	}
	cancelled := agent.PendingOwnerUserID
	agent.PendingOwnerUserID, agent.UpdatedAt = "", time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpTransferCancel, c, agent.ID, true, map[string]any{"owner_user_id": agent.OwnerUserID, "pending_owner_user_id": cancelled})
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// ListIncomingAgentTransfers returns the agents offered to the caller and
// not yet answered. It lists only the caller's own offers, so it is not
// logged, like an owner listing their own agents.
func (s *AuthService) ListIncomingAgentTransfers(ctx context.Context, c NonHumanIdentityCaller) ([]*User, error) {
	authority, err := s.admitNonHumanIdentityCaller(ctx, agentOpList, c, "")
	if err != nil {
		return nil, err
	}
	if authority.account == nil {
		return nil, errNonHumanIdentityRefused
	}
	return listAgents(ctx, s.repo(ctx), UserListFilter{PendingOwnerUserID: authority.account.ID})
}

// DeactivateAgent suspends an agent and ends its sessions at once. It is
// reversible with ReactivateAgent. Deactivating a deactivated agent re-runs
// the session cut (the status write and the cut are separate statements, so
// an earlier attempt may have stored one and not the other).
func (s *AuthService) DeactivateAgent(ctx context.Context, c NonHumanIdentityCaller, agentID, reason string) error {
	_, agent, err := s.authorizeNonHumanIdentity(ctx, agentOpDeactivate, c, agentID)
	if err != nil {
		return err
	}
	repo := s.repo(ctx)
	now := s.nowMs()
	status := strings.ToLower(agent.Status)
	switch {
	case status == StatusDeactivated:
		if err := revokeAllUserSessions(ctx, repo, agent.ID, now); err != nil {
			return fmt.Errorf("deactivate agent: %w", err)
		}
		s.auditAgentAction(ctx, agentOpDeactivate, c, agent.ID, true, map[string]any{"reason": reason, "unchanged": true})
		return nil
	case !isActiveStatus(status):
		s.auditAgentAction(ctx, agentOpDeactivate, c, agent.ID, false, map[string]any{"step": "agent_status", "status": agent.Status})
		return fmt.Errorf("%w: agent is %s", ErrAccountNotActive, agent.Status)
	}
	if err := repo.UpdateUser(ctx, agent.ID, map[string]any{
		"status":     StatusDeactivated,
		"updated_at": now,
	}); err != nil {
		return fmt.Errorf("deactivate agent: %w", err)
	}
	if err := revokeAllUserSessions(ctx, repo, agent.ID, now); err != nil {
		return fmt.Errorf("deactivate agent: %w", err)
	}
	agent.Status, agent.UpdatedAt = StatusDeactivated, time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpDeactivate, c, agent.ID, true, map[string]any{"reason": reason})
	s.emitAgentEvent(ctx, events.EventUserDeactivated, agent)
	return nil
}

// ReactivateAgent returns a deactivated agent to active. An active agent is
// left as it is. Its owner's standing does not matter: the owner answers for
// the identity and does not run it. The store starts the identity's
// dormancy period anew; an orphan reactivated without a transfer is
// suspended again once its grace has run.
func (s *AuthService) ReactivateAgent(ctx context.Context, c NonHumanIdentityCaller, agentID string) error {
	authority, agent, err := s.authorizeNonHumanIdentity(ctx, agentOpReactivate, c, agentID)
	if err != nil {
		return err
	}
	if err := s.requireReach(ctx, agentOpReactivate, authority, agent); err != nil {
		return err
	}
	status := strings.ToLower(agent.Status)
	switch {
	case isActiveStatus(status):
		s.auditAgentAction(ctx, agentOpReactivate, c, agent.ID, true, map[string]any{"unchanged": true})
		return nil
	case status != StatusDeactivated:
		s.auditAgentAction(ctx, agentOpReactivate, c, agent.ID, false, map[string]any{"step": "agent_status", "status": agent.Status})
		return fmt.Errorf("%w: agent is %s", ErrAccountNotActive, agent.Status)
	}
	now := s.nowMs()
	if err := s.repo(ctx).UpdateUser(ctx, agent.ID, map[string]any{
		"status":     StatusActive,
		"updated_at": now,
	}); err != nil {
		return fmt.Errorf("reactivate agent: %w", err)
	}
	agent.Status, agent.UpdatedAt = StatusActive, time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpReactivate, c, agent.ID, true, nil)
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return nil
}

// DeleteAgent erases an agent through the same hard-delete cascade the
// admin DeleteUser RPC runs (the injected AccountPurger), which ends its
// sessions first and emits user.deactivated and user.deleted.
func (s *AuthService) DeleteAgent(ctx context.Context, c NonHumanIdentityCaller, agentID string) error {
	_, agent, err := s.authorizeNonHumanIdentity(ctx, agentOpDelete, c, agentID)
	if err != nil {
		return err
	}
	if s.purger == nil {
		return fmt.Errorf("%w: account erasure is not wired on this deployment", ErrServiceUnavailable)
	}
	if err := s.purger.PurgeAccount(ctx, c.actorID(), agent); err != nil {
		return fmt.Errorf("delete agent: %w", err)
	}
	s.auditAgentAction(ctx, agentOpDelete, c, agent.ID, true, nil)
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

// listOwnedAgents returns every agent ownerID owns.
func listOwnedAgents(ctx context.Context, repo Repository, ownerID string) ([]*User, error) {
	return listAgents(ctx, repo, UserListFilter{OwnerUserID: ownerID})
}

// listAgents returns every agent matching filter (an owner or a pending
// owner), page by page: a merge can leave an account holding more than the
// per-owner cap, so no single page is assumed to be all of them.
func listAgents(ctx context.Context, repo Repository, filter UserListFilter) ([]*User, error) {
	// An agent is never anonymous; including anonymous accounts keeps the
	// query to the owner indexes alone.
	filter.Kinds, filter.IncludeAnonymous, filter.Limit = UserKindsNonHuman, true, MaxUserListLimit
	var out []*User
	for {
		filter.Offset = len(out)
		page, err := repo.ListUsers(ctx, filter)
		if err != nil {
			return nil, fmt.Errorf("list agents: %w", err)
		}
		out = append(out, page...)
		if len(page) < MaxUserListLimit {
			return out, nil
		}
	}
}
