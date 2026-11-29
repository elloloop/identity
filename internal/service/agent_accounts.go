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

// ── Agent accounts ──────────────────────────────────────────────────────
//
// An agent account is a non-human account (an assistant, a bot, an
// automation) that a person owns. It is a user row like any other — it has
// a stable id other records can name, a display name and an avatar — with
// two differences that everything below follows from:
//
//  1. It has no sign-in method. No password, passkey, provider identity,
//     email, phone, TOTP or username is ever attached to it, and every
//     interactive sign-in into it is refused at issueSignInTokens, the one
//     chokepoint every sign-in reaches, whatever credential a corrupt row
//     might hold.
//  2. Its standing is DERIVED from its owner's. An agent is usable only
//     while it is active AND its owner is an active person in the same
//     project. Suspending, scheduling for deletion or deleting the owner
//     makes every agent they own unusable at once, without a write to the
//     agents: the check runs wherever a token pair is issued, refresh
//     included, so it cannot be skipped by a path added later. A token an
//     agent gets outside a session (a delegated grant, a machine's exchange,
//     a non-human identity key's) is issued under admitAgentOwner, which
//     holds the owner to the same standing and to their whole admission.
//
// Who may act on an agent is the owner or a project admin — nothing else.
// Identity holds no notion of what an agent may do inside an application:
// that is the application's to decide.

const (
	// UserKindPerson is the kind of every account a human signs in to.
	UserKindPerson = "person"
	// UserKindAgent is the kind of a non-human account a person owns.
	UserKindAgent = "agent"
)

// IsAgent reports whether u is an agent account.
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
	// ErrAgentsDisabled is returned by every agent management operation when
	// the deployment has not turned agent accounts on
	// (GATEWAY_AGENTS_ENABLED). Mapped to CodeFailedPrecondition.
	ErrAgentsDisabled = errors.New("agent accounts are not enabled on this server")
	// ErrAgentSignIn is returned when an interactive sign-in resolves to an
	// agent account. Mapped to CodePermissionDenied.
	ErrAgentSignIn = errors.New("agent accounts cannot sign in")
	// ErrAgentCredential is returned when a sign-in credential would be
	// attached to an agent account. Mapped to CodeFailedPrecondition.
	ErrAgentCredential = errors.New("agent accounts hold no sign-in credentials")
	// ErrAgentLimitReached is returned when an owner already holds the
	// configured maximum number of agents (GATEWAY_AGENTS_MAX_PER_OWNER).
	// Mapped to CodeResourceExhausted.
	ErrAgentLimitReached = errors.New("the owner already holds the maximum number of agent accounts")
	// errAgentOwnerNotEligible is the one message every refused owner
	// carries, so the answer does not say which check failed.
	errAgentOwnerNotEligible = fmt.Errorf("%w: the owner must be an active person account in this project", ErrInvalidArgument)
	// errAgentOwnerNotActive is the standing refusal for an agent whose
	// owner may not hold a session.
	errAgentOwnerNotActive = fmt.Errorf("%w: the agent's owner is not active", ErrAccountNotActive)
)

// agentRefusalNotAllowed is the ONE message every unauthorized agent
// operation carries, whether the agent exists or not.
const agentRefusalNotAllowed = "caller may not manage this agent"

// agentOperation is one agent management operation, named by the audit
// event it emits on success and on refusal.
type agentOperation struct {
	event audit.EventType
}

var (
	agentOpCreate   = agentOperation{audit.EventAgentCreated}
	agentOpUpdate   = agentOperation{audit.EventAgentUpdated}
	agentOpTransfer = agentOperation{audit.EventAgentTransferred}
	// The offer, decline and cancel steps of a transfer; the transfer
	// itself (an accepted offer, or an orphan reassigned) is agentOpTransfer.
	agentOpTransferRequest = agentOperation{audit.EventAgentTransferRequested}
	agentOpTransferDecline = agentOperation{audit.EventAgentTransferDeclined}
	agentOpTransferCancel  = agentOperation{audit.EventAgentTransferCancelled}
	agentOpDeactivate      = agentOperation{audit.EventAgentDeactivated}
	agentOpReactivate      = agentOperation{audit.EventAgentReactivated}
	agentOpDelete          = agentOperation{audit.EventAgentDeleted}
	agentOpList            = agentOperation{audit.EventAgentsListed}
)

// auditAgentAction records one agent management operation. Refusals carry
// the failing step, so probing someone else's agent shows in the trail.
func (s *AuthService) auditAgentAction(
	ctx context.Context, op agentOperation, callerID, agentID string, ok bool, ip, userAgent string, details map[string]any,
) {
	opts := []audit.Option{
		audit.WithActor(callerID), audit.WithTarget(agentID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(ok),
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

// isEligibleAgentOwner reports whether u may own an agent: an active
// permanent person. The same rule backs creation, transfer, an offer's
// acceptance, an orphan's reassignment, agent OAuth and machine validity, and
// the standing check, so an agent can never be handed to an account it would
// be unusable under; an account a tenant manages must also stand in its
// tenant (agentOwnerStanding), and its suspension, removal or reset
// deactivates its agents.
func isEligibleAgentOwner(u *User) bool {
	return isActivePerson(u)
}

// checkAgentStanding returns nil when the agent may hold a session now. It
// refuses (ErrAccountNotActive) when the agent itself is not active or its
// owner is missing, not active, merged away, anonymous or not a person.
//
// An agent can never do more than its owner, so it is ADMITTED as its owner
// is: the project's access mode and deny layer judge the owner, and where
// the deployment requires identity verification the owner's verification
// is the one that counts (an agent cannot verify anyone). It is evaluated on
// every token issue, so a change to the owner's standing or admission takes
// effect at the agent's next refresh at the latest.
func (s *AuthService) checkAgentStanding(ctx context.Context, agent *User) error {
	if !isActiveStatus(agent.Status) {
		return ErrAccountNotActive
	}
	owner, err := s.agentOwner(ctx, agent)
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
		return fmt.Errorf("%w: the agent's owner has not completed identity verification", ErrIDVRequired)
	}
	return nil
}

// agentOwner returns the agent's owner when that owner may stand behind a
// session now (agentOwnerStanding), and its refusal otherwise.
func (s *AuthService) agentOwner(ctx context.Context, agent *User) (*User, error) {
	if agent.OwnerUserID == "" {
		return nil, errAgentOwnerNotActive
	}
	owner, err := s.repo(ctx).GetUser(ctx, agent.OwnerUserID)
	if err != nil {
		return nil, fmt.Errorf("fetch agent owner: %w", err)
	}
	if err := s.agentOwnerStanding(ctx, owner); err != nil {
		return nil, err
	}
	return owner, nil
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

// agentCaller resolves the authenticated caller of an agent operation, and
// is where every operation is refused while agent accounts are off. Only an
// active permanent person may manage agents.
func (s *AuthService) agentCaller(ctx context.Context, op agentOperation, callerID, agentID, ip, userAgent string) (*User, bool, error) {
	if !s.cfg.AgentsEnabled {
		return nil, false, ErrAgentsDisabled
	}
	if callerID == "" {
		return nil, false, ErrUnauthenticated
	}
	caller, err := s.repo(ctx).GetUser(ctx, callerID)
	if err != nil {
		return nil, false, fmt.Errorf("fetch caller: %w", err)
	}
	if !isPermanentPerson(caller) {
		s.auditAgentAction(ctx, op, callerID, agentID, false, ip, userAgent,
			map[string]any{"step": "caller_kind"})
		return nil, false, fmt.Errorf("%w: %s", ErrPermissionDenied, agentRefusalNotAllowed)
	}
	if !isActiveStatus(caller.Status) {
		s.auditAgentAction(ctx, op, callerID, agentID, false, ip, userAgent,
			map[string]any{"step": "caller_inactive"})
		return nil, false, ErrAccountNotActive
	}
	return caller, strings.EqualFold(caller.Role, RoleAdmin), nil
}

// authorizeAgentAction is the single chokepoint every operation on an
// existing agent passes through. It admits the agent's owner and a project
// admin. Every other caller gets the identical ErrPermissionDenied whether
// the id names an agent, a person, or nothing, so the surface is not an
// enumeration oracle.
func (s *AuthService) authorizeAgentAction(
	ctx context.Context, op agentOperation, callerID, agentID, ip, userAgent string,
) (*User, error) {
	agentID = strings.TrimSpace(agentID)
	caller, _, err := s.agentCaller(ctx, op, callerID, agentID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	if agentID == "" {
		return nil, fmt.Errorf("%w: agent_user_id is required", ErrInvalidArgument)
	}
	agent, err := s.repo(ctx).GetUser(ctx, agentID)
	if err != nil {
		return nil, fmt.Errorf("fetch agent: %w", err)
	}
	if !mayActOnAgent(caller, agent) {
		s.auditAgentAction(ctx, op, callerID, agentID, false, ip, userAgent,
			map[string]any{"step": "not_permitted"})
		return nil, fmt.Errorf("%w: %s", ErrPermissionDenied, agentRefusalNotAllowed)
	}
	return agent, nil
}

// mayActOnAgent is who may act on an agent: the person who owns it, or a
// project admin. Whatever else a caller must be (active, signed in) is for
// the path that asks.
func mayActOnAgent(person, agent *User) bool {
	return agent.IsAgent() && (agent.OwnerUserID == person.ID || strings.EqualFold(person.Role, RoleAdmin))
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

// checkAgentCapacity refuses when owner already holds the per-owner cap.
// The count and the write that follows are separate statements, so two
// racing requests can each pass it: the cap bounds an owner's agents, and
// the per-caller rate limit bounds the race.
func (s *AuthService) checkAgentCapacity(ctx context.Context, ownerID string) error {
	n, err := s.repo(ctx).CountUsers(ctx, UserListFilter{IncludeAgents: true, IncludeAnonymous: true, OwnerUserID: ownerID})
	if err != nil {
		return fmt.Errorf("count owner's agents: %w", err)
	}
	if n >= s.cfg.AgentsPerOwnerLimit() {
		return ErrAgentLimitReached
	}
	return nil
}

// emitAgentEvent publishes a lifecycle event for an agent.
func (s *AuthService) emitAgentEvent(ctx context.Context, t events.EventType, agent *User) {
	EmitUserEvent(ctx, s.publisher, s.logger, s.projectID(ctx), s.tenantID(ctx), t, agent)
}

// CreateAgent creates an agent account owned by ownerUserID, which defaults
// to the caller. Naming another owner requires a project admin, and that
// owner must be an active person in this project. An account a tenant
// manages may own agents while it stands in its tenant (agentOwnerStanding);
// one creating its own agent must also
// ask from a session that has not ended (fenceManagedSession), so a token
// outliving a reset, suspension or removal makes none.
func (s *AuthService) CreateAgent(
	ctx context.Context, callerID string, signIn SessionSignIn, name, avatarURL, ownerUserID, ip, userAgent, clientRequestID string,
) (*User, error) {
	caller, isAdmin, err := s.agentCaller(ctx, agentOpCreate, callerID, "", ip, userAgent)
	if err != nil {
		return nil, err
	}
	if err := fenceManagedSession(ctx, s.repo(ctx), s.logger, caller, signIn, "create_agent"); err != nil {
		s.auditAgentAction(ctx, agentOpCreate, callerID, "", false, ip, userAgent,
			map[string]any{"step": "managed_session_fenced"})
		return nil, err
	}
	name, avatarURL, err = normalizeAgentProfile(name, avatarURL)
	if err != nil {
		return nil, err
	}
	repo := s.repo(ctx)
	owner := caller
	if id := strings.TrimSpace(ownerUserID); id != "" && id != caller.ID {
		if !isAdmin {
			s.auditAgentAction(ctx, agentOpCreate, callerID, "", false, ip, userAgent,
				map[string]any{"step": "not_permitted"})
			return nil, fmt.Errorf("%w: %s", ErrPermissionDenied, agentRefusalNotAllowed)
		}
		if owner, err = repo.GetUser(ctx, id); err != nil {
			return nil, fmt.Errorf("fetch owner: %w", err)
		}
	}
	if owner != caller {
		if err := s.agentOwnerStanding(ctx, owner); err != nil {
			if isManagedStandingUnread(err) {
				s.auditAgentAction(ctx, agentOpCreate, callerID, "", false, ip, userAgent,
					map[string]any{"step": "owner_standing_unread", "owner_user_id": strings.TrimSpace(ownerUserID)})
				return nil, err
			}
			s.auditAgentAction(ctx, agentOpCreate, callerID, "", false, ip, userAgent,
				map[string]any{"step": "owner_not_eligible", "owner_user_id": strings.TrimSpace(ownerUserID)})
			return nil, errAgentOwnerNotEligible
		}
	} else if err := s.agentOwnerStanding(ctx, owner); err != nil {
		step := "owner_not_eligible"
		if isManagedStandingUnread(err) {
			step = "owner_standing_unread"
		}
		s.auditAgentAction(ctx, agentOpCreate, callerID, "", false, ip, userAgent,
			map[string]any{"step": step})
		return nil, err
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

	agent, created, err := repo.CreateAgent(ctx, AgentCreation{
		CallerID: caller.ID, RequestID: clientRequestID,
		Fingerprint: agentCreationFingerprint(name, avatarURL, owner.ID),
		Agent:       agent, OwnerLimit: s.cfg.AgentsPerOwnerLimit(),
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
		s.auditAgentAction(ctx, agentOpCreate, callerID, "", false, ip, userAgent,
			map[string]any{"step": step, "owner_user_id": owner.ID, "has_request_id": clientRequestID != ""})
		return nil, fmt.Errorf("create agent: %w", err)
	}

	s.auditAgentAction(ctx, agentOpCreate, callerID, agent.ID, true, ip, userAgent,
		map[string]any{"owner_user_id": owner.ID, "replayed": !created})
	if created {
		s.emitAgentEvent(ctx, events.EventUserCreated, agent)
	}
	return agent, nil
}

// ListAgents returns the agents ownerUserID owns, which defaults to the
// caller. Listing another owner's agents requires a project admin; the owner
// need not exist, so an admin can find the agents a deleted owner left.
func (s *AuthService) ListAgents(ctx context.Context, callerID, ownerUserID string) ([]*User, error) {
	caller, isAdmin, err := s.agentCaller(ctx, agentOpList, callerID, "", "", "")
	if err != nil {
		return nil, err
	}
	ownerID := strings.TrimSpace(ownerUserID)
	if ownerID == "" {
		ownerID = caller.ID
	}
	if ownerID != caller.ID {
		if !isAdmin {
			s.auditAgentAction(ctx, agentOpList, callerID, ownerID, false, "", "",
				map[string]any{"step": "not_permitted"})
			return nil, fmt.Errorf("%w: %s", ErrPermissionDenied, agentRefusalNotAllowed)
		}
		s.auditAgentAction(ctx, agentOpList, callerID, ownerID, true, "", "", nil)
	}
	return listOwnedAgents(ctx, s.repo(ctx), ownerID)
}

// UpdateAgent replaces an agent's display name and avatar URL.
func (s *AuthService) UpdateAgent(
	ctx context.Context, callerID, agentID, name, avatarURL, ip, userAgent string,
) (*User, error) {
	agent, err := s.authorizeAgentAction(ctx, agentOpUpdate, callerID, agentID, ip, userAgent)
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
	s.auditAgentAction(ctx, agentOpUpdate, callerID, agent.ID, true, ip, userAgent, nil)
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// TransferAgent offers an agent to another owner: an active person in this
// project. Ownership does not change here. The offer is recorded as the
// agent's pending owner, and the agent stays with its current owner, usable
// under their standing, until the recipient accepts it (AcceptAgentTransfer)
// or declines it, or the owner or a project admin cancels it. A new offer
// replaces an earlier one. The per-owner cap is checked when the recipient
// accepts, not here, because the recipient's count can change in between.
//
// The one exception is an orphan: an agent whose owner no longer exists.
// Nobody is left to make or take part in the handover, so a project admin's
// transfer of an orphan takes effect at once, under the recipient's cap.
//
// Transferring to the current owner is a no-op and leaves any pending offer
// as it is.
//
// The recipient keeps the agent, and whatever it may do, for good, so a
// session a recovery hold binds, or whose recovery email is gone, may offer
// none (refuseHeldSession).
func (s *AuthService) TransferAgent(
	ctx context.Context, callerID string, signIn SessionSignIn, agentID, newOwnerID, ip, userAgent string,
) (*User, error) {
	if err := s.refuseHeldSession(ctx, callerID, signIn); err != nil {
		return nil, err
	}
	agent, err := s.authorizeAgentAction(ctx, agentOpTransfer, callerID, agentID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	newOwnerID = strings.TrimSpace(newOwnerID)
	if newOwnerID == "" {
		return nil, fmt.Errorf("%w: new_owner_user_id is required", ErrInvalidArgument)
	}
	if newOwnerID == agent.OwnerUserID {
		s.auditAgentAction(ctx, agentOpTransfer, callerID, agent.ID, true, ip, userAgent,
			map[string]any{"owner_user_id": newOwnerID, "unchanged": true})
		return agent, nil
	}
	repo := s.repo(ctx)
	newOwner, err := repo.GetUser(ctx, newOwnerID)
	if err != nil {
		return nil, fmt.Errorf("fetch new owner: %w", err)
	}
	if err := s.agentOwnerStanding(ctx, newOwner); err != nil {
		if isManagedStandingUnread(err) {
			s.auditAgentAction(ctx, agentOpTransfer, callerID, agent.ID, false, ip, userAgent,
				map[string]any{"step": "owner_standing_unread", "owner_user_id": newOwner.ID})
			return nil, err
		}
		s.auditAgentAction(ctx, agentOpTransfer, callerID, agent.ID, false, ip, userAgent,
			map[string]any{"step": "owner_not_eligible"})
		return nil, errAgentOwnerNotEligible
	}
	orphan, err := s.isOrphanAgent(ctx, agent)
	if err != nil {
		return nil, err
	}
	// authorizeAgentAction admitted the caller as the owner or an admin; an
	// orphan has no owner, so only an admin reaches this branch.
	if orphan {
		return s.reassignOrphanAgent(ctx, callerID, agent, newOwner.ID, ip, userAgent)
	}
	now := s.nowMs()
	if err := s.setAgentOwnership(ctx, agentOpTransferRequest, callerID, agent, agent.OwnerUserID, newOwner.ID, now, ip, userAgent); err != nil {
		return nil, err
	}
	replaced := agent.PendingOwnerUserID
	agent.PendingOwnerUserID, agent.UpdatedAt = newOwner.ID, time.UnixMilli(now)
	details := map[string]any{"owner_user_id": agent.OwnerUserID, "pending_owner_user_id": newOwner.ID}
	if replaced != "" && replaced != newOwner.ID {
		details["replaced_pending_owner_user_id"] = replaced
	}
	s.auditAgentAction(ctx, agentOpTransferRequest, callerID, agent.ID, true, ip, userAgent, details)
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
	if err != nil {
		return false, fmt.Errorf("fetch agent owner: %w", err)
	}
	return !isPermanentPerson(owner), nil
}

// reassignOrphanAgent gives an orphaned agent to newOwnerID at once. It
// clears any pending offer and ends the agent's sessions, so nothing set up
// before the reassignment acts under the new owner's standing.
func (s *AuthService) reassignOrphanAgent(
	ctx context.Context, callerID string, agent *User, newOwnerID, ip, userAgent string,
) (*User, error) {
	if err := s.checkAgentCapacity(ctx, newOwnerID); err != nil {
		s.auditAgentAction(ctx, agentOpTransfer, callerID, agent.ID, false, ip, userAgent,
			map[string]any{"step": "limit_reached", "owner_user_id": newOwnerID})
		return nil, err
	}
	repo := s.repo(ctx)
	now := s.nowMs()
	if err := s.setAgentOwnership(ctx, agentOpTransfer, callerID, agent, newOwnerID, "", now, ip, userAgent); err != nil {
		return nil, err
	}
	if err := revokeAllUserSessions(ctx, repo, agent.ID, now); err != nil {
		return nil, fmt.Errorf("transfer agent: %w", err)
	}
	previous := agent.OwnerUserID
	agent.OwnerUserID, agent.PendingOwnerUserID, agent.UpdatedAt = newOwnerID, "", time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpTransfer, callerID, agent.ID, true, ip, userAgent,
		map[string]any{"previous_owner_user_id": previous, "owner_user_id": newOwnerID, "orphan": true})
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// setAgentOwnership writes the agent's owner and pending owner only while
// the agent is still owned by the owner the caller was authorized against.
// When the owner changed in between (an offer accepted concurrently), the
// write is refused with the uniform refusal: the caller's authority came
// from an owner the agent no longer has.
func (s *AuthService) setAgentOwnership(
	ctx context.Context, op agentOperation, callerID string, agent *User, ownerID, pendingOwnerID string, now int64, ip, userAgent string,
) error {
	ok, err := s.repo(ctx).SetAgentOwnership(ctx, agent.ID, agent.OwnerUserID, ownerID, pendingOwnerID, now)
	if err != nil {
		return fmt.Errorf("write agent owner: %w", err)
	}
	if !ok {
		s.auditAgentAction(ctx, op, callerID, agent.ID, false, ip, userAgent,
			map[string]any{"step": "owner_changed"})
		return fmt.Errorf("%w: %s", ErrPermissionDenied, agentRefusalNotAllowed)
	}
	return nil
}

// pendingTransferTo resolves an agent offered to the caller. Every other
// case (no such agent, not an agent, no offer, an offer to someone else)
// gets the identical ErrPermissionDenied, so the recipient operations are
// not an enumeration oracle either. A project admin cannot answer an offer
// on someone else's behalf: consent is the recipient's.
func (s *AuthService) pendingTransferTo(
	ctx context.Context, op agentOperation, callerID, agentID, ip, userAgent string,
) (*User, *User, error) {
	agentID = strings.TrimSpace(agentID)
	caller, _, err := s.agentCaller(ctx, op, callerID, agentID, ip, userAgent)
	if err != nil {
		return nil, nil, err
	}
	if agentID == "" {
		return nil, nil, fmt.Errorf("%w: agent_user_id is required", ErrInvalidArgument)
	}
	agent, err := s.repo(ctx).GetUser(ctx, agentID)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch agent: %w", err)
	}
	if !agent.IsAgent() || agent.PendingOwnerUserID == "" || agent.PendingOwnerUserID != caller.ID {
		s.auditAgentAction(ctx, op, callerID, agentID, false, ip, userAgent,
			map[string]any{"step": "not_permitted"})
		return nil, nil, fmt.Errorf("%w: %s", ErrPermissionDenied, agentRefusalNotAllowed)
	}
	return caller, agent, nil
}

// settleAgentTransfer applies the recipient's or the sender's answer to an
// offer as one conditional write. It fails with the uniform refusal when
// the offer changed since it was read (cancelled, replaced or answered by a
// concurrent request), so an answer never lands on an offer it did not see.
func (s *AuthService) settleAgentTransfer(
	ctx context.Context, op agentOperation, callerID string, agent *User, accept bool, now int64, ip, userAgent string,
) error {
	ok, err := s.repo(ctx).SettleAgentTransfer(ctx, agent.ID, agent.PendingOwnerUserID, accept, now)
	if err != nil {
		return fmt.Errorf("settle agent transfer: %w", err)
	}
	if !ok {
		s.auditAgentAction(ctx, op, callerID, agent.ID, false, ip, userAgent,
			map[string]any{"step": "offer_changed"})
		return fmt.Errorf("%w: %s", ErrPermissionDenied, agentRefusalNotAllowed)
	}
	return nil
}

// AcceptAgentTransfer takes ownership of an agent offered to the caller,
// under the caller's per-owner cap. The agent's sessions end, so nothing
// the previous owner set up keeps acting under the new owner's standing.
func (s *AuthService) AcceptAgentTransfer(ctx context.Context, callerID, agentID, ip, userAgent string) (*User, error) {
	caller, agent, err := s.pendingTransferTo(ctx, agentOpTransfer, callerID, agentID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	if err := s.agentOwnerStanding(ctx, caller); err != nil {
		if isManagedStandingUnread(err) {
			s.auditAgentAction(ctx, agentOpTransfer, callerID, agent.ID, false, ip, userAgent,
				map[string]any{"step": "owner_standing_unread", "owner_user_id": caller.ID})
			return nil, err
		}
		s.auditAgentAction(ctx, agentOpTransfer, callerID, agent.ID, false, ip, userAgent,
			map[string]any{"step": "owner_not_eligible", "owner_user_id": caller.ID})
		return nil, errAgentOwnerNotEligible
	}
	if err := s.checkAgentCapacity(ctx, caller.ID); err != nil {
		s.auditAgentAction(ctx, agentOpTransfer, callerID, agent.ID, false, ip, userAgent,
			map[string]any{"step": "limit_reached", "owner_user_id": caller.ID})
		return nil, err
	}
	now := s.nowMs()
	if err := s.settleAgentTransfer(ctx, agentOpTransfer, callerID, agent, true, now, ip, userAgent); err != nil {
		return nil, err
	}
	if err := revokeAllUserSessions(ctx, s.repo(ctx), agent.ID, now); err != nil {
		return nil, fmt.Errorf("transfer agent: %w", err)
	}
	previous := agent.OwnerUserID
	agent.OwnerUserID, agent.PendingOwnerUserID, agent.UpdatedAt = caller.ID, "", time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpTransfer, callerID, agent.ID, true, ip, userAgent,
		map[string]any{"previous_owner_user_id": previous, "owner_user_id": caller.ID})
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// DeclineAgentTransfer refuses an agent offered to the caller. The agent
// stays with its owner.
func (s *AuthService) DeclineAgentTransfer(ctx context.Context, callerID, agentID, ip, userAgent string) (*User, error) {
	_, agent, err := s.pendingTransferTo(ctx, agentOpTransferDecline, callerID, agentID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	now := s.nowMs()
	if err := s.settleAgentTransfer(ctx, agentOpTransferDecline, callerID, agent, false, now, ip, userAgent); err != nil {
		return nil, err
	}
	declined := agent.PendingOwnerUserID
	agent.PendingOwnerUserID, agent.UpdatedAt = "", time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpTransferDecline, callerID, agent.ID, true, ip, userAgent,
		map[string]any{"owner_user_id": agent.OwnerUserID, "pending_owner_user_id": declined})
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// CancelAgentTransfer withdraws an agent's pending offer. The owner and a
// project admin may cancel; an agent with no offer is returned as it is.
func (s *AuthService) CancelAgentTransfer(ctx context.Context, callerID, agentID, ip, userAgent string) (*User, error) {
	agent, err := s.authorizeAgentAction(ctx, agentOpTransferCancel, callerID, agentID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	if agent.PendingOwnerUserID == "" {
		s.auditAgentAction(ctx, agentOpTransferCancel, callerID, agent.ID, true, ip, userAgent,
			map[string]any{"unchanged": true})
		return agent, nil
	}
	now := s.nowMs()
	if err := s.settleAgentTransfer(ctx, agentOpTransferCancel, callerID, agent, false, now, ip, userAgent); err != nil {
		return nil, err
	}
	cancelled := agent.PendingOwnerUserID
	agent.PendingOwnerUserID, agent.UpdatedAt = "", time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpTransferCancel, callerID, agent.ID, true, ip, userAgent,
		map[string]any{"owner_user_id": agent.OwnerUserID, "pending_owner_user_id": cancelled})
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return agent, nil
}

// ListIncomingAgentTransfers returns the agents offered to the caller and
// not yet answered. It lists only the caller's own offers, so it is not
// logged, like an owner listing their own agents.
func (s *AuthService) ListIncomingAgentTransfers(ctx context.Context, callerID string) ([]*User, error) {
	caller, _, err := s.agentCaller(ctx, agentOpList, callerID, "", "", "")
	if err != nil {
		return nil, err
	}
	return listAgents(ctx, s.repo(ctx), UserListFilter{PendingOwnerUserID: caller.ID})
}

// DeactivateAgent suspends an agent and ends its sessions at once. It is
// reversible with ReactivateAgent. Deactivating a deactivated agent re-runs
// the session cut (the status write and the cut are separate statements, so
// an earlier attempt may have stored one and not the other).
func (s *AuthService) DeactivateAgent(ctx context.Context, callerID, agentID, reason, ip, userAgent string) error {
	agent, err := s.authorizeAgentAction(ctx, agentOpDeactivate, callerID, agentID, ip, userAgent)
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
		s.auditAgentAction(ctx, agentOpDeactivate, callerID, agent.ID, true, ip, userAgent,
			map[string]any{"reason": reason, "unchanged": true})
		return nil
	case !isActiveStatus(status):
		s.auditAgentAction(ctx, agentOpDeactivate, callerID, agent.ID, false, ip, userAgent,
			map[string]any{"step": "agent_status", "status": agent.Status})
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
	s.auditAgentAction(ctx, agentOpDeactivate, callerID, agent.ID, true, ip, userAgent,
		map[string]any{"reason": reason})
	s.emitAgentEvent(ctx, events.EventUserDeactivated, agent)
	return nil
}

// ReactivateAgent returns a deactivated agent to active. An active agent is
// left as it is. It does not make the agent usable on its own: an agent
// whose owner is not active stays unusable until the owner is.
func (s *AuthService) ReactivateAgent(ctx context.Context, callerID, agentID, ip, userAgent string) error {
	agent, err := s.authorizeAgentAction(ctx, agentOpReactivate, callerID, agentID, ip, userAgent)
	if err != nil {
		return err
	}
	status := strings.ToLower(agent.Status)
	switch {
	case isActiveStatus(status):
		s.auditAgentAction(ctx, agentOpReactivate, callerID, agent.ID, true, ip, userAgent,
			map[string]any{"unchanged": true})
		return nil
	case status != StatusDeactivated:
		s.auditAgentAction(ctx, agentOpReactivate, callerID, agent.ID, false, ip, userAgent,
			map[string]any{"step": "agent_status", "status": agent.Status})
		return fmt.Errorf("%w: agent is %s", ErrAccountNotActive, agent.Status)
	}
	if err := s.reactivationOwnerStands(ctx, callerID, agent, ip, userAgent); err != nil {
		return err
	}
	now := s.nowMs()
	if err := s.repo(ctx).UpdateUser(ctx, agent.ID, map[string]any{
		"status":     StatusActive,
		"updated_at": now,
	}); err != nil {
		return fmt.Errorf("reactivate agent: %w", err)
	}
	agent.Status, agent.UpdatedAt = StatusActive, time.UnixMilli(now)
	s.auditAgentAction(ctx, agentOpReactivate, callerID, agent.ID, true, ip, userAgent, nil)
	s.emitAgentEvent(ctx, events.EventUserUpdated, agent)
	return nil
}

// reactivationOwnerStands refuses to reactivate an agent whose owner does
// not stand behind it (agentOwnerStanding): a managed owner that is
// suspended, removed or unset-up, or an owner that is not active, gets no
// agent back. An orphan, whose owner is gone, is left to the admin, as it
// holds no session either way. A standing that cannot be read is refused
// with that error, so the caller may retry.
func (s *AuthService) reactivationOwnerStands(ctx context.Context, callerID string, agent *User, ip, userAgent string) error {
	if agent.OwnerUserID == "" {
		return nil
	}
	owner, err := s.repo(ctx).GetUser(ctx, agent.OwnerUserID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("fetch agent owner: %w", err)
	}
	if !isPermanentPerson(owner) {
		return nil
	}
	err = s.agentOwnerStanding(ctx, owner)
	if err == nil {
		return nil
	}
	if isManagedStandingUnread(err) {
		s.auditAgentAction(ctx, agentOpReactivate, callerID, agent.ID, false, ip, userAgent,
			map[string]any{"step": "owner_standing_unread", "owner_user_id": owner.ID})
		return err
	}
	s.auditAgentAction(ctx, agentOpReactivate, callerID, agent.ID, false, ip, userAgent,
		map[string]any{"step": "owner_not_eligible", "owner_user_id": owner.ID})
	return errAgentOwnerNotActive
}

// DeleteAgent erases an agent through the same hard-delete cascade the
// admin DeleteUser RPC runs (the injected AccountPurger), which ends its
// sessions first and emits user.deactivated and user.deleted.
func (s *AuthService) DeleteAgent(ctx context.Context, callerID, agentID, ip, userAgent string) error {
	agent, err := s.authorizeAgentAction(ctx, agentOpDelete, callerID, agentID, ip, userAgent)
	if err != nil {
		return err
	}
	if s.purger == nil {
		return fmt.Errorf("%w: account erasure is not wired on this deployment", ErrServiceUnavailable)
	}
	if err := s.purger.PurgeAccount(ctx, callerID, agent); err != nil {
		return fmt.Errorf("delete agent: %w", err)
	}
	s.auditAgentAction(ctx, agentOpDelete, callerID, agent.ID, true, ip, userAgent, nil)
	return nil
}

// RevokeUserAccess ends a user's access at once: it revokes their sessions
// and refresh tokens and those of every agent they own, so a change to the
// user's standing (deactivation, a scheduled or completed deletion) takes
// effect for the agents too, rather than at their next refresh. A credential
// change, which leaves the owner's standing intact, uses
// revokeAllUserSessions and leaves the agents alone.
//
// Exported so the inbound SCIM server deprovisions through the same
// implementation as the admin and self-service paths.
func RevokeUserAccess(ctx context.Context, repo Repository, userID string, nowMs int64) error {
	if err := revokeAllUserSessions(ctx, repo, userID, nowMs); err != nil {
		return err
	}
	agents, err := listOwnedAgents(ctx, repo, userID)
	if err != nil {
		return err
	}
	for _, a := range agents {
		if err := revokeAllUserSessions(ctx, repo, a.ID, nowMs); err != nil {
			return fmt.Errorf("revoke owned agent: %w", err)
		}
	}
	return nil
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
	filter.IncludeAgents, filter.IncludeAnonymous, filter.Limit = true, true, MaxUserListLimit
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
