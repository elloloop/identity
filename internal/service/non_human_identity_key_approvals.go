package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/elloloop/identity/pkg/audit"
)

var errNonHumanIdentityKeyApprovalCaller = fmt.Errorf("%w: only the agent's owner or a project admin can approve a non-human identity key for it", ErrPermissionDenied)

// NonHumanIdentityKeyApprovalRequest is what a person approves: one
// registration, whole. ExternalID, Labels and PublicKeySHA256 (the SHA-256 of
// the key's DER SubjectPublicKeyInfo) are what the key will be registered
// with. Lifetime is how long it may live; zero asks for the project's
// maximum.
type NonHumanIdentityKeyApprovalRequest struct {
	AgentUserID     string
	ExternalID      string
	Labels          map[string]string
	PublicKeySHA256 []byte
	Lifetime        time.Duration
}

// CreateNonHumanIdentityKeyApproval records that human, the person signed in
// to the request's project, approves the registration request names: a
// registration consumes the approval only when it is exactly that one, so a
// service that sees the approval can register nothing else with it. As for
// every action on an agent, only its owner or a project admin may, and every
// other caller is refused alike whether the id names an agent, a person or
// nothing. The registration and the exchange apply the same rule again. The
// approval is single use, expires after NonHumanIdentityKeyApprovalLifetime
// and records who owns the agent, so it registers nothing once the agent has
// another owner.
//
// The key RegisterNonHumanIdentityKey registers with it outlasts the session,
// so the call meets the bar of every call that grants such authority
// (delegatingPerson): a recent sign-in, a session the store still holds, and
// no recovery hold. The caller must also be admitted as the exchange will
// require of them on every token (admitAgentOwner).
func (s *NonHumanIdentityKeyService) CreateNonHumanIdentityKeyApproval(ctx context.Context, human AgentOAuthHuman, request NonHumanIdentityKeyApprovalRequest) (*NonHumanIdentityKeyApproval, error) {
	if human.UserID == "" {
		return nil, ErrUnauthenticated
	}
	if !validOAuthClientID(request.AgentUserID) || !validOAuthClientID(request.ExternalID) || !validNonHumanIdentityKeyLabels(request.Labels) || len(request.PublicKeySHA256) != sha256.Size {
		return nil, ErrInvalidArgument
	}
	labels := keptLabels(request.Labels)
	refuse := func(step string, refusal error) error {
		s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyApprovalRefused, audit.WithActor(human.UserID), audit.WithTarget(request.AgentUserID), audit.WithSuccess(false), audit.WithDetails(map[string]any{"step": step, "external_id": request.ExternalID, "labels": labels}))
		return refusal
	}
	caller, err := s.auth.delegatingPerson(ctx, s.accounts(ctx), human, true)
	switch {
	case isManagedStandingUnread(err):
		return nil, err
	case errors.Is(err, ErrPermissionDenied):
		return nil, refuse("caller_not_active_person", errNonHumanIdentityKeyApprovalCaller)
	case errors.Is(err, ErrAccountNotActive):
		return nil, refuse("caller_not_in_standing", errNonHumanIdentityKeyApprovalCaller)
	case err != nil:
		return nil, err
	}
	if err := s.auth.admitAgentOwner(ctx, caller, ""); err != nil {
		if isAgentOAuthAdmissionRefusal(err) {
			return nil, refuse("caller_not_admitted", err)
		}
		return nil, err
	}
	agent, err := s.activeAgent(ctx, request.AgentUserID)
	if err != nil {
		return nil, err
	}
	if !mayApproveNonHumanIdentityKey(caller, agent) {
		return nil, refuse("not_permitted", errNonHumanIdentityKeyApprovalCaller)
	}
	policy, err := s.auth.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	if request.Lifetime != 0 && (request.Lifetime < MinNonHumanIdentityKeyLifetime || request.Lifetime > nonHumanIdentityKeysConfig(ProjectScopeFromContext(policy)).maxLifetime()) {
		return nil, ErrInvalidArgument
	}
	approval, err := s.repo(ctx).CreateNonHumanIdentityKeyApproval(ctx, &NonHumanIdentityKeyApproval{ID: rand.Text(), ApprovedByUserID: caller.ID, AgentOwnerUserID: agent.OwnerUserID, AgentUserID: request.AgentUserID, ExternalID: request.ExternalID, Labels: labels, PublicKeySHA256: request.PublicKeySHA256, Lifetime: request.Lifetime})
	if err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyApprovalCreated, audit.WithActor(caller.ID), audit.WithTarget(request.AgentUserID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"approval_id": approval.ID, "external_id": approval.ExternalID, "labels": labels, "key_fingerprint": fmt.Sprintf("%x", approval.PublicKeySHA256), "agent_owner_user_id": approval.AgentOwnerUserID, "lifetime_seconds": int64(approval.Lifetime / time.Second)}))
	return approval, nil
}
