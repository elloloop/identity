package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/elloloop/identity/pkg/audit"
)

var errNonHumanIdentityKeyApprovalCaller = fmt.Errorf("%w: only the agent's owner or a project admin can approve a non-human identity key for it", ErrPermissionDenied)

// CreateNonHumanIdentityKeyApproval records that human, the person signed in
// to the request's project, approves a non-human identity key for agentUserID
// under labels: a registration consumes the approval only when it carries
// every one of them. As for every action on an agent, only its owner or a
// project admin may, and every other caller is refused alike whether the id
// names an agent, a person or nothing. The exchange applies the same rule
// again on every token. The approval is single use, expires after
// NonHumanIdentityKeyApprovalLifetime and records who owns the agent, so it
// registers nothing once the agent has another owner.
//
// The key RegisterNonHumanIdentityKey registers with it outlasts the session,
// so the call meets the bar of every call that grants such authority
// (delegatingPerson): a recent sign-in, a session the store still holds, and
// no recovery hold. The caller must also be admitted as the exchange will
// require of them on every token (admitAgentOwner).
func (s *NonHumanIdentityKeyService) CreateNonHumanIdentityKeyApproval(ctx context.Context, human AgentOAuthHuman, agentUserID string, labels map[string]string) (*NonHumanIdentityKeyApproval, error) {
	if human.UserID == "" {
		return nil, ErrUnauthenticated
	}
	if !validOAuthClientID(agentUserID) || !validNonHumanIdentityKeyLabels(labels) {
		return nil, ErrInvalidArgument
	}
	labels = keptLabels(labels)
	refuse := func(step string, refusal error) error {
		s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyApprovalRefused, audit.WithActor(human.UserID), audit.WithTarget(agentUserID), audit.WithSuccess(false), audit.WithDetails(map[string]any{"step": step, "labels": labels}))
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
	agent, err := s.activeAgent(ctx, agentUserID)
	if err != nil {
		return nil, err
	}
	if !mayApproveNonHumanIdentityKey(caller, agent) {
		return nil, refuse("not_permitted", errNonHumanIdentityKeyApprovalCaller)
	}
	now := s.auth.nowFunc()
	approval := &NonHumanIdentityKeyApproval{ID: rand.Text(), ApprovedByUserID: caller.ID, AgentOwnerUserID: agent.OwnerUserID, AgentUserID: agentUserID, Labels: labels, CreatedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(NonHumanIdentityKeyApprovalLifetime).UnixMilli()}
	if err = s.repo(ctx).CreateNonHumanIdentityKeyApproval(ctx, approval); err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyApprovalCreated, audit.WithActor(caller.ID), audit.WithTarget(agentUserID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"approval_id": approval.ID, "labels": labels, "agent_owner_user_id": approval.AgentOwnerUserID}))
	return approval, nil
}
