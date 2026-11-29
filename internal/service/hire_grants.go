package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/elloloop/identity/pkg/audit"
)

var errHireGrantCaller = fmt.Errorf("%w: only the teammate's owner or a project admin can grant its hire", ErrPermissionDenied)

// CreateHireGrant records that human, the person signed in to the request's
// project, hires teammateID into placementID for companyID. As for every
// action on an agent, only its owner or a project admin may, and every other
// caller is refused alike whether the id names an agent, a person or
// nothing. The exchange applies the same rule again on every token. The
// grant is single use, expires after HireGrantLifetime and records who owns
// the teammate, so it registers nothing once the teammate has another owner.
//
// The key RegisterTeammateKey registers with it outlasts the session, so the
// call meets the bar of every call that grants such authority
// (delegatingPerson): a recent sign-in, a session the store still holds, and
// no recovery hold. The caller must also be admitted as the exchange will
// require of them on every token (admitAgentOwner).
func (s *TeammateKeyService) CreateHireGrant(ctx context.Context, human AgentOAuthHuman, teammateID, placementID, companyID string) (*HireGrant, error) {
	if human.UserID == "" {
		return nil, ErrUnauthenticated
	}
	if !validOAuthClientID(teammateID) || !validOAuthClientID(placementID) || !validOAuthClientID(companyID) {
		return nil, ErrInvalidArgument
	}
	refuse := func(step string, refusal error) error {
		s.auth.audit.Log(ctx, audit.EventHireGrantRefused, audit.WithActor(human.UserID), audit.WithTarget(teammateID), audit.WithSuccess(false), audit.WithDetails(map[string]any{"step": step, "placement_id": placementID, "company_id": companyID}))
		return refusal
	}
	caller, err := s.auth.delegatingPerson(ctx, s.accounts(ctx), human, true)
	switch {
	case isManagedStandingUnread(err):
		return nil, err
	case errors.Is(err, ErrPermissionDenied):
		return nil, refuse("caller_not_active_person", errHireGrantCaller)
	case errors.Is(err, ErrAccountNotActive):
		return nil, refuse("caller_not_in_standing", errHireGrantCaller)
	case err != nil:
		return nil, err
	}
	if err := s.auth.admitAgentOwner(ctx, caller, ""); err != nil {
		if isAgentOAuthAdmissionRefusal(err) {
			return nil, refuse("caller_not_admitted", err)
		}
		return nil, err
	}
	teammate, err := s.activeTeammate(ctx, teammateID)
	if err != nil {
		return nil, err
	}
	if !mayGrantHire(caller, teammate) {
		return nil, refuse("not_permitted", errHireGrantCaller)
	}
	now := s.auth.nowFunc()
	grant := &HireGrant{ID: rand.Text(), OwnerUserID: caller.ID, TeammateOwnerID: teammate.OwnerUserID, TeammateID: teammateID, PlacementID: placementID, CompanyID: companyID, CreatedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(HireGrantLifetime).UnixMilli()}
	if err = s.repo(ctx).CreateHireGrant(ctx, grant); err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventHireGrantCreated, audit.WithActor(caller.ID), audit.WithTarget(teammateID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"grant_id": grant.ID, "placement_id": placementID, "company_id": companyID, "teammate_owner_id": grant.TeammateOwnerID}))
	return grant, nil
}
