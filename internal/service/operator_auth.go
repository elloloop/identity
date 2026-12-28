package service

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/audit"
)

// errPlatformAdminRefused is every refusal of a call of the operator: the
// caller learns nothing about why it is not theirs to make.
var errPlatformAdminRefused = fmt.Errorf("%w: this account cannot act as the operator", ErrPermissionDenied)

// StaffAccess is what the operator's calls need to know of the staff project,
// whose accounts are the host's staff. A zero ProjectID is a server without
// one.
type StaffAccess struct {
	// ProjectID is the staff project (GATEWAY_STAFF_PROJECT_ID).
	ProjectID string
	// StaysIn reports whether an account of the staff project could still
	// sign in to it, and prove enough for an operator's change, if the
	// project's settings were next.
	StaysIn func(ctx context.Context, userID string, next ProjectConfig) (bool, error)
}

// WithStaff has an operator's change to the staff project checked against
// access, and returns the service for chaining.
func (s *ControlPlaneAdminService) WithStaff(access StaffAccess) *ControlPlaneAdminService {
	s.staff = access
	return s
}

// operatorPrincipal is who a call that was let in acts for.
type operatorPrincipal struct {
	// actor is the audit actor of the call's records.
	actor string
}

// bind returns ctx carrying the principal as the audit actor of every event
// the call records without naming one.
func (op operatorPrincipal) bind(ctx context.Context) context.Context {
	return audit.ContextWithActor(ctx, op.actor)
}

// authorize admits a call of the operator. Who that is the gate has found,
// and nothing in the request is looked at again: a call that came here without
// the gate passes for nobody.
func (s *ControlPlaneAdminService) authorize(ctx context.Context) (operatorPrincipal, error) {
	admitted := identity.CallerOf(ctx)
	if !admitted.Operator {
		return operatorPrincipal{}, errPlatformAdminRefused
	}
	return operatorPrincipal{actor: admitted.By()}, nil
}

// authorizeAuthDomains admits a call on the domains of one project. Its row
// lets an admin of the project the call names through, beside the operator, so
// it is the only one that takes somebody who is no operator from the gate.
func (s *ControlPlaneAdminService) authorizeAuthDomains(ctx context.Context) (operatorPrincipal, error) {
	admitted := identity.CallerOf(ctx)
	if rule := identity.Asks[admitted.Procedure]; rule.Ask == identity.AskProject && rule.ProjectRole == identity.RoleAdmin {
		return operatorPrincipal{actor: admitted.By()}, nil
	}
	return s.authorize(ctx)
}
