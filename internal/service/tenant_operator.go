package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/pkg/audit"
)

// OperatorCredentials is what a caller of an operator RPC presents.
//
//   - The admin secret authorizes every operator RPC on every project. When it
//     is presented, it alone is checked.
//   - A platform admin's verified access token (Staff, ADR-0023) authorizes
//     every operator RPC as the admin secret does, under authorizeStaff's
//     checks; only the bootstrap, revoking the last platform admin and
//     unguarded changes to the staff project are the admin secret's alone.
//   - A tenant_operator credential ("<public id>.<secret>") authorizes only
//     the tenant operations, the methods that call authorizeTenantOperator
//     (app.TenantOperatorProcedures names them for the rate limit), and only
//     on its own project, so a service that runs a project's tenants never
//     holds the admin secret.
type OperatorCredentials struct {
	AdminSecret       string
	TenantOperatorKey string
	// Staff is the request's verified access token, empty when it carried
	// none. The handler takes it only from the identity headers the auth
	// middleware set.
	Staff StaffCaller
}

// errTenantOperatorRefused is every refusal of a presented tenant_operator
// key: one not shaped "<public id>.<secret>", an unknown public id, another
// kind's credential, a wrong secret, a revoked credential, a suspended
// project, or another project than the credential's. The caller learns
// nothing about which.
var errTenantOperatorRefused = fmt.Errorf("%w: invalid tenant operator credential", ErrPermissionDenied)

// authorizeTenantOperator admits a tenant operation on projectID: the admin
// secret through authorize, or an active tenant_operator credential of
// projectID, read uncached so a revocation holds from the next call. A
// refusal of a tenant_operator credential of an active project is audited
// under that project, with the reason; an unknown public id, another kind's
// credential and a suspended project's record nothing.
// projectID must be given: a credential is never taken to name its project.
func (s *ControlPlaneAdminService) authorizeTenantOperator(ctx context.Context, caller OperatorCredentials, projectID string, access operatorAccess) (operatorPrincipal, error) {
	if caller.AdminSecret != "" || caller.TenantOperatorKey == "" {
		return s.authorize(ctx, caller, access)
	}
	publicID, secret, ok := strings.Cut(caller.TenantOperatorKey, rawKeySeparator)
	if !ok || publicID == "" || secret == "" {
		return operatorPrincipal{}, errTenantOperatorRefused
	}
	cred, reason, err := checkProjectCredential(ctx, s.projects, CredentialKindTenantOperator, publicID, secret)
	if err != nil {
		return operatorPrincipal{}, err
	}
	if cred == nil {
		return operatorPrincipal{}, errTenantOperatorRefused
	}
	projectID = strings.TrimSpace(projectID)
	if reason == "" && projectID != "" && projectID != cred.ProjectID {
		reason = credentialRefusedOtherProject
	}
	if reason != "" {
		s.audit.Log(WithProjectScope(ctx, &ProjectScope{ProjectID: cred.ProjectID}), audit.EventTenantOperatorRefused,
			audit.WithActor(credentialActor(cred)), audit.WithSuccess(false),
			audit.WithDetails(map[string]any{"reason": reason}))
		return operatorPrincipal{}, errTenantOperatorRefused
	}
	if projectID == "" {
		return operatorPrincipal{}, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	observability.SetVerifiedCaller(ctx, CredentialKindTenantOperator, credentialActor(cred), "project:"+cred.ProjectID)
	return operatorPrincipal{actor: credentialActor(cred), kind: OperatorKindTenantOperator}, nil
}
