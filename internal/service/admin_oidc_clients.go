package service

import (
	"context"
	"fmt"
	"strings"
)

// oidcOperator is what the operator's calls on a project's OpenID Connect
// clients need: the provider, and the reader that scopes a call to the
// project it names.
type oidcOperator struct {
	provider *OIDCProviderService
	scopes   ProjectScopeReader
}

// WithOIDCProvider wires the operator's calls on a project's OpenID Connect
// clients and returns the service for chaining. Without it they are
// ErrOIDCProviderDisabled.
func (s *ControlPlaneAdminService) WithOIDCProvider(provider *OIDCProviderService, scopes ProjectScopeReader) *ControlPlaneAdminService {
	s.oidc = oidcOperator{provider: provider, scopes: scopes}
	return s
}

// operatorOIDCCall admits an operator call on a project's OpenID Connect
// clients: the admin secret or a platform admin, never a tenant_operator
// credential, whose authority is a tenant's and not the project's. It
// returns the context scoped to the project named and the actor to record.
func (s *ControlPlaneAdminService) operatorOIDCCall(ctx context.Context, call OperatorCall, access operatorAccess) (context.Context, string, error) {
	op, err := s.authorize(ctx, call.Credentials, access)
	if err != nil {
		return nil, "", err
	}
	if op.isCredential() {
		return nil, "", ErrPermissionDenied
	}
	if s.oidc.provider == nil || s.oidc.scopes == nil {
		return nil, "", ErrOIDCProviderDisabled
	}
	projectID := strings.TrimSpace(call.ProjectID)
	if projectID == "" {
		return nil, "", fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	resolved, err := s.oidc.scopes.ResolveByID(ctx, projectID)
	if err != nil {
		return nil, "", err
	}
	if resolved == nil {
		return nil, "", fmt.Errorf("%w: project", ErrNotFound)
	}
	actor := op.actor
	if actor == "" {
		actor = OperatorActorID
	}
	return op.bind(WithProjectScope(ctx, resolved.Scope())), actor, nil
}

// AdminCreateOIDCClient registers a client in the call's project and
// returns its secret, once, for a confidential client.
func (s *ControlPlaneAdminService) AdminCreateOIDCClient(ctx context.Context, call OperatorCall, clientType string, settings OIDCClientSettings) (*OIDCClient, string, error) {
	ctx, actor, err := s.operatorOIDCCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, "", err
	}
	return s.oidc.provider.CreateClient(ctx, actor, clientType, settings)
}

// AdminGetOIDCClient reads a client of the call's project.
func (s *ControlPlaneAdminService) AdminGetOIDCClient(ctx context.Context, call OperatorCall, id string) (*OIDCClient, error) {
	ctx, _, err := s.operatorOIDCCall(ctx, call, operatorRead)
	if err != nil {
		return nil, err
	}
	return s.oidc.provider.GetClient(ctx, id)
}

// AdminListOIDCClients pages through the call's project's clients.
func (s *ControlPlaneAdminService) AdminListOIDCClients(ctx context.Context, call OperatorCall, afterID string, limit int) ([]*OIDCClient, error) {
	ctx, _, err := s.operatorOIDCCall(ctx, call, operatorRead)
	if err != nil {
		return nil, err
	}
	return s.oidc.provider.ListClients(ctx, afterID, limit)
}

// AdminUpdateOIDCClient replaces a client's settings at expectedRevision.
func (s *ControlPlaneAdminService) AdminUpdateOIDCClient(ctx context.Context, call OperatorCall, id string, expectedRevision int64, settings OIDCClientSettings) (*OIDCClient, error) {
	ctx, actor, err := s.operatorOIDCCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, err
	}
	return s.oidc.provider.UpdateClient(ctx, actor, id, expectedRevision, settings)
}

// AdminRotateOIDCClientSecret gives a confidential client a new secret.
func (s *ControlPlaneAdminService) AdminRotateOIDCClientSecret(ctx context.Context, call OperatorCall, id string, expectedRevision int64) (*OIDCClient, string, error) {
	ctx, actor, err := s.operatorOIDCCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, "", err
	}
	return s.oidc.provider.RotateClientSecret(ctx, actor, id, expectedRevision)
}
