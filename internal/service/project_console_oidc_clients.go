package service

import (
	"context"

	"github.com/elloloop/identity/pkg/audit"
)

// WithOIDCProvider wires the console's calls on a project's OpenID Connect
// clients and returns the service for chaining.
func (s *ProjectConsoleService) WithOIDCProvider(provider *OIDCProviderService) *ProjectConsoleService {
	s.oidc = provider
	return s
}

// admitOIDCClients admits a console call on a project's OpenID Connect
// clients: a console account that is an owner or admin of the project
// (admitProjectUsers). A change also needs a session no recovery hold binds
// and a sign-in within console.reauthentication_max_age_seconds, as every
// console action does: a client's secret is a credential that signs the
// project's humans in to an application. It returns the request scoped to
// the project, recording the console account as the actor.
func (s *ProjectConsoleService) admitOIDCClients(ctx context.Context, call ConsoleCall, change bool) (context.Context, error) {
	if s.oidc == nil {
		return nil, ErrOIDCProviderDisabled
	}
	var (
		caller consoleCaller
		err    error
	)
	if change {
		caller, err = s.requireConsoleChange(ctx, call.CallerID, call.SignIn)
	} else {
		caller, err = s.requireConsoleAccount(ctx, call.CallerID)
	}
	if err != nil {
		return nil, err
	}
	projectCtx, _, err := s.admitProjectUsers(ctx, caller, call.ProjectID)
	if err != nil {
		return nil, err
	}
	if change && !signedInWithin(s.nowFunc(), call.SignIn.AuthTimeSec, caller.settings.reauthenticationMaxAge()) {
		return nil, ErrConsoleReauthenticationRequired
	}
	return audit.ContextWithActor(projectCtx, call.CallerID), nil
}

// CreateProjectOIDCClient registers a client in the call's project
// (OIDCProviderService.CreateClient).
func (s *ProjectConsoleService) CreateProjectOIDCClient(ctx context.Context, call ConsoleCall, clientType string, settings OIDCClientSettings) (*OIDCClient, string, error) {
	ctx, err := s.admitOIDCClients(ctx, call, true)
	if err != nil {
		return nil, "", err
	}
	return s.oidc.CreateClient(ctx, call.CallerID, clientType, settings)
}

// GetProjectOIDCClient reads a client of the call's project.
func (s *ProjectConsoleService) GetProjectOIDCClient(ctx context.Context, call ConsoleCall, id string) (*OIDCClient, error) {
	ctx, err := s.admitOIDCClients(ctx, call, false)
	if err != nil {
		return nil, err
	}
	return s.oidc.GetClient(ctx, id)
}

// ListProjectOIDCClients pages through the call's project's clients.
func (s *ProjectConsoleService) ListProjectOIDCClients(ctx context.Context, call ConsoleCall, afterID string, limit int) ([]*OIDCClient, error) {
	ctx, err := s.admitOIDCClients(ctx, call, false)
	if err != nil {
		return nil, err
	}
	return s.oidc.ListClients(ctx, afterID, limit)
}

// UpdateProjectOIDCClient replaces a client's settings at expectedRevision.
func (s *ProjectConsoleService) UpdateProjectOIDCClient(ctx context.Context, call ConsoleCall, id string, expectedRevision int64, settings OIDCClientSettings) (*OIDCClient, error) {
	ctx, err := s.admitOIDCClients(ctx, call, true)
	if err != nil {
		return nil, err
	}
	return s.oidc.UpdateClient(ctx, call.CallerID, id, expectedRevision, settings)
}

// RotateProjectOIDCClientSecret gives a confidential client a new secret.
func (s *ProjectConsoleService) RotateProjectOIDCClientSecret(ctx context.Context, call ConsoleCall, id string, expectedRevision int64) (*OIDCClient, string, error) {
	ctx, err := s.admitOIDCClients(ctx, call, true)
	if err != nil {
		return nil, "", err
	}
	return s.oidc.RotateClientSecret(ctx, call.CallerID, id, expectedRevision)
}
