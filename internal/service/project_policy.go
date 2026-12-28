package service

import (
	"context"
	"fmt"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
)

type resolvedProjectPolicyKey struct{}

// Admission reads the project policy even when transport routing
// used the default pin, or a native gRPC host supplied no project scope.
func (s *AuthService) activeProjectPolicyContext(ctx context.Context) (context.Context, error) {
	return projectPolicyContext(ctx, s.cfg, s.activeProjects, s.projectID(ctx), s.logger)
}

// projectPolicyContext returns ctx carrying the stored policy of the project
// projectID from store, which is the one place a request the transport pinned
// to the default project, or gave no project at all, learns what its project
// set. A request a credential or host resolved already carries it, and is read
// again here only so a project suspended since is refused. A nil store (a
// driver with no control plane) leaves ctx as it is.
func projectPolicyContext(ctx context.Context, cfg *config.Config, store ActiveProjectStore, projectID string, logger *zap.Logger) (context.Context, error) {
	if store == nil {
		return ctx, nil
	}
	if resolved, ok := ctx.Value(resolvedProjectPolicyKey{}).(string); ok && resolved == projectID {
		return ctx, nil
	}
	project, err := store.ActiveProjectByID(ctx, projectID)
	if err != nil {
		logger.Warn("project_policy_unavailable", zap.Error(err))
		return nil, fmt.Errorf("%w: project policy unavailable", ErrUnavailable)
	}
	if project == nil || project.ID != projectID {
		return nil, fmt.Errorf("%w: project is not active", ErrPermissionDenied)
	}
	scope := projectPolicyScope(ProjectScopeFromContext(ctx), project)
	scope.TakeHostDefaults(cfg)
	return context.WithValue(WithProjectScope(ctx, &scope), resolvedProjectPolicyKey{}, projectID), nil
}

// projectPolicyScope is the scope a request runs under for project with the
// project's stored policy in force. A scope the request already carries for the
// same project is kept, since its resolution holds what the stored row does not
// (auth domains, CORS, passkey, the credential that chose it, the env default
// project's policy); a scope for any other project, or for none, contributes
// nothing, so one project's settings never ride along under another's id.
func projectPolicyScope(existing *ProjectScope, project *AdminProject) ProjectScope {
	scope := ProjectScope{
		ProjectID: project.ID, StorageScopeID: project.StorageScopeID,
		OAuth: project.OAuth, Access: project.Access, Products: project.Products,
		Accounts: project.Accounts,
	}
	if existing != nil && existing.ProjectID == project.ID {
		scope = *existing
	}
	scope.ReturnURLs = project.ReturnURLs
	scope.Guardian = project.Guardian
	scope.AgeGate = project.AgeGate
	scope.EmailDelivery = project.EmailDelivery
	scope.IDV = project.IDV
	scope.LoginDefaults = project.Login
	scope.Sessions = project.Sessions
	scope.Lifetimes = project.Lifetimes
	scope.Cooldowns = project.Cooldowns
	scope.Jurisdictions = project.Jurisdictions
	return scope
}
