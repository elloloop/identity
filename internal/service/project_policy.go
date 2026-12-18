package service

import (
	"context"
	"fmt"

	"github.com/elloloop/identity/internal/observability"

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
		observability.LoggerFor(ctx, logger).Warn("project_policy_unavailable", zap.Error(err))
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
		Accounts: project.Accounts, Branding: project.Branding, Links: project.Links,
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

// requiresDateOfBirth is whether the request's project makes every account give
// a date of birth: its own age_gate.require_dob, or the server's
// GATEWAY_AGEGATE_REQUIRE_DOB where the project took the host default. With no
// project in scope there is no one else for the server's value to reach.
func (s *AuthService) requiresDateOfBirth(ctx context.Context) bool {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return s.cfg.AgeGateRequireDOB
	}
	return scope.AgeGate.RequireDOB || (usesHostDefault(scope.AgeGate.Source) && s.cfg.AgeGateRequireDOB)
}

// requiresIdentityVerification reports whether the request's project makes
// its people pass identity verification before a session. It reads the
// project's stored policy (activeProjectPolicyContext), so the answer is the
// project's own however the request was routed; the server's
// GATEWAY_IDV_REQUIRED counts only where the project takes the host's
// default, which the host's own projects do unless their settings say
// otherwise (sourceForProject); a deployment with no control plane has the
// default project alone.
func (s *AuthService) requiresIdentityVerification(ctx context.Context) (bool, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return false, err
	}
	var policy ProjectIDVConfig
	if scope := ProjectScopeFromContext(ctx); scope != nil {
		policy = scope.IDV
	}
	return policy.requires(s.cfg, s.projectID(ctx)), nil
}

func (s *AuthService) requireAgeGateForDOB(ctx context.Context) error {
	if s.requiresDateOfBirth(ctx) && !s.ageGate.Enabled() {
		observability.LoggerFor(ctx, s.logger).Warn("required_dob_classification_disabled", zap.String("project_id", s.projectID(ctx)))
		return fmt.Errorf("%w: project requires date of birth but age classification is disabled", ErrUnavailable)
	}
	return nil
}
