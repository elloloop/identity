package service

import (
	"context"
	"fmt"

	"go.uber.org/zap"
)

type resolvedProjectPolicyKey struct{}

// Admission reads the project policy even when transport routing
// used the default pin, or a native gRPC host supplied no project scope.
func (s *AuthService) activeProjectPolicyContext(ctx context.Context) (context.Context, error) {
	if s.activeProjects == nil {
		return ctx, nil
	}
	projectID := s.projectID(ctx)
	if resolved, ok := ctx.Value(resolvedProjectPolicyKey{}).(string); ok && resolved == projectID {
		return ctx, nil
	}
	project, err := s.activeProjects.ActiveProjectByID(ctx, projectID)
	if err != nil {
		s.logger.Warn("project_policy_unavailable", zap.Error(err))
		return nil, fmt.Errorf("%w: project policy unavailable", ErrUnavailable)
	}
	if project == nil || project.ID != projectID {
		return nil, fmt.Errorf("%w: project is not active", ErrPermissionDenied)
	}
	scope := ProjectScope{
		ProjectID: projectID, StorageScopeID: project.StorageScopeID,
		OAuth: project.OAuth, Access: project.Access, Products: project.Products,
		Accounts: project.Accounts, Branding: project.Branding,
	}
	if existing := ProjectScopeFromContext(ctx); existing != nil {
		scope = *existing
	}
	scope.ProjectID = projectID
	scope.ReturnURLs = project.ReturnURLs
	scope.Guardian = project.Guardian
	scope.AgeGate = project.AgeGate
	scope.EmailDelivery = project.EmailDelivery
	scope.IDV = project.IDV
	scope.Jurisdictions = project.Jurisdictions
	scope.TakeHostDefaults(s.cfg)
	return context.WithValue(WithProjectScope(ctx, &scope), resolvedProjectPolicyKey{}, projectID), nil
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
		s.logger.Warn("required_dob_classification_disabled", zap.String("project_id", s.projectID(ctx)))
		return fmt.Errorf("%w: project requires date of birth but age classification is disabled", ErrUnavailable)
	}
	return nil
}
