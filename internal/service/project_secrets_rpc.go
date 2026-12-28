package service

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/pkg/audit"
)

// WithProjectSecrets wires the operator's calls on a project's integration
// secrets and returns the service for chaining. Without it they are
// ErrUnimplemented.
func (s *ControlPlaneAdminService) WithProjectSecrets(secrets *ProjectSecrets) *ControlPlaneAdminService {
	s.secrets = secrets
	return s
}

// operatorSecretsCall admits an operator call on a project's secrets. It
// returns the context bound to the operator, which records who acted.
func (s *ControlPlaneAdminService) operatorSecretsCall(ctx context.Context, projectID string) (context.Context, error) {
	op, err := s.authorize(ctx)
	if err != nil {
		return nil, err
	}
	if s.secrets == nil {
		return nil, ErrUnimplemented
	}
	if strings.TrimSpace(projectID) == "" {
		return nil, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	return op.bind(ctx), nil
}

// AdminSetProjectSecret sets the project's secret called name, or clears it
// when value is empty (ProjectSecrets.Set). The value is never returned.
func (s *ControlPlaneAdminService) AdminSetProjectSecret(ctx context.Context, projectID, name, value string) (ProjectSecretStatus, error) {
	ctx, err := s.operatorSecretsCall(ctx, projectID)
	if err != nil {
		return ProjectSecretStatus{}, err
	}
	return s.secrets.Set(ctx, projectID, name, value)
}

// AdminListProjectSecrets reports whether the project has set each secret it
// can hold, and when (ProjectSecrets.List).
func (s *ControlPlaneAdminService) AdminListProjectSecrets(ctx context.Context, projectID string) ([]ProjectSecretStatus, error) {
	ctx, err := s.operatorSecretsCall(ctx, projectID)
	if err != nil {
		return nil, err
	}
	return s.secrets.List(ctx, projectID)
}

// admitProjectCall admits a console call on one of the caller's projects: a
// console account that is an owner or admin of the project
// (admitProjectUsers). It returns the request scoped to the project, recording
// the console account as the actor, the caller with the console's settings, and
// the project's canonical id, which every later step uses in place of the id as
// the caller sent it. What the session has to have shown for a change is the
// gate's rule (identity.Asks).
func (s *ProjectConsoleService) admitProjectCall(ctx context.Context, call ConsoleCall) (context.Context, consoleCaller, string, error) {
	if err := requireProjectNamed(call.ProjectID); err != nil {
		return nil, consoleCaller{}, "", err
	}
	caller, err := s.requireConsoleAccount(ctx, call.CallerID)
	if err != nil {
		return nil, consoleCaller{}, "", err
	}
	projectCtx, project, err := s.admitProjectUsers(ctx, caller, call.ProjectID)
	if err != nil {
		return nil, consoleCaller{}, "", err
	}
	return audit.ContextWithActor(projectCtx, call.CallerID), caller, project.ID, nil
}

// SetProjectSecret sets the call's project's secret called name, or clears it
// when value is empty (ProjectSecrets.Set). The value is never returned.
func (s *ProjectConsoleService) SetProjectSecret(ctx context.Context, call ConsoleCall, name, value string) (ProjectSecretStatus, error) {
	if s.secrets == nil {
		return ProjectSecretStatus{}, ErrUnimplemented
	}
	ctx, caller, projectID, err := s.admitProjectCall(ctx, call)
	if err != nil {
		return ProjectSecretStatus{}, err
	}
	def, err := projectSecretDef(name)
	if err != nil {
		return ProjectSecretStatus{}, err
	}
	// The operator decides which sections of a project's config its owners
	// may change, and a secret is part of its section.
	if !slices.Contains(caller.settings.editableSettings(), def.Section()) {
		return ProjectSecretStatus{}, fmt.Errorf("%w: %q is a section a project's owners cannot change, so neither can they set %q",
			ErrPermissionDenied, def.Section(), def.Name)
	}
	if err := refuseUnpermittedSecret(def.Name, s.serverConfig); err != nil {
		return ProjectSecretStatus{}, err
	}
	return s.secrets.Set(ctx, projectID, name, value)
}

// ListProjectSecrets reports whether the call's project has set each secret
// it can hold, and when (ProjectSecrets.List).
func (s *ProjectConsoleService) ListProjectSecrets(ctx context.Context, call ConsoleCall) ([]ProjectSecretStatus, error) {
	if s.secrets == nil {
		return nil, ErrUnimplemented
	}
	ctx, _, projectID, err := s.admitProjectCall(ctx, call)
	if err != nil {
		return nil, err
	}
	return s.secrets.List(ctx, projectID)
}

// refuseUnpermittedHostDefaults refuses a member's write that moves an
// integration of project, as requireMember resolved it, to the host's default
// where the host has not let owners choose it (refuseUnpermittedHostDefaults).
func (s *ProjectConsoleService) refuseUnpermittedHostDefaults(project *MemberProject, current, next string) error {
	before, err := parseStoredConfig(current)
	if err != nil {
		return err
	}
	after, err := parseStoredConfig(next)
	if err != nil {
		return err
	}
	return refuseUnpermittedHostDefaults(project, before, after, s.serverConfig)
}
