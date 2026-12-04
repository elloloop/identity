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

// operatorSecretsCall admits an operator call on a project's secrets: the
// admin secret or a platform admin, never a tenant_operator credential, whose
// authority is a tenant's and not the project's. It returns the context bound
// to the operator, which records who acted.
func (s *ControlPlaneAdminService) operatorSecretsCall(ctx context.Context, call OperatorCall, access operatorAccess) (context.Context, error) {
	op, err := s.authorize(ctx, call.Credentials, access)
	if err != nil {
		return nil, err
	}
	if op.isCredential() {
		return nil, ErrPermissionDenied
	}
	if s.secrets == nil {
		return nil, ErrUnimplemented
	}
	if strings.TrimSpace(call.ProjectID) == "" {
		return nil, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	return op.bind(ctx), nil
}

// AdminSetProjectSecret sets the project's secret called name, or clears it
// when value is empty (ProjectSecrets.Set). The value is never returned.
func (s *ControlPlaneAdminService) AdminSetProjectSecret(ctx context.Context, call OperatorCall, name, value string) (ProjectSecretStatus, error) {
	ctx, err := s.operatorSecretsCall(ctx, call, operatorWrite)
	if err != nil {
		return ProjectSecretStatus{}, err
	}
	return s.secrets.Set(ctx, call.ProjectID, name, value)
}

// AdminListProjectSecrets reports whether the project has set each secret it
// can hold, and when (ProjectSecrets.List).
func (s *ControlPlaneAdminService) AdminListProjectSecrets(ctx context.Context, call OperatorCall) ([]ProjectSecretStatus, error) {
	ctx, err := s.operatorSecretsCall(ctx, call, operatorRead)
	if err != nil {
		return nil, err
	}
	return s.secrets.List(ctx, call.ProjectID)
}

// admitProjectCall admits a console call on one of the caller's projects: a
// console account that is an owner or admin of the project
// (admitProjectUsers). A change also needs a session no recovery hold binds,
// a sign-in within console.reauthentication_max_age_seconds, and a live
// session that proved a second factor, as enrolling a non-human identity's key
// does: a secret is a credential, and one planted by a stolen session would
// outlive it. It returns the request scoped to the project, recording the
// console account as the actor, the caller with the console's settings, and
// the project's canonical id, which every later step uses in place of the id
// as the caller sent it.
func (s *ProjectConsoleService) admitProjectCall(ctx context.Context, call ConsoleCall, change bool) (context.Context, consoleCaller, string, error) {
	// A change's session check reads the console session through the auth
	// service, so without it no change can be told to have a second factor:
	// every change call is unimplemented, never let through.
	if change && s.nonHumanIdentities == nil {
		return nil, consoleCaller{}, "", ErrUnimplemented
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
		return nil, consoleCaller{}, "", err
	}
	projectCtx, admitted, err := s.admitProjectUsers(ctx, caller, call.ProjectID)
	if err != nil {
		return nil, consoleCaller{}, "", err
	}
	if change {
		if err := s.requireSecretSession(ctx, call, caller); err != nil {
			return nil, consoleCaller{}, "", err
		}
	}
	return audit.ContextWithActor(projectCtx, call.CallerID), caller, admitted.project.ID, nil
}

// requireSecretSession holds a change to a project's secrets, or to where its
// emailed links point (requireLinkBaseAuthority), to a recent sign-in and to
// a console session the server still holds that proved a second factor
// (consoleSession reads it).
func (s *ProjectConsoleService) requireSecretSession(ctx context.Context, call ConsoleCall, caller consoleCaller) error {
	if !signedInWithin(s.nowFunc(), call.SignIn.AuthTimeSec, caller.settings.reauthenticationMaxAge()) {
		return ErrConsoleReauthenticationRequired
	}
	live, secondFactor, err := s.consoleSession(ctx, call)
	if err != nil {
		return err
	}
	if !live {
		return ErrConsoleReauthenticationRequired
	}
	if !secondFactor {
		return ErrProjectSecretSecondFactorRequired
	}
	return nil
}

// SetProjectSecret sets the call's project's secret called name, or clears it
// when value is empty (ProjectSecrets.Set). The value is never returned.
func (s *ProjectConsoleService) SetProjectSecret(ctx context.Context, call ConsoleCall, name, value string) (ProjectSecretStatus, error) {
	if s.secrets == nil {
		return ProjectSecretStatus{}, ErrUnimplemented
	}
	ctx, caller, projectID, err := s.admitProjectCall(ctx, call, true)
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
	ctx, _, projectID, err := s.admitProjectCall(ctx, call, false)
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
