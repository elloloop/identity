package service

import (
	"context"
	"errors"
)

// ErrResourceServersUnmanaged is a call on a project's resource servers to a
// server that does not keep them per project: one without delegated OAuth,
// or without a control plane, where the default project's resource servers
// are GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON.
var ErrResourceServersUnmanaged = errors.New("this server does not register resource servers per project")

// resourceServerOperator is what the operator's calls on a project's
// resource servers need: the manager, nil where the server does not keep
// them, and the reader that scopes a call to the project it names.
type resourceServerOperator struct {
	manager *ProjectResourceServers
	scopes  ProjectScopeReader
}

// WithResourceServers wires the operator's calls on a project's resource
// servers and returns the service for chaining. A nil manager leaves them
// ErrResourceServersUnmanaged.
func (s *ControlPlaneAdminService) WithResourceServers(manager *ProjectResourceServers, scopes ProjectScopeReader) *ControlPlaneAdminService {
	s.resourceServers = resourceServerOperator{manager: manager, scopes: scopes}
	return s
}

// operatorResourceServerCall admits an operator call on a project's resource
// servers (operatorProjectCall) and returns the context scoped to the
// project, and the project's id as the scope resolved it.
func (s *ControlPlaneAdminService) operatorResourceServerCall(ctx context.Context, call OperatorCall, access operatorAccess) (context.Context, string, error) {
	var disabled error
	if s.resourceServers.manager == nil || s.resourceServers.scopes == nil {
		disabled = ErrResourceServersUnmanaged
	}
	ctx, _, err := s.operatorProjectCall(ctx, call, access, s.resourceServers.scopes, disabled)
	if err != nil {
		return nil, "", err
	}
	return ctx, ProjectScopeFromContext(ctx).ProjectID, nil
}

// AdminRegisterResourceServer registers a resource server for resource with
// the call's project and returns its secret, once.
func (s *ControlPlaneAdminService) AdminRegisterResourceServer(ctx context.Context, call OperatorCall, resource string) (*ResourceServer, string, error) {
	ctx, projectID, err := s.operatorResourceServerCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, "", err
	}
	return s.resourceServers.manager.Register(ctx, projectID, resource)
}

// AdminListResourceServers lists the call's project's resource servers.
func (s *ControlPlaneAdminService) AdminListResourceServers(ctx context.Context, call OperatorCall) ([]*ResourceServer, error) {
	ctx, projectID, err := s.operatorResourceServerCall(ctx, call, operatorRead)
	if err != nil {
		return nil, err
	}
	return s.resourceServers.manager.List(ctx, projectID)
}

// AdminDeleteResourceServer removes a resource server of the call's project.
func (s *ControlPlaneAdminService) AdminDeleteResourceServer(ctx context.Context, call OperatorCall, id string) error {
	ctx, projectID, err := s.operatorResourceServerCall(ctx, call, operatorWrite)
	if err != nil {
		return err
	}
	return s.resourceServers.manager.Delete(ctx, projectID, id)
}

// AdminRotateResourceServerSecret gives a resource server of the call's
// project a new secret, returned once.
func (s *ControlPlaneAdminService) AdminRotateResourceServerSecret(ctx context.Context, call OperatorCall, id string) (*ResourceServer, string, error) {
	ctx, projectID, err := s.operatorResourceServerCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, "", err
	}
	return s.resourceServers.manager.RotateSecret(ctx, projectID, id)
}

// WithResourceServers wires the console's calls on a project's resource
// servers and returns the service for chaining. A nil manager leaves them
// ErrResourceServersUnmanaged.
func (s *ProjectConsoleService) WithResourceServers(manager *ProjectResourceServers) *ProjectConsoleService {
	s.resourceServers = manager
	return s
}

// admitResourceServers admits a console call on a project's resource
// servers: an owner or admin of the project, and for a change a recent
// sign-in in the caller's own live session that proved a second factor
// (admitProjectCall), since a resource server's secret is a credential that
// reads the project's non-human identities' tokens. A change also needs
// manage_resource_servers among the owners' non-human identity actions, so
// the operator can keep it to themselves. Whether the server keeps resource
// servers per project is told only to a caller admitted to the project. It
// returns the context scoped to the project and the project's id as the
// admission resolved it.
func (s *ProjectConsoleService) admitResourceServers(ctx context.Context, call ConsoleCall, change bool) (context.Context, string, error) {
	ctx, caller, err := s.admitProjectCall(ctx, call, change)
	if err != nil {
		return nil, "", err
	}
	if change && !caller.settings.allowsNonHumanIdentityAction(NonHumanIdentityActionManageResourceServers) {
		return nil, "", ErrOwnerNonHumanIdentityActionDisabled
	}
	if s.resourceServers == nil {
		return nil, "", ErrResourceServersUnmanaged
	}
	return ctx, ProjectScopeFromContext(ctx).ProjectID, nil
}

// RegisterProjectResourceServer registers a resource server for resource
// with the call's project and returns its secret, once.
func (s *ProjectConsoleService) RegisterProjectResourceServer(ctx context.Context, call ConsoleCall, resource string) (*ResourceServer, string, error) {
	ctx, projectID, err := s.admitResourceServers(ctx, call, true)
	if err != nil {
		return nil, "", err
	}
	return s.resourceServers.Register(ctx, projectID, resource)
}

// ListProjectResourceServers lists the call's project's resource servers.
func (s *ProjectConsoleService) ListProjectResourceServers(ctx context.Context, call ConsoleCall) ([]*ResourceServer, error) {
	ctx, projectID, err := s.admitResourceServers(ctx, call, false)
	if err != nil {
		return nil, err
	}
	return s.resourceServers.List(ctx, projectID)
}

// DeleteProjectResourceServer removes a resource server of the call's
// project.
func (s *ProjectConsoleService) DeleteProjectResourceServer(ctx context.Context, call ConsoleCall, id string) error {
	ctx, projectID, err := s.admitResourceServers(ctx, call, true)
	if err != nil {
		return err
	}
	return s.resourceServers.Delete(ctx, projectID, id)
}

// RotateProjectResourceServerSecret gives a resource server of the call's
// project a new secret, returned once.
func (s *ProjectConsoleService) RotateProjectResourceServerSecret(ctx context.Context, call ConsoleCall, id string) (*ResourceServer, string, error) {
	ctx, projectID, err := s.admitResourceServers(ctx, call, true)
	if err != nil {
		return nil, "", err
	}
	return s.resourceServers.RotateSecret(ctx, projectID, id)
}
