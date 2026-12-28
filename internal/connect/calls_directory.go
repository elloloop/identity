package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/directory"
)

// Directories is what the calls about directories ask for. *directory.Service serves it.
type Directories interface {
	Directory(ctx context.Context, tenantID string) (directory.State, error)
	Set(ctx context.Context, tenantID string, c directory.Change) (directory.State, error)
	Rotate(ctx context.Context, tenantID string) (string, directory.State, error)
	Revoke(ctx context.Context, tenantID string) error
	ProjectToken(ctx context.Context, projectID string) (directory.ProjectToken, error)
	RotateProject(ctx context.Context, projectID string, byOwner bool) (string, directory.ProjectToken, error)
	RevokeProject(ctx context.Context, projectID string, byOwner bool) error
}

// directoryCalls serves the calls about a company's directory and about a project's own.
type directoryCalls struct {
	directories Directories
}

// GetDirectory says how the directory of the caller's company stands. The gate has checked that the caller is an admin
// there.
func (c directoryCalls) GetDirectory(ctx context.Context, req *connect.Request[identitypb.GetDirectoryRequest]) (*connect.Response[identitypb.GetDirectoryResponse], error) {
	state, err := c.directories.Directory(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetDirectoryResponse{Directory: directoryProto(state)}), nil
}

// SetDirectory changes how many people a directory may take out at once, and decides about those who wait. A number
// that was not sent stays as it is, and a 0 that was sent is the project's number.
func (c directoryCalls) SetDirectory(ctx context.Context, req *connect.Request[identitypb.SetDirectoryRequest]) (*connect.Response[identitypb.SetDirectoryResponse], error) {
	state, err := c.directories.Set(ctx, req.Msg.GetTenantId(), directory.Change{
		HoldAbove: req.Msg.HoldAbove, LetGo: req.Msg.GetLetWaitingGo(), Drop: req.Msg.GetDropWaiting(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetDirectoryResponse{Directory: directoryProto(state)}), nil
}

// RotateDirectoryToken gives a company's directory a new token, which this answer is the only one to show. So nothing
// between here and the admin may keep it.
func (c directoryCalls) RotateDirectoryToken(ctx context.Context, req *connect.Request[identitypb.RotateDirectoryTokenRequest]) (*connect.Response[identitypb.RotateDirectoryTokenResponse], error) {
	token, state, err := c.directories.Rotate(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	answer := connect.NewResponse(&identitypb.RotateDirectoryTokenResponse{Token: token, Directory: directoryProto(state)})
	answer.Header().Set("Cache-Control", "no-store")
	return answer, nil
}

// RevokeDirectoryToken ends the token of a company's directory at once.
func (c directoryCalls) RevokeDirectoryToken(ctx context.Context, req *connect.Request[identitypb.RevokeDirectoryTokenRequest]) (*connect.Response[identitypb.RevokeDirectoryTokenResponse], error) {
	if err := c.directories.Revoke(ctx, req.Msg.GetTenantId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeDirectoryTokenResponse{}), nil
}

// GetProjectSCIMToken tells a project's owner or admin whether the project's own directory has a token.
func (c directoryCalls) GetProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.GetProjectSCIMTokenRequest]) (*connect.Response[identitypb.GetProjectSCIMTokenResponse], error) {
	token, err := c.directories.ProjectToken(ctx, req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetProjectSCIMTokenResponse{Status: projectTokenProto(token)}), nil
}

// RotateProjectSCIMToken gives a project's own directory a new token, asked for by the project's owner or admin. This
// answer is the only one to show it.
func (c directoryCalls) RotateProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.RotateProjectSCIMTokenRequest]) (*connect.Response[identitypb.RotateProjectSCIMTokenResponse], error) {
	token, state, err := c.directories.RotateProject(ctx, req.Msg.GetProjectId(), true)
	if err != nil {
		return nil, err
	}
	answer := connect.NewResponse(&identitypb.RotateProjectSCIMTokenResponse{Token: token, Status: projectTokenProto(state)})
	answer.Header().Set("Cache-Control", "no-store")
	return answer, nil
}

// RevokeProjectSCIMToken ends the token of a project's own directory, asked for by the project's owner or admin.
func (c directoryCalls) RevokeProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.RevokeProjectSCIMTokenRequest]) (*connect.Response[identitypb.RevokeProjectSCIMTokenResponse], error) {
	if err := c.directories.RevokeProject(ctx, req.Msg.GetProjectId(), true); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeProjectSCIMTokenResponse{}), nil
}

// AdminGetProjectSCIMToken tells the host's staff whether a project's own directory has a token.
func (c directoryCalls) AdminGetProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.AdminGetProjectSCIMTokenRequest]) (*connect.Response[identitypb.AdminGetProjectSCIMTokenResponse], error) {
	token, err := c.directories.ProjectToken(ctx, req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminGetProjectSCIMTokenResponse{Status: projectTokenProto(token)}), nil
}

// AdminRotateProjectSCIMToken gives a project's own directory a new token, asked for by the host's staff. What the
// console lets owners do does not bind them.
func (c directoryCalls) AdminRotateProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.AdminRotateProjectSCIMTokenRequest]) (*connect.Response[identitypb.AdminRotateProjectSCIMTokenResponse], error) {
	token, state, err := c.directories.RotateProject(ctx, req.Msg.GetProjectId(), false)
	if err != nil {
		return nil, err
	}
	answer := connect.NewResponse(&identitypb.AdminRotateProjectSCIMTokenResponse{Token: token, Status: projectTokenProto(state)})
	answer.Header().Set("Cache-Control", "no-store")
	return answer, nil
}

// AdminRevokeProjectSCIMToken ends the token of a project's own directory, asked for by the host's staff.
func (c directoryCalls) AdminRevokeProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.AdminRevokeProjectSCIMTokenRequest]) (*connect.Response[identitypb.AdminRevokeProjectSCIMTokenResponse], error) {
	if err := c.directories.RevokeProject(ctx, req.Msg.GetProjectId(), false); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminRevokeProjectSCIMTokenResponse{}), nil
}
