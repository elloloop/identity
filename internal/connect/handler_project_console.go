package connect

import (
	"context"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// The project console RPCs (ADR-0022, ADR-0023) are called by a signed-in
// account of the server's developer project, so the auth middleware has
// verified a user JWT before any of them runs and the handler reads the
// caller from the headers it injected. Who that caller may act for is the service's
// decision (service.ProjectConsoleService), not the handler's.
//
// h.console is nil unless the console is enabled on a build with a control
// plane, which yields Unimplemented for every one of them.

// WithProjectConsole sets the service behind the project console RPCs. A nil
// service leaves them Unimplemented.
func (h *IdentityHandler) WithProjectConsole(console *service.ProjectConsoleService) *IdentityHandler {
	h.console = console
	return h
}

// consoleCaller returns the authenticated caller of a console RPC, or the
// error that refuses the call: Unimplemented with no console, Unauthenticated
// with no session.
func (h *IdentityHandler) consoleCaller(headers headerReader) (string, error) {
	if h.console == nil {
		return "", connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	userID := authenticatedUserID(headers)
	if userID == "" {
		return "", toConnectError(service.ErrUnauthenticated)
	}
	return userID, nil
}

func consoleProjectToProto(p *service.MemberProject) *identitypb.ConsoleProject {
	return &identitypb.ConsoleProject{
		ProjectId:      p.ID,
		Name:           p.Name,
		Role:           p.Role,
		PublishableKey: p.PublishableKey,
		CreatedAt:      msToTimestamp(p.CreatedAtMs),
	}
}

// CreateProject creates a project the authenticated caller owns.
func (h *IdentityHandler) CreateProject(
	ctx context.Context,
	req *connect.Request[identitypb.CreateProjectRequest],
) (*connect.Response[identitypb.CreateProjectResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	project, err := h.console.CreateProject(
		ctx, userID, authenticatedSignIn(req.Header()), req.Msg.GetName(),
		clientIP(req.Header()), clientUserAgent(req.Header()),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CreateProjectResponse{Project: consoleProjectToProto(project)}), nil
}

// ListMyProjects lists the projects the authenticated caller manages.
func (h *IdentityHandler) ListMyProjects(
	ctx context.Context,
	req *connect.Request[identitypb.ListMyProjectsRequest],
) (*connect.Response[identitypb.ListMyProjectsResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	projects, canCreate, err := h.console.ListMyProjects(ctx, userID)
	if err != nil {
		return nil, toConnectError(err)
	}
	out := make([]*identitypb.ConsoleProject, 0, len(projects))
	for _, p := range projects {
		out = append(out, consoleProjectToProto(p))
	}
	return connect.NewResponse(&identitypb.ListMyProjectsResponse{
		Projects:         out,
		CanCreateProject: canCreate,
	}), nil
}

// GetProjectSettings reads the member-editable part of a project's config.
func (h *IdentityHandler) GetProjectSettings(
	ctx context.Context,
	req *connect.Request[identitypb.GetProjectSettingsRequest],
) (*connect.Response[identitypb.GetProjectSettingsResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	settings, version, editable, err := h.console.GetProjectSettings(ctx, userID, req.Msg.GetProjectId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.GetProjectSettingsResponse{
		SettingsJson: settings, Version: version, EditableSections: editable,
	}), nil
}

// UpdateProjectSettings changes the member-editable part of a project's
// config.
func (h *IdentityHandler) UpdateProjectSettings(
	ctx context.Context,
	req *connect.Request[identitypb.UpdateProjectSettingsRequest],
) (*connect.Response[identitypb.UpdateProjectSettingsResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	settings, version, err := h.console.UpdateProjectSettings(
		ctx, userID, authenticatedSignIn(req.Header()),
		req.Msg.GetProjectId(), req.Msg.GetSettingsJson(), req.Msg.GetExpectedVersion(),
		clientIP(req.Header()), clientUserAgent(req.Header()),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.UpdateProjectSettingsResponse{SettingsJson: settings, Version: version}), nil
}

func projectUserToProto(u *service.ProjectUser) *identitypb.ProjectUser {
	pb := &identitypb.ProjectUser{
		UserId:           u.ID,
		Email:            u.Email,
		Username:         u.Username,
		Name:             u.Name,
		Role:             u.Role,
		Status:           userStatusToProto(u.Status),
		EmailVerified:    u.EmailVerified,
		NonHumanIdentity: u.NonHumanIdentity,
		Child:            u.Child,
		LastLoginAt:      msToTimestamp(u.LastLoginAtMs),
	}
	if !u.CreatedAt.IsZero() {
		pb.CreatedAt = timestamppb.New(u.CreatedAt)
	}
	return pb
}

// ListProjectUsers pages through the accounts of a project the caller is a
// member of.
func (h *IdentityHandler) ListProjectUsers(
	ctx context.Context,
	req *connect.Request[identitypb.ListProjectUsersRequest],
) (*connect.Response[identitypb.ListProjectUsersResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	page, err := h.console.ListProjectUsers(
		ctx, userID, req.Msg.GetProjectId(), req.Msg.GetSearch(), req.Msg.GetCursor(), int(req.Msg.GetLimit()),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	out := make([]*identitypb.ProjectUser, 0, len(page.Users))
	for _, u := range page.Users {
		out = append(out, projectUserToProto(u))
	}
	return connect.NewResponse(&identitypb.ListProjectUsersResponse{
		Users: out, NextCursor: page.NextCursor, TotalCount: intToProtoInt32(page.TotalCount),
		AllowedActions: page.AllowedActions,
	}), nil
}

// GetProjectUser reads one account of a project the caller is a member of.
func (h *IdentityHandler) GetProjectUser(
	ctx context.Context,
	req *connect.Request[identitypb.GetProjectUserRequest],
) (*connect.Response[identitypb.GetProjectUserResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	user, err := h.console.GetProjectUser(ctx, userID, req.Msg.GetProjectId(), req.Msg.GetUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.GetProjectUserResponse{User: projectUserToProto(user)}), nil
}

// InviteProjectUser invites an address to a project the caller is a member
// of.
func (h *IdentityHandler) InviteProjectUser(
	ctx context.Context,
	req *connect.Request[identitypb.InviteProjectUserRequest],
) (*connect.Response[identitypb.InviteProjectUserResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	user, emailSent, err := h.console.InviteProjectUser(
		ctx, userID, authenticatedSignIn(req.Header()),
		req.Msg.GetProjectId(), req.Msg.GetEmail(), req.Msg.GetName(), req.Msg.GetRole(),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.InviteProjectUserResponse{User: projectUserToProto(user), EmailSent: emailSent}), nil
}

// DeactivateProjectUser deactivates an account of a project the caller is a
// member of.
func (h *IdentityHandler) DeactivateProjectUser(
	ctx context.Context,
	req *connect.Request[identitypb.DeactivateProjectUserRequest],
) (*connect.Response[identitypb.DeactivateProjectUserResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	if err := h.console.DeactivateProjectUser(
		ctx, userID, authenticatedSignIn(req.Header()),
		req.Msg.GetProjectId(), req.Msg.GetUserId(), req.Msg.GetReason(),
	); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeactivateProjectUserResponse{}), nil
}

// ReactivateProjectUser reactivates an account of a project the caller is a
// member of.
func (h *IdentityHandler) ReactivateProjectUser(
	ctx context.Context,
	req *connect.Request[identitypb.ReactivateProjectUserRequest],
) (*connect.Response[identitypb.ReactivateProjectUserResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	if err := h.console.ReactivateProjectUser(
		ctx, userID, authenticatedSignIn(req.Header()), req.Msg.GetProjectId(), req.Msg.GetUserId(),
	); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ReactivateProjectUserResponse{}), nil
}

// DeleteProjectUser deletes an account of a project the caller is a member
// of.
func (h *IdentityHandler) DeleteProjectUser(
	ctx context.Context,
	req *connect.Request[identitypb.DeleteProjectUserRequest],
) (*connect.Response[identitypb.DeleteProjectUserResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	if err := h.console.DeleteProjectUser(
		ctx, userID, authenticatedSignIn(req.Header()), req.Msg.GetProjectId(), req.Msg.GetUserId(),
	); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeleteProjectUserResponse{}), nil
}

// SendProjectUserPasswordReset mails an account of a project the caller is a
// member of its password reset link.
func (h *IdentityHandler) SendProjectUserPasswordReset(
	ctx context.Context,
	req *connect.Request[identitypb.SendProjectUserPasswordResetRequest],
) (*connect.Response[identitypb.SendProjectUserPasswordResetResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	if err := h.console.SendProjectUserPasswordReset(
		ctx, userID, authenticatedSignIn(req.Header()), req.Msg.GetProjectId(), req.Msg.GetUserId(),
	); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SendProjectUserPasswordResetResponse{}), nil
}

// SetProjectUserRole sets the role of an account of a project the caller is a
// member of.
func (h *IdentityHandler) SetProjectUserRole(
	ctx context.Context,
	req *connect.Request[identitypb.SetProjectUserRoleRequest],
) (*connect.Response[identitypb.SetProjectUserRoleResponse], error) {
	userID, err := h.consoleCaller(req.Header())
	if err != nil {
		return nil, err
	}
	user, err := h.console.SetProjectUserRole(
		ctx, userID, authenticatedSignIn(req.Header()),
		req.Msg.GetProjectId(), req.Msg.GetUserId(), req.Msg.GetRole(),
	)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SetProjectUserRoleResponse{User: projectUserToProto(user)}), nil
}
