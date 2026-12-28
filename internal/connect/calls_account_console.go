package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// ListProjectUsers lists the people of a project for its owner. The gate has put project_id in the context.
func (c accountCalls) ListProjectUsers(ctx context.Context, req *connect.Request[identitypb.ListProjectUsersRequest]) (*connect.Response[identitypb.ListProjectUsersResponse], error) {
	page, err := c.accounts.ProjectUsers(ctx, req.Msg.GetSearch(), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListProjectUsersResponse{
		NextCursor:     page.Next,
		TotalCount:     intToProtoInt32(page.Total),
		AllowedActions: page.Allowed,
	}
	for _, u := range page.Users {
		answer.Users = append(answer.Users, projectUserProto(u))
	}
	return connect.NewResponse(answer), nil
}

// GetProjectUser returns one account of a project for its owner.
func (c accountCalls) GetProjectUser(ctx context.Context, req *connect.Request[identitypb.GetProjectUserRequest]) (*connect.Response[identitypb.GetProjectUserResponse], error) {
	u, err := c.accounts.ProjectUserOf(ctx, req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetProjectUserResponse{User: projectUserProto(u)}), nil
}

// DeactivateProjectUser takes an account of a project out of use.
func (c accountCalls) DeactivateProjectUser(ctx context.Context, req *connect.Request[identitypb.DeactivateProjectUserRequest]) (*connect.Response[identitypb.DeactivateProjectUserResponse], error) {
	if err := c.accounts.DeactivateProjectUser(ctx, req.Msg.GetUserId(), req.Msg.GetReason()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeactivateProjectUserResponse{}), nil
}

// ReactivateProjectUser brings an account of a project back.
func (c accountCalls) ReactivateProjectUser(ctx context.Context, req *connect.Request[identitypb.ReactivateProjectUserRequest]) (*connect.Response[identitypb.ReactivateProjectUserResponse], error) {
	if err := c.accounts.ReactivateProjectUser(ctx, req.Msg.GetUserId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ReactivateProjectUserResponse{}), nil
}

// DeleteProjectUser deletes an account of a project for good.
func (c accountCalls) DeleteProjectUser(ctx context.Context, req *connect.Request[identitypb.DeleteProjectUserRequest]) (*connect.Response[identitypb.DeleteProjectUserResponse], error) {
	if err := c.accounts.DeleteProjectUser(ctx, req.Msg.GetUserId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeleteProjectUserResponse{}), nil
}

// SetProjectUserRole gives an account its role in a project.
func (c accountCalls) SetProjectUserRole(ctx context.Context, req *connect.Request[identitypb.SetProjectUserRoleRequest]) (*connect.Response[identitypb.SetProjectUserRoleResponse], error) {
	u, err := c.accounts.SetProjectUserRole(ctx, req.Msg.GetUserId(), req.Msg.GetRole())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetProjectUserRoleResponse{User: projectUserProto(u)}), nil
}
