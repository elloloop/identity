package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/tenant"
)

// SetTenantGroup makes a group of a company, or changes the name and the description of one.
func (c tenantCalls) SetTenantGroup(ctx context.Context, req *connect.Request[identitypb.SetTenantGroupRequest]) (*connect.Response[identitypb.SetTenantGroupResponse], error) {
	group, err := c.tenants.SetTenantGroup(ctx, tenant.SettingGroup{
		TenantID:    req.Msg.GetTenantId(),
		GroupID:     req.Msg.GetGroupId(),
		Name:        req.Msg.GetName(),
		Description: req.Msg.GetDescription(),
		RequestID:   req.Msg.GetClientRequestId(),
		Request:     req.Msg,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetTenantGroupResponse{Group: tenantGroupProto(group)}), nil
}

// RemoveTenantGroup deletes a group of a company that nothing names.
func (c tenantCalls) RemoveTenantGroup(ctx context.Context, req *connect.Request[identitypb.RemoveTenantGroupRequest]) (*connect.Response[identitypb.RemoveTenantGroupResponse], error) {
	if err := c.tenants.RemoveTenantGroup(ctx, req.Msg.GetTenantId(), req.Msg.GetGroupId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemoveTenantGroupResponse{}), nil
}

// ListTenantGroups returns a page of a company's groups by name.
func (c tenantCalls) ListTenantGroups(ctx context.Context, req *connect.Request[identitypb.ListTenantGroupsRequest]) (*connect.Response[identitypb.ListTenantGroupsResponse], error) {
	groups, next, err := c.tenants.ListTenantGroups(ctx,
		req.Msg.GetTenantId(), req.Msg.GetUserId(), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListTenantGroupsResponse{Groups: make([]*identitypb.TenantGroup, len(groups)), NextCursor: next}
	for i, group := range groups {
		answer.Groups[i] = tenantGroupProto(group)
	}
	return connect.NewResponse(answer), nil
}

// ChangeTenantGroupMembers puts people into a group of a company and takes others out, in one step.
func (c tenantCalls) ChangeTenantGroupMembers(ctx context.Context, req *connect.Request[identitypb.ChangeTenantGroupMembersRequest]) (*connect.Response[identitypb.ChangeTenantGroupMembersResponse], error) {
	group, err := c.tenants.ChangeTenantGroupMembers(ctx,
		req.Msg.GetTenantId(), req.Msg.GetGroupId(), req.Msg.GetAddUserIds(), req.Msg.GetRemoveUserIds())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ChangeTenantGroupMembersResponse{Group: tenantGroupProto(group)}), nil
}

// ListTenantGroupMembers returns a page of who is in a group of a company, by name.
func (c tenantCalls) ListTenantGroupMembers(ctx context.Context, req *connect.Request[identitypb.ListTenantGroupMembersRequest]) (*connect.Response[identitypb.ListTenantGroupMembersResponse], error) {
	members, next, err := c.tenants.ListTenantGroupMembers(ctx,
		req.Msg.GetTenantId(), req.Msg.GetGroupId(), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListTenantGroupMembersResponse{Members: make([]*identitypb.TenantMembership, len(members)), NextCursor: next}
	for i, member := range members {
		answer.Members[i] = memberProto(member)
	}
	return connect.NewResponse(answer), nil
}

// tenantGroupProto is a group of a company as its list shows it.
func tenantGroupProto(g store.TenantGroup) *identitypb.TenantGroup {
	return &identitypb.TenantGroup{
		GroupId:     g.ID,
		TenantId:    g.TenantID,
		Name:        g.Name,
		Description: g.Description,
		ByDirectory: g.ByDirectory,
		People:      intToProtoInt32(g.People),
		CreatedAt:   msToTimestamp(g.CreatedAtMs),
		UpdatedAt:   msToTimestamp(g.UpdatedAtMs),
	}
}
