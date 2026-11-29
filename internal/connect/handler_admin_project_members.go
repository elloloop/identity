package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

func projectMemberToProto(m *service.ProjectMemberAccount) *identitypb.ProjectMember {
	if m == nil {
		return nil
	}
	return &identitypb.ProjectMember{
		ProjectId: m.ProjectID,
		UserId:    m.UserID,
		Role:      m.Role,
		Email:     m.Email,
		Name:      m.Name,
		CreatedAt: msToTimestamp(m.CreatedAtMs),
	}
}

func pendingProjectOwnerToProto(a *service.OwnerAdmission) *identitypb.PendingProjectOwner {
	if a == nil {
		return nil
	}
	return &identitypb.PendingProjectOwner{
		AdmissionId: a.ID,
		ProjectId:   a.ProjectID,
		Method:      a.Method,
		Email:       a.Email,
		UserId:      a.UserID,
		ExpiresAt:   msToTimestamp(a.ExpiresAtMs),
		CreatedAt:   msToTimestamp(a.CreatedAtMs),
	}
}

// AdminAppointProjectOwner makes someone the owner of a project.
// Operator-only.
func (h *IdentityHandler) AdminAppointProjectOwner(
	ctx context.Context,
	req *connect.Request[identitypb.AdminAppointProjectOwnerRequest],
) (*connect.Response[identitypb.AdminAppointProjectOwnerResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	result, err := h.controlAdmin.AdminAppointProjectOwner(ctx, operatorCredentials(req.Header()), service.OwnerAppointment{
		ProjectID: req.Msg.GetProjectId(),
		Method:    req.Msg.GetMethod(),
		Email:     req.Msg.GetEmail(),
		UserID:    req.Msg.GetUserId(),
	})
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminAppointProjectOwnerResponse{
		Member:    projectMemberToProto(result.Member),
		Pending:   pendingProjectOwnerToProto(result.Pending),
		EmailSent: result.EmailSent,
	}), nil
}

// AdminListProjectMembers lists a project's console members and its pending
// appointments. Operator-only.
func (h *IdentityHandler) AdminListProjectMembers(
	ctx context.Context,
	req *connect.Request[identitypb.AdminListProjectMembersRequest],
) (*connect.Response[identitypb.AdminListProjectMembersResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	members, pending, err := h.controlAdmin.AdminListProjectMembers(ctx, operatorCredentials(req.Header()), req.Msg.GetProjectId())
	if err != nil {
		return nil, toConnectError(err)
	}
	resp := &identitypb.AdminListProjectMembersResponse{
		Members: make([]*identitypb.ProjectMember, 0, len(members)),
		Pending: make([]*identitypb.PendingProjectOwner, 0, len(pending)),
	}
	for _, m := range members {
		resp.Members = append(resp.Members, projectMemberToProto(m))
	}
	for _, a := range pending {
		resp.Pending = append(resp.Pending, pendingProjectOwnerToProto(a))
	}
	return connect.NewResponse(resp), nil
}

// AdminRemoveProjectMember ends a membership of a project or withdraws a
// pending appointment. Operator-only.
func (h *IdentityHandler) AdminRemoveProjectMember(
	ctx context.Context,
	req *connect.Request[identitypb.AdminRemoveProjectMemberRequest],
) (*connect.Response[identitypb.AdminRemoveProjectMemberResponse], error) {
	if h.controlAdmin == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	if err := h.controlAdmin.AdminRemoveProjectMember(
		ctx, operatorCredentials(req.Header()),
		req.Msg.GetProjectId(), req.Msg.GetUserId(), req.Msg.GetAdmissionId(),
	); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRemoveProjectMemberResponse{}), nil
}
