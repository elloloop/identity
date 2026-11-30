package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// ─── Non-human identities: the operator's calls ────────────────────────────
//
// Each Admin*NonHumanIdentity* RPC is an operator call like the other Admin*
// RPCs (operatorCredentials), naming its project, and runs the same service
// method as the project's own call it wraps. Their requests carry that
// call's request, so they are read alike.

// operatorCall is what an operator call on projectID presents.
func operatorCall(headers headerReader, projectID string) service.OperatorCall {
	return service.OperatorCall{
		Credentials: operatorCredentials(headers),
		ProjectID:   projectID,
		IP:          clientIP(headers),
		UserAgent:   clientUserAgent(headers),
	}
}

// errOperatorSurfaceOff answers an operator call on a server with no control
// plane.
var errOperatorSurfaceOff = connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)

func (h *IdentityHandler) AdminCreateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminCreateNonHumanIdentityRequest]) (*connect.Response[identitypb.CreateNonHumanIdentityResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	r := req.Msg.GetRequest()
	identity, err := h.controlAdmin.AdminCreateNonHumanIdentity(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()),
		r.GetName(), r.GetAvatarUrl(), r.GetOwnerUserId(), r.GetClientRequestId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CreateNonHumanIdentityResponse{NonHumanIdentity: userToProtoIn(ctx, identity)}), nil
}

func (h *IdentityHandler) AdminListNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.AdminListNonHumanIdentitiesRequest]) (*connect.Response[identitypb.ListNonHumanIdentitiesResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	identities, err := h.controlAdmin.AdminListNonHumanIdentities(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetRequest().GetOwnerUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListNonHumanIdentitiesResponse{NonHumanIdentities: usersToProtoIn(ctx, identities)}), nil
}

func (h *IdentityHandler) AdminGetNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminGetNonHumanIdentityRequest]) (*connect.Response[identitypb.AdminGetNonHumanIdentityResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	identity, err := h.controlAdmin.AdminGetNonHumanIdentity(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminGetNonHumanIdentityResponse{NonHumanIdentity: userToProtoIn(ctx, identity)}), nil
}

func (h *IdentityHandler) AdminUpdateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminUpdateNonHumanIdentityRequest]) (*connect.Response[identitypb.UpdateNonHumanIdentityResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	r := req.Msg.GetRequest()
	identity, err := h.controlAdmin.AdminUpdateNonHumanIdentity(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), r.GetNonHumanIdentityId(), r.GetName(), r.GetAvatarUrl())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.UpdateNonHumanIdentityResponse{NonHumanIdentity: userToProtoIn(ctx, identity)}), nil
}

func (h *IdentityHandler) AdminDeactivateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminDeactivateNonHumanIdentityRequest]) (*connect.Response[identitypb.DeactivateNonHumanIdentityResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	r := req.Msg.GetRequest()
	if err := h.controlAdmin.AdminDeactivateNonHumanIdentity(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), r.GetNonHumanIdentityId(), r.GetReason()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeactivateNonHumanIdentityResponse{}), nil
}

func (h *IdentityHandler) AdminReactivateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminReactivateNonHumanIdentityRequest]) (*connect.Response[identitypb.ReactivateNonHumanIdentityResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	if err := h.controlAdmin.AdminReactivateNonHumanIdentity(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetRequest().GetNonHumanIdentityId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ReactivateNonHumanIdentityResponse{}), nil
}

func (h *IdentityHandler) AdminDeleteNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminDeleteNonHumanIdentityRequest]) (*connect.Response[identitypb.DeleteNonHumanIdentityResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	if err := h.controlAdmin.AdminDeleteNonHumanIdentity(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetRequest().GetNonHumanIdentityId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeleteNonHumanIdentityResponse{}), nil
}

func (h *IdentityHandler) AdminTransferNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminTransferNonHumanIdentityRequest]) (*connect.Response[identitypb.TransferNonHumanIdentityResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	r := req.Msg.GetRequest()
	identity, err := h.controlAdmin.AdminTransferNonHumanIdentity(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), r.GetNonHumanIdentityId(), r.GetNewOwnerUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.TransferNonHumanIdentityResponse{NonHumanIdentity: userToProtoIn(ctx, identity)}), nil
}

func (h *IdentityHandler) AdminAddNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.AdminAddNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.AddNonHumanIdentityKeyResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	key, err := h.controlAdmin.AdminAddNonHumanIdentityKey(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), keyRequestFromProto(req.Msg.GetRequest()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AddNonHumanIdentityKeyResponse{Key: nonHumanIdentityKeyToProto(key)}), nil
}

func (h *IdentityHandler) AdminListNonHumanIdentityKeys(ctx context.Context, req *connect.Request[identitypb.AdminListNonHumanIdentityKeysRequest]) (*connect.Response[identitypb.ListNonHumanIdentityKeysResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	keys, err := h.controlAdmin.AdminListNonHumanIdentityKeys(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetRequest().GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListNonHumanIdentityKeysResponse{Keys: nonHumanIdentityKeysToProto(keys)}), nil
}

func (h *IdentityHandler) AdminRevokeNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.AdminRevokeNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentityKeyResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	r := req.Msg.GetRequest()
	reason, err := revocationReasonFromProto(r.GetReason())
	if err != nil {
		return nil, toConnectError(err)
	}
	key, err := h.controlAdmin.AdminRevokeNonHumanIdentityKey(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), r.GetNonHumanIdentityId(), r.GetKeyId(), reason)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RevokeNonHumanIdentityKeyResponse{Key: nonHumanIdentityKeyToProto(key)}), nil
}

func (h *IdentityHandler) AdminListNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.AdminListNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.ListNonHumanIdentitySessionsResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	sessions, err := h.controlAdmin.AdminListNonHumanIdentitySessions(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetRequest().GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListNonHumanIdentitySessionsResponse{Sessions: nonHumanIdentitySessionsToProto(sessions)}), nil
}

func (h *IdentityHandler) AdminRevokeNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.AdminRevokeNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentitySessionsResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	r := req.Msg.GetRequest()
	n, err := h.controlAdmin.AdminRevokeNonHumanIdentitySessions(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), r.GetNonHumanIdentityId(), r.GetSessionId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RevokeNonHumanIdentitySessionsResponse{Revoked: intToProtoInt32(n)}), nil
}

func (h *IdentityHandler) AdminSetNonHumanIdentityRole(ctx context.Context, req *connect.Request[identitypb.AdminSetNonHumanIdentityRoleRequest]) (*connect.Response[identitypb.SetNonHumanIdentityRoleResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	r := req.Msg.GetRequest()
	identity, err := h.controlAdmin.AdminSetNonHumanIdentityRole(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), r.GetNonHumanIdentityId(), r.GetRole())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SetNonHumanIdentityRoleResponse{NonHumanIdentity: userToProtoIn(ctx, identity)}), nil
}

func (h *IdentityHandler) AdminSetNonHumanIdentityAllowedNetworks(ctx context.Context, req *connect.Request[identitypb.AdminSetNonHumanIdentityAllowedNetworksRequest]) (*connect.Response[identitypb.SetNonHumanIdentityAllowedNetworksResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	r := req.Msg.GetRequest()
	identity, err := h.controlAdmin.AdminSetNonHumanIdentityAllowedNetworks(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), r.GetNonHumanIdentityId(), r.GetAllowedNetworks())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SetNonHumanIdentityAllowedNetworksResponse{NonHumanIdentity: userToProtoIn(ctx, identity)}), nil
}

func (h *IdentityHandler) AdminSuspendNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.AdminSuspendNonHumanIdentitiesRequest]) (*connect.Response[identitypb.SuspendNonHumanIdentitiesResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	ids, err := h.controlAdmin.AdminSuspendNonHumanIdentities(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), suspensionFromProto(req.Msg.GetRequest()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SuspendNonHumanIdentitiesResponse{NonHumanIdentityIds: ids}), nil
}

func (h *IdentityHandler) AdminAddNonHumanIdentityTenantMember(ctx context.Context, req *connect.Request[identitypb.AdminAddNonHumanIdentityTenantMemberRequest]) (*connect.Response[identitypb.AddNonHumanIdentityTenantMemberResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	r := req.Msg.GetRequest()
	m, err := h.controlAdmin.AdminAddNonHumanIdentityTenantMember(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), r.GetTenantId(), r.GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AddNonHumanIdentityTenantMemberResponse{Membership: membershipToProto(m)}), nil
}
