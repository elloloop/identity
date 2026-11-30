package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// ─── Non-human identities: a project member's calls ────────────────────────
//
// Each *ProjectNonHumanIdentit* RPC is a console call like the project's user
// RPCs (consoleCaller), naming its project, and runs the same service method
// as the identity's own call it wraps, through the same chokepoint. Their
// requests carry that call's request, so they are read alike.

// consoleCall is what a console call on projectID presents: the account that
// signed in, its session, and where the call came from.
func (h *IdentityHandler) consoleCall(headers headerReader, projectID string) (service.ConsoleCall, error) {
	userID, err := h.consoleCaller(headers)
	if err != nil {
		return service.ConsoleCall{}, err
	}
	return service.ConsoleCall{
		CallerID:  userID,
		SignIn:    authenticatedSignIn(headers),
		ProjectID: projectID,
		IP:        clientIP(headers),
		UserAgent: clientUserAgent(headers),
	}, nil
}

func (h *IdentityHandler) ListProjectNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.ListProjectNonHumanIdentitiesRequest]) (*connect.Response[identitypb.ListProjectNonHumanIdentitiesResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	page, err := h.console.ListProjectNonHumanIdentities(ctx, call, req.Msg.GetSearch(), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListProjectNonHumanIdentitiesResponse{
		NonHumanIdentities: usersToProto(page.Identities), NextCursor: page.NextCursor,
		TotalCount: intToProtoInt32(page.TotalCount), AllowedActions: page.AllowedActions,
	}), nil
}

func (h *IdentityHandler) GetProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.GetProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.GetProjectNonHumanIdentityResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	identity, err := h.console.GetProjectNonHumanIdentity(ctx, call, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.GetProjectNonHumanIdentityResponse{NonHumanIdentity: userToProto(identity)}), nil
}

func (h *IdentityHandler) CreateProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.CreateProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.CreateProjectNonHumanIdentityResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	r := req.Msg.GetRequest()
	identity, err := h.console.CreateProjectNonHumanIdentity(ctx, call, r.GetName(), r.GetAvatarUrl(), r.GetOwnerUserId(), r.GetClientRequestId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CreateProjectNonHumanIdentityResponse{NonHumanIdentity: userToProto(identity)}), nil
}

func (h *IdentityHandler) UpdateProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.UpdateProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.UpdateProjectNonHumanIdentityResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	r := req.Msg.GetRequest()
	identity, err := h.console.UpdateProjectNonHumanIdentity(ctx, call, r.GetNonHumanIdentityId(), r.GetName(), r.GetAvatarUrl())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.UpdateProjectNonHumanIdentityResponse{NonHumanIdentity: userToProto(identity)}), nil
}

func (h *IdentityHandler) DeactivateProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.DeactivateProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.DeactivateProjectNonHumanIdentityResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	r := req.Msg.GetRequest()
	if err := h.console.DeactivateProjectNonHumanIdentity(ctx, call, r.GetNonHumanIdentityId(), r.GetReason()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeactivateProjectNonHumanIdentityResponse{}), nil
}

func (h *IdentityHandler) ReactivateProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.ReactivateProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.ReactivateProjectNonHumanIdentityResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	if err := h.console.ReactivateProjectNonHumanIdentity(ctx, call, req.Msg.GetRequest().GetNonHumanIdentityId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ReactivateProjectNonHumanIdentityResponse{}), nil
}

func (h *IdentityHandler) DeleteProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.DeleteProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.DeleteProjectNonHumanIdentityResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	if err := h.console.DeleteProjectNonHumanIdentity(ctx, call, req.Msg.GetRequest().GetNonHumanIdentityId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeleteProjectNonHumanIdentityResponse{}), nil
}

func (h *IdentityHandler) TransferProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.TransferProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.TransferProjectNonHumanIdentityResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	r := req.Msg.GetRequest()
	identity, err := h.console.TransferProjectNonHumanIdentity(ctx, call, r.GetNonHumanIdentityId(), r.GetNewOwnerUserId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.TransferProjectNonHumanIdentityResponse{NonHumanIdentity: userToProto(identity)}), nil
}

func (h *IdentityHandler) AddProjectNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.AddProjectNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.AddProjectNonHumanIdentityKeyResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	key, err := h.console.AddProjectNonHumanIdentityKey(ctx, call, keyRequestFromProto(req.Msg.GetRequest()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AddProjectNonHumanIdentityKeyResponse{Key: nonHumanIdentityKeyToProto(key)}), nil
}

func (h *IdentityHandler) ListProjectNonHumanIdentityKeys(ctx context.Context, req *connect.Request[identitypb.ListProjectNonHumanIdentityKeysRequest]) (*connect.Response[identitypb.ListProjectNonHumanIdentityKeysResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	keys, err := h.console.ListProjectNonHumanIdentityKeys(ctx, call, req.Msg.GetRequest().GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListProjectNonHumanIdentityKeysResponse{Keys: nonHumanIdentityKeysToProto(keys)}), nil
}

func (h *IdentityHandler) RevokeProjectNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.RevokeProjectNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RevokeProjectNonHumanIdentityKeyResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	r := req.Msg.GetRequest()
	reason, err := revocationReasonFromProto(r.GetReason())
	if err != nil {
		return nil, toConnectError(err)
	}
	key, err := h.console.RevokeProjectNonHumanIdentityKey(ctx, call, r.GetNonHumanIdentityId(), r.GetKeyId(), reason)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RevokeProjectNonHumanIdentityKeyResponse{Key: nonHumanIdentityKeyToProto(key)}), nil
}

func (h *IdentityHandler) ListProjectNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.ListProjectNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.ListProjectNonHumanIdentitySessionsResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	sessions, err := h.console.ListProjectNonHumanIdentitySessions(ctx, call, req.Msg.GetRequest().GetNonHumanIdentityId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListProjectNonHumanIdentitySessionsResponse{Sessions: nonHumanIdentitySessionsToProto(sessions)}), nil
}

func (h *IdentityHandler) RevokeProjectNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.RevokeProjectNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.RevokeProjectNonHumanIdentitySessionsResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	r := req.Msg.GetRequest()
	n, err := h.console.RevokeProjectNonHumanIdentitySessions(ctx, call, r.GetNonHumanIdentityId(), r.GetSessionId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RevokeProjectNonHumanIdentitySessionsResponse{Revoked: intToProtoInt32(n)}), nil
}

func (h *IdentityHandler) SetProjectNonHumanIdentityRole(ctx context.Context, req *connect.Request[identitypb.SetProjectNonHumanIdentityRoleRequest]) (*connect.Response[identitypb.SetProjectNonHumanIdentityRoleResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	r := req.Msg.GetRequest()
	identity, err := h.console.SetProjectNonHumanIdentityRole(ctx, call, r.GetNonHumanIdentityId(), r.GetRole())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SetProjectNonHumanIdentityRoleResponse{NonHumanIdentity: userToProto(identity)}), nil
}

func (h *IdentityHandler) SetProjectNonHumanIdentityAllowedNetworks(ctx context.Context, req *connect.Request[identitypb.SetProjectNonHumanIdentityAllowedNetworksRequest]) (*connect.Response[identitypb.SetProjectNonHumanIdentityAllowedNetworksResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	r := req.Msg.GetRequest()
	identity, err := h.console.SetProjectNonHumanIdentityAllowedNetworks(ctx, call, r.GetNonHumanIdentityId(), r.GetAllowedNetworks())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SetProjectNonHumanIdentityAllowedNetworksResponse{NonHumanIdentity: userToProto(identity)}), nil
}

func (h *IdentityHandler) SuspendProjectNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.SuspendProjectNonHumanIdentitiesRequest]) (*connect.Response[identitypb.SuspendProjectNonHumanIdentitiesResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	ids, err := h.console.SuspendProjectNonHumanIdentities(ctx, call, suspensionFromProto(req.Msg.GetRequest()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SuspendProjectNonHumanIdentitiesResponse{NonHumanIdentityIds: ids}), nil
}
