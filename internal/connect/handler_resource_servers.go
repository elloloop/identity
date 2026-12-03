package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// A project's resource servers for delegated non-human identity OAuth. A
// secret is returned only by the call that registers or rotates it.

func resourceServerToProto(rs *service.ResourceServer) *identitypb.ResourceServer {
	return &identitypb.ResourceServer{
		ResourceServerId: rs.ID,
		Resource:         rs.Resource,
		CreatedAtMs:      rs.CreatedAtMs,
		SecretSetAtMs:    rs.SecretSetAtMs,
	}
}

func resourceServersToProto(list []*service.ResourceServer) []*identitypb.ResourceServer {
	out := make([]*identitypb.ResourceServer, 0, len(list))
	for _, rs := range list {
		out = append(out, resourceServerToProto(rs))
	}
	return out
}

func (h *IdentityHandler) AdminRegisterResourceServer(ctx context.Context, req *connect.Request[identitypb.AdminRegisterResourceServerRequest]) (*connect.Response[identitypb.AdminRegisterResourceServerResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	rs, secret, err := h.controlAdmin.AdminRegisterResourceServer(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetResource())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRegisterResourceServerResponse{ResourceServer: resourceServerToProto(rs), Secret: secret}), nil
}

func (h *IdentityHandler) AdminListResourceServers(ctx context.Context, req *connect.Request[identitypb.AdminListResourceServersRequest]) (*connect.Response[identitypb.AdminListResourceServersResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	list, err := h.controlAdmin.AdminListResourceServers(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminListResourceServersResponse{ResourceServers: resourceServersToProto(list)}), nil
}

func (h *IdentityHandler) AdminDeleteResourceServer(ctx context.Context, req *connect.Request[identitypb.AdminDeleteResourceServerRequest]) (*connect.Response[identitypb.AdminDeleteResourceServerResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	if err := h.controlAdmin.AdminDeleteResourceServer(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetResourceServerId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminDeleteResourceServerResponse{}), nil
}

func (h *IdentityHandler) AdminRotateResourceServerSecret(ctx context.Context, req *connect.Request[identitypb.AdminRotateResourceServerSecretRequest]) (*connect.Response[identitypb.AdminRotateResourceServerSecretResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	rs, secret, err := h.controlAdmin.AdminRotateResourceServerSecret(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetResourceServerId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRotateResourceServerSecretResponse{ResourceServer: resourceServerToProto(rs), Secret: secret}), nil
}

func (h *IdentityHandler) RegisterProjectResourceServer(ctx context.Context, req *connect.Request[identitypb.RegisterProjectResourceServerRequest]) (*connect.Response[identitypb.RegisterProjectResourceServerResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	rs, secret, err := h.console.RegisterProjectResourceServer(ctx, call, req.Msg.GetResource())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RegisterProjectResourceServerResponse{ResourceServer: resourceServerToProto(rs), Secret: secret}), nil
}

func (h *IdentityHandler) ListProjectResourceServers(ctx context.Context, req *connect.Request[identitypb.ListProjectResourceServersRequest]) (*connect.Response[identitypb.ListProjectResourceServersResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	list, err := h.console.ListProjectResourceServers(ctx, call)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListProjectResourceServersResponse{ResourceServers: resourceServersToProto(list)}), nil
}

func (h *IdentityHandler) DeleteProjectResourceServer(ctx context.Context, req *connect.Request[identitypb.DeleteProjectResourceServerRequest]) (*connect.Response[identitypb.DeleteProjectResourceServerResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	if err := h.console.DeleteProjectResourceServer(ctx, call, req.Msg.GetResourceServerId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeleteProjectResourceServerResponse{}), nil
}

func (h *IdentityHandler) RotateProjectResourceServerSecret(ctx context.Context, req *connect.Request[identitypb.RotateProjectResourceServerSecretRequest]) (*connect.Response[identitypb.RotateProjectResourceServerSecretResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	rs, secret, err := h.console.RotateProjectResourceServerSecret(ctx, call, req.Msg.GetResourceServerId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RotateProjectResourceServerSecretResponse{ResourceServer: resourceServerToProto(rs), Secret: secret}), nil
}
