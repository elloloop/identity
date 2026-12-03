package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// The per-project integration secret RPCs (ADR-0027). None returns a secret's
// value: a response carries a status, whether the secret is set and when.

func projectSecretStatusToProto(s service.ProjectSecretStatus) *identitypb.ProjectSecretStatus {
	return &identitypb.ProjectSecretStatus{Name: s.Name, Description: s.Description, Set: s.Set, SetAtMs: s.SetAtMs}
}

func projectSecretStatusesToProto(statuses []service.ProjectSecretStatus) []*identitypb.ProjectSecretStatus {
	out := make([]*identitypb.ProjectSecretStatus, 0, len(statuses))
	for _, s := range statuses {
		out = append(out, projectSecretStatusToProto(s))
	}
	return out
}

func (h *IdentityHandler) AdminSetProjectSecret(ctx context.Context, req *connect.Request[identitypb.AdminSetProjectSecretRequest]) (*connect.Response[identitypb.AdminSetProjectSecretResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	status, err := h.controlAdmin.AdminSetProjectSecret(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetName(), req.Msg.GetValue())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminSetProjectSecretResponse{Secret: projectSecretStatusToProto(status)}), nil
}

func (h *IdentityHandler) AdminListProjectSecrets(ctx context.Context, req *connect.Request[identitypb.AdminListProjectSecretsRequest]) (*connect.Response[identitypb.AdminListProjectSecretsResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	statuses, err := h.controlAdmin.AdminListProjectSecrets(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminListProjectSecretsResponse{Secrets: projectSecretStatusesToProto(statuses)}), nil
}

func (h *IdentityHandler) SetProjectSecret(ctx context.Context, req *connect.Request[identitypb.SetProjectSecretRequest]) (*connect.Response[identitypb.SetProjectSecretResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	status, err := h.console.SetProjectSecret(ctx, call, req.Msg.GetName(), req.Msg.GetValue())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.SetProjectSecretResponse{Secret: projectSecretStatusToProto(status)}), nil
}

func (h *IdentityHandler) ListProjectSecrets(ctx context.Context, req *connect.Request[identitypb.ListProjectSecretsRequest]) (*connect.Response[identitypb.ListProjectSecretsResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	statuses, err := h.console.ListProjectSecrets(ctx, call)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListProjectSecretsResponse{Secrets: projectSecretStatusesToProto(statuses)}), nil
}
