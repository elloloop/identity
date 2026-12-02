package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// ─── OpenID Connect provider (ADR-0026) ────────────────────────────────────

var errOIDCProviderOff = connect.NewError(connect.CodeFailedPrecondition, service.ErrOIDCProviderDisabled)

func oidcHuman(headers headerReader) service.OIDCHuman {
	return service.OIDCHuman{UserID: authenticatedUserID(headers), SignIn: authenticatedSignIn(headers)}
}

func (h *IdentityHandler) GetOIDCAuthorization(ctx context.Context, req *connect.Request[identitypb.GetOIDCAuthorizationRequest]) (*connect.Response[identitypb.GetOIDCAuthorizationResponse], error) {
	if h.oidcProvider == nil {
		return nil, errOIDCProviderOff
	}
	view, err := h.oidcProvider.GetAuthorization(ctx, oidcHuman(req.Header()), req.Msg.GetRequestId())
	if err != nil {
		return nil, toConnectError(err)
	}
	a := view.Authorization
	return connect.NewResponse(&identitypb.GetOIDCAuthorizationResponse{
		RequestId: a.ID, Revision: a.Revision, ClientId: a.ClientID, ClientName: view.ClientName,
		Scopes: a.Scopes, ConsentRequired: view.ConsentRequired, RequestExpiresAtMs: a.ExpiresAtMs,
	}), nil
}

func (h *IdentityHandler) DecideOIDCAuthorization(ctx context.Context, req *connect.Request[identitypb.DecideOIDCAuthorizationRequest]) (*connect.Response[identitypb.DecideOIDCAuthorizationResponse], error) {
	if h.oidcProvider == nil {
		return nil, errOIDCProviderOff
	}
	redirect, err := h.oidcProvider.DecideAuthorization(ctx, oidcHuman(req.Header()), req.Msg.GetRequestId(), req.Msg.GetExpectedRevision(), req.Msg.GetApprove())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DecideOIDCAuthorizationResponse{RedirectUri: redirect}), nil
}

func oidcClientTypeFromProto(t identitypb.OIDCClientType) string {
	switch t {
	case identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL:
		return service.OIDCClientConfidential
	case identitypb.OIDCClientType_OIDC_CLIENT_TYPE_PUBLIC:
		return service.OIDCClientPublic
	default:
		return ""
	}
}

func oidcClientTypeToProto(t string) identitypb.OIDCClientType {
	switch t {
	case service.OIDCClientConfidential:
		return identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL
	case service.OIDCClientPublic:
		return identitypb.OIDCClientType_OIDC_CLIENT_TYPE_PUBLIC
	default:
		return identitypb.OIDCClientType_OIDC_CLIENT_TYPE_UNSPECIFIED
	}
}

func oidcClientSettingsFromProto(s *identitypb.OIDCClientSettings) service.OIDCClientSettings {
	return service.OIDCClientSettings{
		Name: s.GetName(), RedirectURIs: s.GetRedirectUris(), PostLogoutRedirectURIs: s.GetPostLogoutRedirectUris(),
		Scopes: s.GetScopes(), RequirePKCE: s.GetRequirePkce(), RequireConsent: s.GetRequireConsent(),
		AccessTokenSeconds: s.GetAccessTokenSeconds(), IDTokenSeconds: s.GetIdTokenSeconds(), Disabled: s.GetDisabled(),
	}
}

func oidcClientToProto(c *service.OIDCClient) *identitypb.OIDCClient {
	if c == nil {
		return nil
	}
	return &identitypb.OIDCClient{
		ClientId: c.ID, Type: oidcClientTypeToProto(c.Type),
		Settings: &identitypb.OIDCClientSettings{
			Name: c.Name, RedirectUris: c.RedirectURIs, PostLogoutRedirectUris: c.PostLogoutRedirectURIs,
			Scopes: c.Scopes, RequirePkce: c.RequirePKCE, RequireConsent: c.RequireConsent,
			AccessTokenSeconds: c.AccessTokenSeconds, IdTokenSeconds: c.IDTokenSeconds, Disabled: c.Disabled,
		},
		Revision: c.Revision, CreatedAtMs: c.CreatedAtMs, UpdatedAtMs: c.UpdatedAtMs, SecretRotatedAtMs: c.SecretRotatedAtMs,
	}
}

func oidcClientsToProto(clients []*service.OIDCClient) []*identitypb.OIDCClient {
	out := make([]*identitypb.OIDCClient, 0, len(clients))
	for _, c := range clients {
		out = append(out, oidcClientToProto(c))
	}
	return out
}

func (h *IdentityHandler) AdminCreateOIDCClient(ctx context.Context, req *connect.Request[identitypb.AdminCreateOIDCClientRequest]) (*connect.Response[identitypb.AdminCreateOIDCClientResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	client, secret, err := h.controlAdmin.AdminCreateOIDCClient(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()),
		oidcClientTypeFromProto(req.Msg.GetType()), oidcClientSettingsFromProto(req.Msg.GetSettings()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminCreateOIDCClientResponse{Client: oidcClientToProto(client), ClientSecret: secret}), nil
}

func (h *IdentityHandler) AdminGetOIDCClient(ctx context.Context, req *connect.Request[identitypb.AdminGetOIDCClientRequest]) (*connect.Response[identitypb.AdminGetOIDCClientResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	client, err := h.controlAdmin.AdminGetOIDCClient(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetClientId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminGetOIDCClientResponse{Client: oidcClientToProto(client)}), nil
}

func (h *IdentityHandler) AdminListOIDCClients(ctx context.Context, req *connect.Request[identitypb.AdminListOIDCClientsRequest]) (*connect.Response[identitypb.AdminListOIDCClientsResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	clients, err := h.controlAdmin.AdminListOIDCClients(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetAfterClientId(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminListOIDCClientsResponse{Clients: oidcClientsToProto(clients)}), nil
}

func (h *IdentityHandler) AdminUpdateOIDCClient(ctx context.Context, req *connect.Request[identitypb.AdminUpdateOIDCClientRequest]) (*connect.Response[identitypb.AdminUpdateOIDCClientResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	client, err := h.controlAdmin.AdminUpdateOIDCClient(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()),
		req.Msg.GetClientId(), req.Msg.GetExpectedRevision(), oidcClientSettingsFromProto(req.Msg.GetSettings()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminUpdateOIDCClientResponse{Client: oidcClientToProto(client)}), nil
}

func (h *IdentityHandler) AdminRotateOIDCClientSecret(ctx context.Context, req *connect.Request[identitypb.AdminRotateOIDCClientSecretRequest]) (*connect.Response[identitypb.AdminRotateOIDCClientSecretResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	client, secret, err := h.controlAdmin.AdminRotateOIDCClientSecret(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetClientId(), req.Msg.GetExpectedRevision())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRotateOIDCClientSecretResponse{Client: oidcClientToProto(client), ClientSecret: secret}), nil
}

func (h *IdentityHandler) CreateProjectOIDCClient(ctx context.Context, req *connect.Request[identitypb.CreateProjectOIDCClientRequest]) (*connect.Response[identitypb.CreateProjectOIDCClientResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	client, secret, err := h.console.CreateProjectOIDCClient(ctx, call, oidcClientTypeFromProto(req.Msg.GetType()), oidcClientSettingsFromProto(req.Msg.GetSettings()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CreateProjectOIDCClientResponse{Client: oidcClientToProto(client), ClientSecret: secret}), nil
}

func (h *IdentityHandler) GetProjectOIDCClient(ctx context.Context, req *connect.Request[identitypb.GetProjectOIDCClientRequest]) (*connect.Response[identitypb.GetProjectOIDCClientResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	client, err := h.console.GetProjectOIDCClient(ctx, call, req.Msg.GetClientId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.GetProjectOIDCClientResponse{Client: oidcClientToProto(client)}), nil
}

func (h *IdentityHandler) ListProjectOIDCClients(ctx context.Context, req *connect.Request[identitypb.ListProjectOIDCClientsRequest]) (*connect.Response[identitypb.ListProjectOIDCClientsResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	clients, err := h.console.ListProjectOIDCClients(ctx, call, req.Msg.GetAfterClientId(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListProjectOIDCClientsResponse{Clients: oidcClientsToProto(clients)}), nil
}

func (h *IdentityHandler) UpdateProjectOIDCClient(ctx context.Context, req *connect.Request[identitypb.UpdateProjectOIDCClientRequest]) (*connect.Response[identitypb.UpdateProjectOIDCClientResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	client, err := h.console.UpdateProjectOIDCClient(ctx, call, req.Msg.GetClientId(), req.Msg.GetExpectedRevision(), oidcClientSettingsFromProto(req.Msg.GetSettings()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.UpdateProjectOIDCClientResponse{Client: oidcClientToProto(client)}), nil
}

func (h *IdentityHandler) RotateProjectOIDCClientSecret(ctx context.Context, req *connect.Request[identitypb.RotateProjectOIDCClientSecretRequest]) (*connect.Response[identitypb.RotateProjectOIDCClientSecretResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	client, secret, err := h.console.RotateProjectOIDCClientSecret(ctx, call, req.Msg.GetClientId(), req.Msg.GetExpectedRevision())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RotateProjectOIDCClientSecretResponse{Client: oidcClientToProto(client), ClientSecret: secret}), nil
}
