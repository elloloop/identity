package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// A project's webhook subscriptions and SCIM token (ADR-0027). A signing
// secret or token is returned only by the call that creates or rotates it.

func webhookSubscriptionToProto(sub *service.WebhookSubscription) *identitypb.WebhookSubscription {
	return &identitypb.WebhookSubscription{
		SubscriptionId: sub.ID,
		Url:            sub.URL,
		EventTypes:     sub.EventTypes,
		CreatedAtMs:    sub.CreatedAtMs,
		SecretSetAtMs:  sub.SecretSetAtMs,
	}
}

func webhookSubscriptionsToProto(subs []*service.WebhookSubscription) []*identitypb.WebhookSubscription {
	out := make([]*identitypb.WebhookSubscription, 0, len(subs))
	for _, sub := range subs {
		out = append(out, webhookSubscriptionToProto(sub))
	}
	return out
}

func scimTokenStatusToProto(s service.SCIMTokenStatus) *identitypb.SCIMTokenStatus {
	return &identitypb.SCIMTokenStatus{Set: s.Set, SetAtMs: s.SetAtMs}
}

func (h *IdentityHandler) AdminCreateWebhookSubscription(ctx context.Context, req *connect.Request[identitypb.AdminCreateWebhookSubscriptionRequest]) (*connect.Response[identitypb.AdminCreateWebhookSubscriptionResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	sub, secret, err := h.controlAdmin.AdminCreateWebhookSubscription(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetUrl(), req.Msg.GetEventTypes())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminCreateWebhookSubscriptionResponse{Subscription: webhookSubscriptionToProto(sub), SigningSecret: secret}), nil
}

func (h *IdentityHandler) AdminListWebhookSubscriptions(ctx context.Context, req *connect.Request[identitypb.AdminListWebhookSubscriptionsRequest]) (*connect.Response[identitypb.AdminListWebhookSubscriptionsResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	subs, err := h.controlAdmin.AdminListWebhookSubscriptions(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminListWebhookSubscriptionsResponse{Subscriptions: webhookSubscriptionsToProto(subs)}), nil
}

func (h *IdentityHandler) AdminDeleteWebhookSubscription(ctx context.Context, req *connect.Request[identitypb.AdminDeleteWebhookSubscriptionRequest]) (*connect.Response[identitypb.AdminDeleteWebhookSubscriptionResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	if err := h.controlAdmin.AdminDeleteWebhookSubscription(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetSubscriptionId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminDeleteWebhookSubscriptionResponse{}), nil
}

func (h *IdentityHandler) AdminRotateWebhookSubscriptionSecret(ctx context.Context, req *connect.Request[identitypb.AdminRotateWebhookSubscriptionSecretRequest]) (*connect.Response[identitypb.AdminRotateWebhookSubscriptionSecretResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	sub, secret, err := h.controlAdmin.AdminRotateWebhookSubscriptionSecret(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()), req.Msg.GetSubscriptionId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRotateWebhookSubscriptionSecretResponse{Subscription: webhookSubscriptionToProto(sub), SigningSecret: secret}), nil
}

func (h *IdentityHandler) CreateProjectWebhookSubscription(ctx context.Context, req *connect.Request[identitypb.CreateProjectWebhookSubscriptionRequest]) (*connect.Response[identitypb.CreateProjectWebhookSubscriptionResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	sub, secret, err := h.console.CreateProjectWebhookSubscription(ctx, call, req.Msg.GetUrl(), req.Msg.GetEventTypes())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.CreateProjectWebhookSubscriptionResponse{Subscription: webhookSubscriptionToProto(sub), SigningSecret: secret}), nil
}

func (h *IdentityHandler) ListProjectWebhookSubscriptions(ctx context.Context, req *connect.Request[identitypb.ListProjectWebhookSubscriptionsRequest]) (*connect.Response[identitypb.ListProjectWebhookSubscriptionsResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	subs, err := h.console.ListProjectWebhookSubscriptions(ctx, call)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.ListProjectWebhookSubscriptionsResponse{Subscriptions: webhookSubscriptionsToProto(subs)}), nil
}

func (h *IdentityHandler) DeleteProjectWebhookSubscription(ctx context.Context, req *connect.Request[identitypb.DeleteProjectWebhookSubscriptionRequest]) (*connect.Response[identitypb.DeleteProjectWebhookSubscriptionResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	if err := h.console.DeleteProjectWebhookSubscription(ctx, call, req.Msg.GetSubscriptionId()); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.DeleteProjectWebhookSubscriptionResponse{}), nil
}

func (h *IdentityHandler) RotateProjectWebhookSubscriptionSecret(ctx context.Context, req *connect.Request[identitypb.RotateProjectWebhookSubscriptionSecretRequest]) (*connect.Response[identitypb.RotateProjectWebhookSubscriptionSecretResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	sub, secret, err := h.console.RotateProjectWebhookSubscriptionSecret(ctx, call, req.Msg.GetSubscriptionId())
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RotateProjectWebhookSubscriptionSecretResponse{Subscription: webhookSubscriptionToProto(sub), SigningSecret: secret}), nil
}

func (h *IdentityHandler) AdminRotateProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.AdminRotateProjectSCIMTokenRequest]) (*connect.Response[identitypb.AdminRotateProjectSCIMTokenResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	token, status, err := h.controlAdmin.AdminRotateProjectSCIMToken(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRotateProjectSCIMTokenResponse{Token: token, Status: scimTokenStatusToProto(status)}), nil
}

func (h *IdentityHandler) AdminRevokeProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.AdminRevokeProjectSCIMTokenRequest]) (*connect.Response[identitypb.AdminRevokeProjectSCIMTokenResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	if err := h.controlAdmin.AdminRevokeProjectSCIMToken(ctx, operatorCall(req.Header(), req.Msg.GetProjectId())); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminRevokeProjectSCIMTokenResponse{}), nil
}

func (h *IdentityHandler) AdminGetProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.AdminGetProjectSCIMTokenRequest]) (*connect.Response[identitypb.AdminGetProjectSCIMTokenResponse], error) {
	if h.controlAdmin == nil {
		return nil, errOperatorSurfaceOff
	}
	status, err := h.controlAdmin.AdminGetProjectSCIMToken(ctx, operatorCall(req.Header(), req.Msg.GetProjectId()))
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.AdminGetProjectSCIMTokenResponse{Status: scimTokenStatusToProto(status)}), nil
}

func (h *IdentityHandler) RotateProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.RotateProjectSCIMTokenRequest]) (*connect.Response[identitypb.RotateProjectSCIMTokenResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	token, status, err := h.console.RotateProjectSCIMToken(ctx, call)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RotateProjectSCIMTokenResponse{Token: token, Status: scimTokenStatusToProto(status)}), nil
}

func (h *IdentityHandler) RevokeProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.RevokeProjectSCIMTokenRequest]) (*connect.Response[identitypb.RevokeProjectSCIMTokenResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	if err := h.console.RevokeProjectSCIMToken(ctx, call); err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.RevokeProjectSCIMTokenResponse{}), nil
}

func (h *IdentityHandler) GetProjectSCIMToken(ctx context.Context, req *connect.Request[identitypb.GetProjectSCIMTokenRequest]) (*connect.Response[identitypb.GetProjectSCIMTokenResponse], error) {
	call, err := h.consoleCall(req.Header(), req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	status, err := h.console.GetProjectSCIMToken(ctx, call)
	if err != nil {
		return nil, toConnectError(err)
	}
	return connect.NewResponse(&identitypb.GetProjectSCIMTokenResponse{Status: scimTokenStatusToProto(status)}), nil
}
