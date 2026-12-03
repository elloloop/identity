package identityserver

import (
	"context"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// ─── A project's webhook subscriptions and SCIM token (ADR-0027) ─────

func (b *grpcBridge) AdminCreateWebhookSubscription(ctx context.Context, in *identitypb.AdminCreateWebhookSubscriptionRequest) (*identitypb.AdminCreateWebhookSubscriptionResponse, error) {
	return invoke(ctx, b, in, b.h.AdminCreateWebhookSubscription)
}

func (b *grpcBridge) AdminListWebhookSubscriptions(ctx context.Context, in *identitypb.AdminListWebhookSubscriptionsRequest) (*identitypb.AdminListWebhookSubscriptionsResponse, error) {
	return invoke(ctx, b, in, b.h.AdminListWebhookSubscriptions)
}

func (b *grpcBridge) AdminDeleteWebhookSubscription(ctx context.Context, in *identitypb.AdminDeleteWebhookSubscriptionRequest) (*identitypb.AdminDeleteWebhookSubscriptionResponse, error) {
	return invoke(ctx, b, in, b.h.AdminDeleteWebhookSubscription)
}

func (b *grpcBridge) AdminRotateWebhookSubscriptionSecret(ctx context.Context, in *identitypb.AdminRotateWebhookSubscriptionSecretRequest) (*identitypb.AdminRotateWebhookSubscriptionSecretResponse, error) {
	return invoke(ctx, b, in, b.h.AdminRotateWebhookSubscriptionSecret)
}

func (b *grpcBridge) CreateProjectWebhookSubscription(ctx context.Context, in *identitypb.CreateProjectWebhookSubscriptionRequest) (*identitypb.CreateProjectWebhookSubscriptionResponse, error) {
	return invoke(ctx, b, in, b.h.CreateProjectWebhookSubscription)
}

func (b *grpcBridge) ListProjectWebhookSubscriptions(ctx context.Context, in *identitypb.ListProjectWebhookSubscriptionsRequest) (*identitypb.ListProjectWebhookSubscriptionsResponse, error) {
	return invoke(ctx, b, in, b.h.ListProjectWebhookSubscriptions)
}

func (b *grpcBridge) DeleteProjectWebhookSubscription(ctx context.Context, in *identitypb.DeleteProjectWebhookSubscriptionRequest) (*identitypb.DeleteProjectWebhookSubscriptionResponse, error) {
	return invoke(ctx, b, in, b.h.DeleteProjectWebhookSubscription)
}

func (b *grpcBridge) RotateProjectWebhookSubscriptionSecret(ctx context.Context, in *identitypb.RotateProjectWebhookSubscriptionSecretRequest) (*identitypb.RotateProjectWebhookSubscriptionSecretResponse, error) {
	return invoke(ctx, b, in, b.h.RotateProjectWebhookSubscriptionSecret)
}

func (b *grpcBridge) AdminRotateProjectSCIMToken(ctx context.Context, in *identitypb.AdminRotateProjectSCIMTokenRequest) (*identitypb.AdminRotateProjectSCIMTokenResponse, error) {
	return invoke(ctx, b, in, b.h.AdminRotateProjectSCIMToken)
}

func (b *grpcBridge) AdminRevokeProjectSCIMToken(ctx context.Context, in *identitypb.AdminRevokeProjectSCIMTokenRequest) (*identitypb.AdminRevokeProjectSCIMTokenResponse, error) {
	return invoke(ctx, b, in, b.h.AdminRevokeProjectSCIMToken)
}

func (b *grpcBridge) AdminGetProjectSCIMToken(ctx context.Context, in *identitypb.AdminGetProjectSCIMTokenRequest) (*identitypb.AdminGetProjectSCIMTokenResponse, error) {
	return invoke(ctx, b, in, b.h.AdminGetProjectSCIMToken)
}

func (b *grpcBridge) RotateProjectSCIMToken(ctx context.Context, in *identitypb.RotateProjectSCIMTokenRequest) (*identitypb.RotateProjectSCIMTokenResponse, error) {
	return invoke(ctx, b, in, b.h.RotateProjectSCIMToken)
}

func (b *grpcBridge) RevokeProjectSCIMToken(ctx context.Context, in *identitypb.RevokeProjectSCIMTokenRequest) (*identitypb.RevokeProjectSCIMTokenResponse, error) {
	return invoke(ctx, b, in, b.h.RevokeProjectSCIMToken)
}

func (b *grpcBridge) GetProjectSCIMToken(ctx context.Context, in *identitypb.GetProjectSCIMTokenRequest) (*identitypb.GetProjectSCIMTokenResponse, error) {
	return invoke(ctx, b, in, b.h.GetProjectSCIMToken)
}
