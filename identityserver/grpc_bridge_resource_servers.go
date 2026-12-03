package identityserver

import (
	"context"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// ─── A project's resource servers (ADR-0025, ADR-0027) ──────────────

func (b *grpcBridge) AdminRegisterResourceServer(ctx context.Context, in *identitypb.AdminRegisterResourceServerRequest) (*identitypb.AdminRegisterResourceServerResponse, error) {
	return invoke(ctx, b, in, b.h.AdminRegisterResourceServer)
}

func (b *grpcBridge) AdminListResourceServers(ctx context.Context, in *identitypb.AdminListResourceServersRequest) (*identitypb.AdminListResourceServersResponse, error) {
	return invoke(ctx, b, in, b.h.AdminListResourceServers)
}

func (b *grpcBridge) AdminDeleteResourceServer(ctx context.Context, in *identitypb.AdminDeleteResourceServerRequest) (*identitypb.AdminDeleteResourceServerResponse, error) {
	return invoke(ctx, b, in, b.h.AdminDeleteResourceServer)
}

func (b *grpcBridge) AdminRotateResourceServerSecret(ctx context.Context, in *identitypb.AdminRotateResourceServerSecretRequest) (*identitypb.AdminRotateResourceServerSecretResponse, error) {
	return invoke(ctx, b, in, b.h.AdminRotateResourceServerSecret)
}

func (b *grpcBridge) RegisterProjectResourceServer(ctx context.Context, in *identitypb.RegisterProjectResourceServerRequest) (*identitypb.RegisterProjectResourceServerResponse, error) {
	return invoke(ctx, b, in, b.h.RegisterProjectResourceServer)
}

func (b *grpcBridge) ListProjectResourceServers(ctx context.Context, in *identitypb.ListProjectResourceServersRequest) (*identitypb.ListProjectResourceServersResponse, error) {
	return invoke(ctx, b, in, b.h.ListProjectResourceServers)
}

func (b *grpcBridge) DeleteProjectResourceServer(ctx context.Context, in *identitypb.DeleteProjectResourceServerRequest) (*identitypb.DeleteProjectResourceServerResponse, error) {
	return invoke(ctx, b, in, b.h.DeleteProjectResourceServer)
}

func (b *grpcBridge) RotateProjectResourceServerSecret(ctx context.Context, in *identitypb.RotateProjectResourceServerSecretRequest) (*identitypb.RotateProjectResourceServerSecretResponse, error) {
	return invoke(ctx, b, in, b.h.RotateProjectResourceServerSecret)
}
