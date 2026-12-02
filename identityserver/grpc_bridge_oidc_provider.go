package identityserver

import (
	"context"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

// ─── OpenID Connect provider (ADR-0026) ──────────────────────────────

func (b *grpcBridge) throttleOIDC(ctx context.Context, procedure string) error {
	limit, ok := b.oidcLimits[procedure]
	if !ok {
		return nil
	}
	return b.throttle(ctx, limit)
}

func (b *grpcBridge) GetOIDCAuthorization(ctx context.Context, in *identitypb.GetOIDCAuthorizationRequest) (*identitypb.GetOIDCAuthorizationResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceGetOIDCAuthorizationProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.GetOIDCAuthorization)
}

func (b *grpcBridge) DecideOIDCAuthorization(ctx context.Context, in *identitypb.DecideOIDCAuthorizationRequest) (*identitypb.DecideOIDCAuthorizationResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceDecideOIDCAuthorizationProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.DecideOIDCAuthorization)
}

func (b *grpcBridge) AdminCreateOIDCClient(ctx context.Context, in *identitypb.AdminCreateOIDCClientRequest) (*identitypb.AdminCreateOIDCClientResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceAdminCreateOIDCClientProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminCreateOIDCClient)
}

func (b *grpcBridge) AdminGetOIDCClient(ctx context.Context, in *identitypb.AdminGetOIDCClientRequest) (*identitypb.AdminGetOIDCClientResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceAdminGetOIDCClientProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminGetOIDCClient)
}

func (b *grpcBridge) AdminListOIDCClients(ctx context.Context, in *identitypb.AdminListOIDCClientsRequest) (*identitypb.AdminListOIDCClientsResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceAdminListOIDCClientsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminListOIDCClients)
}

func (b *grpcBridge) AdminUpdateOIDCClient(ctx context.Context, in *identitypb.AdminUpdateOIDCClientRequest) (*identitypb.AdminUpdateOIDCClientResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceAdminUpdateOIDCClientProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminUpdateOIDCClient)
}

func (b *grpcBridge) AdminRotateOIDCClientSecret(ctx context.Context, in *identitypb.AdminRotateOIDCClientSecretRequest) (*identitypb.AdminRotateOIDCClientSecretResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceAdminRotateOIDCClientSecretProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminRotateOIDCClientSecret)
}

func (b *grpcBridge) CreateProjectOIDCClient(ctx context.Context, in *identitypb.CreateProjectOIDCClientRequest) (*identitypb.CreateProjectOIDCClientResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceCreateProjectOIDCClientProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.CreateProjectOIDCClient)
}

func (b *grpcBridge) GetProjectOIDCClient(ctx context.Context, in *identitypb.GetProjectOIDCClientRequest) (*identitypb.GetProjectOIDCClientResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceGetProjectOIDCClientProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.GetProjectOIDCClient)
}

func (b *grpcBridge) ListProjectOIDCClients(ctx context.Context, in *identitypb.ListProjectOIDCClientsRequest) (*identitypb.ListProjectOIDCClientsResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceListProjectOIDCClientsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ListProjectOIDCClients)
}

func (b *grpcBridge) UpdateProjectOIDCClient(ctx context.Context, in *identitypb.UpdateProjectOIDCClientRequest) (*identitypb.UpdateProjectOIDCClientResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceUpdateProjectOIDCClientProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.UpdateProjectOIDCClient)
}

func (b *grpcBridge) RotateProjectOIDCClientSecret(ctx context.Context, in *identitypb.RotateProjectOIDCClientSecretRequest) (*identitypb.RotateProjectOIDCClientSecretResponse, error) {
	if err := b.throttleOIDC(ctx, identityv1connect.IdentityServiceRotateProjectOIDCClientSecretProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RotateProjectOIDCClientSecret)
}
