package identityserver

import (
	"context"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

// ─── Non-human identities: a project member's calls ──────────────────

func (b *grpcBridge) ListProjectNonHumanIdentities(ctx context.Context, in *identitypb.ListProjectNonHumanIdentitiesRequest) (*identitypb.ListProjectNonHumanIdentitiesResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceListProjectNonHumanIdentitiesProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ListProjectNonHumanIdentities)
}

func (b *grpcBridge) GetProjectNonHumanIdentity(ctx context.Context, in *identitypb.GetProjectNonHumanIdentityRequest) (*identitypb.GetProjectNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceGetProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.GetProjectNonHumanIdentity)
}

func (b *grpcBridge) CreateProjectNonHumanIdentity(ctx context.Context, in *identitypb.CreateProjectNonHumanIdentityRequest) (*identitypb.CreateNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceCreateProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.CreateProjectNonHumanIdentity)
}

func (b *grpcBridge) UpdateProjectNonHumanIdentity(ctx context.Context, in *identitypb.UpdateProjectNonHumanIdentityRequest) (*identitypb.UpdateNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceUpdateProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.UpdateProjectNonHumanIdentity)
}

func (b *grpcBridge) DeactivateProjectNonHumanIdentity(ctx context.Context, in *identitypb.DeactivateProjectNonHumanIdentityRequest) (*identitypb.DeactivateNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceDeactivateProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.DeactivateProjectNonHumanIdentity)
}

func (b *grpcBridge) ReactivateProjectNonHumanIdentity(ctx context.Context, in *identitypb.ReactivateProjectNonHumanIdentityRequest) (*identitypb.ReactivateNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceReactivateProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ReactivateProjectNonHumanIdentity)
}

func (b *grpcBridge) DeleteProjectNonHumanIdentity(ctx context.Context, in *identitypb.DeleteProjectNonHumanIdentityRequest) (*identitypb.DeleteNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceDeleteProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.DeleteProjectNonHumanIdentity)
}

func (b *grpcBridge) TransferProjectNonHumanIdentity(ctx context.Context, in *identitypb.TransferProjectNonHumanIdentityRequest) (*identitypb.TransferNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceTransferProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.TransferProjectNonHumanIdentity)
}

func (b *grpcBridge) AddProjectNonHumanIdentityKey(ctx context.Context, in *identitypb.AddProjectNonHumanIdentityKeyRequest) (*identitypb.AddNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAddProjectNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AddProjectNonHumanIdentityKey)
}

func (b *grpcBridge) ListProjectNonHumanIdentityKeys(ctx context.Context, in *identitypb.ListProjectNonHumanIdentityKeysRequest) (*identitypb.ListNonHumanIdentityKeysResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceListProjectNonHumanIdentityKeysProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ListProjectNonHumanIdentityKeys)
}

func (b *grpcBridge) RevokeProjectNonHumanIdentityKey(ctx context.Context, in *identitypb.RevokeProjectNonHumanIdentityKeyRequest) (*identitypb.RevokeNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceRevokeProjectNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RevokeProjectNonHumanIdentityKey)
}

func (b *grpcBridge) ListProjectNonHumanIdentitySessions(ctx context.Context, in *identitypb.ListProjectNonHumanIdentitySessionsRequest) (*identitypb.ListNonHumanIdentitySessionsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceListProjectNonHumanIdentitySessionsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ListProjectNonHumanIdentitySessions)
}

func (b *grpcBridge) RevokeProjectNonHumanIdentitySessions(ctx context.Context, in *identitypb.RevokeProjectNonHumanIdentitySessionsRequest) (*identitypb.RevokeNonHumanIdentitySessionsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceRevokeProjectNonHumanIdentitySessionsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RevokeProjectNonHumanIdentitySessions)
}

func (b *grpcBridge) SetProjectNonHumanIdentityRole(ctx context.Context, in *identitypb.SetProjectNonHumanIdentityRoleRequest) (*identitypb.SetNonHumanIdentityRoleResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSetProjectNonHumanIdentityRoleProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SetProjectNonHumanIdentityRole)
}

func (b *grpcBridge) SetProjectNonHumanIdentityAllowedNetworks(ctx context.Context, in *identitypb.SetProjectNonHumanIdentityAllowedNetworksRequest) (*identitypb.SetNonHumanIdentityAllowedNetworksResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSetProjectNonHumanIdentityAllowedNetworksProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SetProjectNonHumanIdentityAllowedNetworks)
}

func (b *grpcBridge) SuspendProjectNonHumanIdentities(ctx context.Context, in *identitypb.SuspendProjectNonHumanIdentitiesRequest) (*identitypb.SuspendNonHumanIdentitiesResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSuspendProjectNonHumanIdentitiesProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SuspendProjectNonHumanIdentities)
}
