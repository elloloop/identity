package identityserver

import (
	"context"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

// ─── Non-human identities ───────────────────────────────────────────
//
// Every call of the surface is charged against the same per-IP budget it
// has on HTTP (app.NonHumanIdentityAssertionProcedures and
// app.NonHumanIdentityControlProcedures) before it runs.

// throttleNonHumanIdentity charges a call to procedure against its budget.
func (b *grpcBridge) throttleNonHumanIdentity(ctx context.Context, procedure string) error {
	limit, ok := b.nonHumanIdentityLimits[procedure]
	if !ok {
		return nil
	}
	return b.throttle(ctx, limit)
}

func (b *grpcBridge) AddNonHumanIdentityKey(ctx context.Context, in *identitypb.AddNonHumanIdentityKeyRequest) (*identitypb.AddNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAddNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AddNonHumanIdentityKey)
}

func (b *grpcBridge) ListNonHumanIdentityKeys(ctx context.Context, in *identitypb.ListNonHumanIdentityKeysRequest) (*identitypb.ListNonHumanIdentityKeysResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceListNonHumanIdentityKeysProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ListNonHumanIdentityKeys)
}

func (b *grpcBridge) RevokeNonHumanIdentityKey(ctx context.Context, in *identitypb.RevokeNonHumanIdentityKeyRequest) (*identitypb.RevokeNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceRevokeNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RevokeNonHumanIdentityKey)
}

func (b *grpcBridge) RotateNonHumanIdentityKey(ctx context.Context, in *identitypb.RotateNonHumanIdentityKeyRequest) (*identitypb.RotateNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceRotateNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RotateNonHumanIdentityKey)
}

func (b *grpcBridge) SignInNonHumanIdentity(ctx context.Context, in *identitypb.SignInNonHumanIdentityRequest) (*identitypb.SignInNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSignInNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SignInNonHumanIdentity)
}

func (b *grpcBridge) RenewNonHumanIdentitySession(ctx context.Context, in *identitypb.RenewNonHumanIdentitySessionRequest) (*identitypb.RenewNonHumanIdentitySessionResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceRenewNonHumanIdentitySessionProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RenewNonHumanIdentitySession)
}

func (b *grpcBridge) ListNonHumanIdentitySessions(ctx context.Context, in *identitypb.ListNonHumanIdentitySessionsRequest) (*identitypb.ListNonHumanIdentitySessionsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceListNonHumanIdentitySessionsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ListNonHumanIdentitySessions)
}

func (b *grpcBridge) RevokeNonHumanIdentitySessions(ctx context.Context, in *identitypb.RevokeNonHumanIdentitySessionsRequest) (*identitypb.RevokeNonHumanIdentitySessionsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceRevokeNonHumanIdentitySessionsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.RevokeNonHumanIdentitySessions)
}

func (b *grpcBridge) SetNonHumanIdentityRole(ctx context.Context, in *identitypb.SetNonHumanIdentityRoleRequest) (*identitypb.SetNonHumanIdentityRoleResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSetNonHumanIdentityRoleProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SetNonHumanIdentityRole)
}

func (b *grpcBridge) SetNonHumanIdentityAllowedNetworks(ctx context.Context, in *identitypb.SetNonHumanIdentityAllowedNetworksRequest) (*identitypb.SetNonHumanIdentityAllowedNetworksResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSetNonHumanIdentityAllowedNetworksProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SetNonHumanIdentityAllowedNetworks)
}

func (b *grpcBridge) SuspendNonHumanIdentities(ctx context.Context, in *identitypb.SuspendNonHumanIdentitiesRequest) (*identitypb.SuspendNonHumanIdentitiesResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceSuspendNonHumanIdentitiesProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.SuspendNonHumanIdentities)
}

func (b *grpcBridge) AddNonHumanIdentityTenantMember(ctx context.Context, in *identitypb.AddNonHumanIdentityTenantMemberRequest) (*identitypb.AddNonHumanIdentityTenantMemberResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAddNonHumanIdentityTenantMemberProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AddNonHumanIdentityTenantMember)
}

func (b *grpcBridge) AdminCreateNonHumanIdentity(ctx context.Context, in *identitypb.AdminCreateNonHumanIdentityRequest) (*identitypb.CreateAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminCreateNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminCreateNonHumanIdentity)
}

func (b *grpcBridge) AdminListNonHumanIdentities(ctx context.Context, in *identitypb.AdminListNonHumanIdentitiesRequest) (*identitypb.ListAgentsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminListNonHumanIdentitiesProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminListNonHumanIdentities)
}

func (b *grpcBridge) AdminGetNonHumanIdentity(ctx context.Context, in *identitypb.AdminGetNonHumanIdentityRequest) (*identitypb.AdminGetNonHumanIdentityResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminGetNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminGetNonHumanIdentity)
}

func (b *grpcBridge) AdminUpdateNonHumanIdentity(ctx context.Context, in *identitypb.AdminUpdateNonHumanIdentityRequest) (*identitypb.UpdateAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminUpdateNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminUpdateNonHumanIdentity)
}

func (b *grpcBridge) AdminDeactivateNonHumanIdentity(ctx context.Context, in *identitypb.AdminDeactivateNonHumanIdentityRequest) (*identitypb.DeactivateAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminDeactivateNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminDeactivateNonHumanIdentity)
}

func (b *grpcBridge) AdminReactivateNonHumanIdentity(ctx context.Context, in *identitypb.AdminReactivateNonHumanIdentityRequest) (*identitypb.ReactivateAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminReactivateNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminReactivateNonHumanIdentity)
}

func (b *grpcBridge) AdminDeleteNonHumanIdentity(ctx context.Context, in *identitypb.AdminDeleteNonHumanIdentityRequest) (*identitypb.DeleteAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminDeleteNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminDeleteNonHumanIdentity)
}

func (b *grpcBridge) AdminTransferNonHumanIdentity(ctx context.Context, in *identitypb.AdminTransferNonHumanIdentityRequest) (*identitypb.TransferAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminTransferNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminTransferNonHumanIdentity)
}

func (b *grpcBridge) AdminAddNonHumanIdentityKey(ctx context.Context, in *identitypb.AdminAddNonHumanIdentityKeyRequest) (*identitypb.AddNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminAddNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminAddNonHumanIdentityKey)
}

func (b *grpcBridge) AdminListNonHumanIdentityKeys(ctx context.Context, in *identitypb.AdminListNonHumanIdentityKeysRequest) (*identitypb.ListNonHumanIdentityKeysResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminListNonHumanIdentityKeysProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminListNonHumanIdentityKeys)
}

func (b *grpcBridge) AdminRevokeNonHumanIdentityKey(ctx context.Context, in *identitypb.AdminRevokeNonHumanIdentityKeyRequest) (*identitypb.RevokeNonHumanIdentityKeyResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminRevokeNonHumanIdentityKeyProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminRevokeNonHumanIdentityKey)
}

func (b *grpcBridge) AdminListNonHumanIdentitySessions(ctx context.Context, in *identitypb.AdminListNonHumanIdentitySessionsRequest) (*identitypb.ListNonHumanIdentitySessionsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminListNonHumanIdentitySessionsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminListNonHumanIdentitySessions)
}

func (b *grpcBridge) AdminRevokeNonHumanIdentitySessions(ctx context.Context, in *identitypb.AdminRevokeNonHumanIdentitySessionsRequest) (*identitypb.RevokeNonHumanIdentitySessionsResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminRevokeNonHumanIdentitySessionsProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminRevokeNonHumanIdentitySessions)
}

func (b *grpcBridge) AdminSetNonHumanIdentityRole(ctx context.Context, in *identitypb.AdminSetNonHumanIdentityRoleRequest) (*identitypb.SetNonHumanIdentityRoleResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminSetNonHumanIdentityRoleProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminSetNonHumanIdentityRole)
}

func (b *grpcBridge) AdminSetNonHumanIdentityAllowedNetworks(ctx context.Context, in *identitypb.AdminSetNonHumanIdentityAllowedNetworksRequest) (*identitypb.SetNonHumanIdentityAllowedNetworksResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminSetNonHumanIdentityAllowedNetworksProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminSetNonHumanIdentityAllowedNetworks)
}

func (b *grpcBridge) AdminSuspendNonHumanIdentities(ctx context.Context, in *identitypb.AdminSuspendNonHumanIdentitiesRequest) (*identitypb.SuspendNonHumanIdentitiesResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminSuspendNonHumanIdentitiesProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminSuspendNonHumanIdentities)
}

func (b *grpcBridge) AdminAddNonHumanIdentityTenantMember(ctx context.Context, in *identitypb.AdminAddNonHumanIdentityTenantMemberRequest) (*identitypb.AddNonHumanIdentityTenantMemberResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceAdminAddNonHumanIdentityTenantMemberProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.AdminAddNonHumanIdentityTenantMember)
}
