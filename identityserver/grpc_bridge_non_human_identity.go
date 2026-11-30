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

func (b *grpcBridge) CreateProjectNonHumanIdentity(ctx context.Context, in *identitypb.CreateProjectNonHumanIdentityRequest) (*identitypb.CreateAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceCreateProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.CreateProjectNonHumanIdentity)
}

func (b *grpcBridge) UpdateProjectNonHumanIdentity(ctx context.Context, in *identitypb.UpdateProjectNonHumanIdentityRequest) (*identitypb.UpdateAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceUpdateProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.UpdateProjectNonHumanIdentity)
}

func (b *grpcBridge) DeactivateProjectNonHumanIdentity(ctx context.Context, in *identitypb.DeactivateProjectNonHumanIdentityRequest) (*identitypb.DeactivateAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceDeactivateProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.DeactivateProjectNonHumanIdentity)
}

func (b *grpcBridge) ReactivateProjectNonHumanIdentity(ctx context.Context, in *identitypb.ReactivateProjectNonHumanIdentityRequest) (*identitypb.ReactivateAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceReactivateProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.ReactivateProjectNonHumanIdentity)
}

func (b *grpcBridge) DeleteProjectNonHumanIdentity(ctx context.Context, in *identitypb.DeleteProjectNonHumanIdentityRequest) (*identitypb.DeleteAgentResponse, error) {
	if err := b.throttleNonHumanIdentity(ctx, identityv1connect.IdentityServiceDeleteProjectNonHumanIdentityProcedure); err != nil {
		return nil, err
	}
	return invoke(ctx, b, in, b.h.DeleteProjectNonHumanIdentity)
}

func (b *grpcBridge) TransferProjectNonHumanIdentity(ctx context.Context, in *identitypb.TransferProjectNonHumanIdentityRequest) (*identitypb.TransferAgentResponse, error) {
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
