package connect

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// errNonHumanIdentitiesUnserved answers the non-human identity calls of a
// server that does not serve them.
var errNonHumanIdentitiesUnserved = connect.NewError(connect.CodeUnimplemented, errors.New("non-human identity keys and sign-in are not served"))

func (h *IdentityHandler) AddNonHumanIdentityKey(context.Context, *connect.Request[identitypb.AddNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.AddNonHumanIdentityKeyResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) ListNonHumanIdentityKeys(context.Context, *connect.Request[identitypb.ListNonHumanIdentityKeysRequest]) (*connect.Response[identitypb.ListNonHumanIdentityKeysResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) RevokeNonHumanIdentityKey(context.Context, *connect.Request[identitypb.RevokeNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentityKeyResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) RotateNonHumanIdentityKey(context.Context, *connect.Request[identitypb.RotateNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RotateNonHumanIdentityKeyResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) SignInNonHumanIdentity(context.Context, *connect.Request[identitypb.SignInNonHumanIdentityRequest]) (*connect.Response[identitypb.SignInNonHumanIdentityResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) RenewNonHumanIdentitySession(context.Context, *connect.Request[identitypb.RenewNonHumanIdentitySessionRequest]) (*connect.Response[identitypb.RenewNonHumanIdentitySessionResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) ListNonHumanIdentitySessions(context.Context, *connect.Request[identitypb.ListNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.ListNonHumanIdentitySessionsResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) RevokeNonHumanIdentitySessions(context.Context, *connect.Request[identitypb.RevokeNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentitySessionsResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) SetNonHumanIdentityRole(context.Context, *connect.Request[identitypb.SetNonHumanIdentityRoleRequest]) (*connect.Response[identitypb.SetNonHumanIdentityRoleResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) SetNonHumanIdentityAllowedNetworks(context.Context, *connect.Request[identitypb.SetNonHumanIdentityAllowedNetworksRequest]) (*connect.Response[identitypb.SetNonHumanIdentityAllowedNetworksResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) SuspendNonHumanIdentities(context.Context, *connect.Request[identitypb.SuspendNonHumanIdentitiesRequest]) (*connect.Response[identitypb.SuspendNonHumanIdentitiesResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}

func (h *IdentityHandler) AddNonHumanIdentityTenantMember(context.Context, *connect.Request[identitypb.AddNonHumanIdentityTenantMemberRequest]) (*connect.Response[identitypb.AddNonHumanIdentityTenantMemberResponse], error) {
	return nil, errNonHumanIdentitiesUnserved
}
