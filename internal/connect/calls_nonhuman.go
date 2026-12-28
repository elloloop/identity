package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/store"
)

// nonHumanCalls serves the calls about non-human identities. The same action is asked for in up to three ways: by an
// owner or a company's admin, from the project's console, and by the server's operators. Each of those calls is the
// same method of the Service with another Surface, so what an action does is written once. For the console's and the
// operators' the gate has put project_id in the context, and the request inside is read as its own call's is. One that
// names no project is refused, as the gate takes it for one about the caller's own.
type nonHumanCalls struct {
	nonHumans *nonhuman.Service
}

// CreateNonHumanIdentity makes a non-human identity: the caller's own, somebody else's by an admin of the project, or the
// company's. The request's own id is logged nowhere and said in no error.
func (c nonHumanCalls) CreateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.CreateNonHumanIdentityRequest]) (*connect.Response[identitypb.CreateNonHumanIdentityResponse], error) {
	made, err := c.nonHumans.Create(ctx, nonhuman.SurfaceOwn, newNonHumanOf(req.Msg))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CreateNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(made)}), nil
}

// UpdateNonHumanIdentity changes the name and the picture.
func (c nonHumanCalls) UpdateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.UpdateNonHumanIdentityRequest]) (*connect.Response[identitypb.UpdateNonHumanIdentityResponse], error) {
	updated, err := c.nonHumans.Update(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId(), req.Msg.GetName(), req.Msg.GetAvatarUrl())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.UpdateNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(updated)}), nil
}

// DeactivateNonHumanIdentity suspends an identity and ends its sessions.
func (c nonHumanCalls) DeactivateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.DeactivateNonHumanIdentityRequest]) (*connect.Response[identitypb.DeactivateNonHumanIdentityResponse], error) {
	if err := c.nonHumans.Deactivate(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId(), req.Msg.GetReason()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeactivateNonHumanIdentityResponse{}), nil
}

// ReactivateNonHumanIdentity opens a suspended identity again.
func (c nonHumanCalls) ReactivateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.ReactivateNonHumanIdentityRequest]) (*connect.Response[identitypb.ReactivateNonHumanIdentityResponse], error) {
	if err := c.nonHumans.Reactivate(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ReactivateNonHumanIdentityResponse{}), nil
}

// DeleteNonHumanIdentity deletes an identity for good.
func (c nonHumanCalls) DeleteNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.DeleteNonHumanIdentityRequest]) (*connect.Response[identitypb.DeleteNonHumanIdentityResponse], error) {
	if err := c.nonHumans.Delete(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeleteNonHumanIdentityResponse{}), nil
}

// TransferNonHumanIdentity offers an identity to another person, or gives one without an owner to them.
func (c nonHumanCalls) TransferNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.TransferNonHumanIdentityRequest]) (*connect.Response[identitypb.TransferNonHumanIdentityResponse], error) {
	offered, err := c.nonHumans.Transfer(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId(), req.Msg.GetNewOwnerUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.TransferNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(offered)}), nil
}

// AddNonHumanIdentityKey adds a public key an identity signs in with.
func (c nonHumanCalls) AddNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.AddNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.AddNonHumanIdentityKeyResponse], error) {
	key, err := c.nonHumans.AddKey(ctx, nonhuman.SurfaceOwn, newNonHumanKeyOf(req.Msg))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AddNonHumanIdentityKeyResponse{Key: nonHumanKeyProto(key)}), nil
}

// ListNonHumanIdentityKeys lists the keys of an identity, the newest first.
func (c nonHumanCalls) ListNonHumanIdentityKeys(ctx context.Context, req *connect.Request[identitypb.ListNonHumanIdentityKeysRequest]) (*connect.Response[identitypb.ListNonHumanIdentityKeysResponse], error) {
	keys, err := c.nonHumans.Keys(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListNonHumanIdentityKeysResponse{Keys: nonHumanKeysProto(keys)}), nil
}

// RevokeNonHumanIdentityKey stops a key and ends the sessions it opened.
func (c nonHumanCalls) RevokeNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.RevokeNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentityKeyResponse], error) {
	reason, err := keyReasonOf(req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	key, err := c.nonHumans.RevokeKey(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId(), req.Msg.GetKeyId(), reason)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeNonHumanIdentityKeyResponse{Key: nonHumanKeyProto(key)}), nil
}

// ListNonHumanIdentitySessions lists where an identity is signed in.
func (c nonHumanCalls) ListNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.ListNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.ListNonHumanIdentitySessionsResponse], error) {
	open, err := c.nonHumans.Sessions(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListNonHumanIdentitySessionsResponse{Sessions: nonHumanSessionsProto(open)}), nil
}

// RevokeNonHumanIdentitySessions ends one session of an identity, or all.
func (c nonHumanCalls) RevokeNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.RevokeNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.RevokeNonHumanIdentitySessionsResponse], error) {
	ended, err := c.nonHumans.RevokeSessions(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId(), req.Msg.GetSessionId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeNonHumanIdentitySessionsResponse{Revoked: intToProtoInt32(ended)}), nil
}

// SetNonHumanIdentityRole gives an identity a role in the project.
func (c nonHumanCalls) SetNonHumanIdentityRole(ctx context.Context, req *connect.Request[identitypb.SetNonHumanIdentityRoleRequest]) (*connect.Response[identitypb.SetNonHumanIdentityRoleResponse], error) {
	changed, err := c.nonHumans.SetRole(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId(), req.Msg.GetRole())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetNonHumanIdentityRoleResponse{NonHumanIdentity: nonHumanProto(changed)}), nil
}

// SetNonHumanIdentityAllowedNetworks says from which networks an identity may sign in.
func (c nonHumanCalls) SetNonHumanIdentityAllowedNetworks(ctx context.Context, req *connect.Request[identitypb.SetNonHumanIdentityAllowedNetworksRequest]) (*connect.Response[identitypb.SetNonHumanIdentityAllowedNetworksResponse], error) {
	changed, err := c.nonHumans.SetNetworks(ctx, nonhuman.SurfaceOwn, req.Msg.GetNonHumanIdentityId(), req.Msg.GetAllowedNetworks())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetNonHumanIdentityAllowedNetworksResponse{NonHumanIdentity: nonHumanProto(changed)}), nil
}

// SuspendNonHumanIdentities suspends every identity of a project, of a person, or in a company, at once.
func (c nonHumanCalls) SuspendNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.SuspendNonHumanIdentitiesRequest]) (*connect.Response[identitypb.SuspendNonHumanIdentitiesResponse], error) {
	suspended, err := c.nonHumans.Suspend(ctx, nonhuman.SurfaceOwn, nonHumanScopeOf(req.Msg), req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SuspendNonHumanIdentitiesResponse{NonHumanIdentityIds: suspended}), nil
}

// ListNonHumanIdentities lists the identities of the caller, of somebody else for an admin of the project, or the
// company's own.
func (c nonHumanCalls) ListNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.ListNonHumanIdentitiesRequest]) (*connect.Response[identitypb.ListNonHumanIdentitiesResponse], error) {
	found, err := c.nonHumans.List(ctx, nonhuman.SurfaceOwn, req.Msg.GetOwnerUserId(), req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListNonHumanIdentitiesResponse{NonHumanIdentities: nonHumansProto(found)}), nil
}

// AcceptNonHumanIdentityTransfer takes over an identity somebody offers the caller.
func (c nonHumanCalls) AcceptNonHumanIdentityTransfer(ctx context.Context, req *connect.Request[identitypb.AcceptNonHumanIdentityTransferRequest]) (*connect.Response[identitypb.AcceptNonHumanIdentityTransferResponse], error) {
	taken, err := c.nonHumans.Accept(ctx, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AcceptNonHumanIdentityTransferResponse{NonHumanIdentity: nonHumanProto(taken)}), nil
}

// DeclineNonHumanIdentityTransfer turns down an identity somebody offers the caller.
func (c nonHumanCalls) DeclineNonHumanIdentityTransfer(ctx context.Context, req *connect.Request[identitypb.DeclineNonHumanIdentityTransferRequest]) (*connect.Response[identitypb.DeclineNonHumanIdentityTransferResponse], error) {
	declined, err := c.nonHumans.Decline(ctx, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeclineNonHumanIdentityTransferResponse{NonHumanIdentity: nonHumanProto(declined)}), nil
}

// CancelNonHumanIdentityTransfer takes back an offer before it is answered.
func (c nonHumanCalls) CancelNonHumanIdentityTransfer(ctx context.Context, req *connect.Request[identitypb.CancelNonHumanIdentityTransferRequest]) (*connect.Response[identitypb.CancelNonHumanIdentityTransferResponse], error) {
	kept, err := c.nonHumans.Cancel(ctx, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CancelNonHumanIdentityTransferResponse{NonHumanIdentity: nonHumanProto(kept)}), nil
}

// ListIncomingNonHumanIdentityTransfers lists the identities other people offer the caller.
func (c nonHumanCalls) ListIncomingNonHumanIdentityTransfers(ctx context.Context, _ *connect.Request[identitypb.ListIncomingNonHumanIdentityTransfersRequest]) (*connect.Response[identitypb.ListIncomingNonHumanIdentityTransfersResponse], error) {
	offered, err := c.nonHumans.Offered(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListIncomingNonHumanIdentityTransfersResponse{NonHumanIdentities: nonHumansProto(offered)}), nil
}

// AddNonHumanIdentityTenantMember brings an identity into a company.
func (c nonHumanCalls) AddNonHumanIdentityTenantMember(ctx context.Context, req *connect.Request[identitypb.AddNonHumanIdentityTenantMemberRequest]) (*connect.Response[identitypb.AddNonHumanIdentityTenantMemberResponse], error) {
	place, err := c.nonHumans.AddToTenant(ctx, nonhuman.SurfaceOwn, req.Msg.GetTenantId(), req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AddNonHumanIdentityTenantMemberResponse{Membership: memberProto(store.Member{TenantMembership: place})}), nil
}

// SignInNonHumanIdentity signs an identity in with an assertion it signed. Nothing of the assertion is logged or said in
// an error: until it is spent, it opens a session.
func (c nonHumanCalls) SignInNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.SignInNonHumanIdentityRequest]) (*connect.Response[identitypb.SignInNonHumanIdentityResponse], error) {
	token, err := c.nonHumans.SignIn(ctx, req.Msg.GetAssertion())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.SignInNonHumanIdentityResponse{Token: nonHumanTokenProto(token)}), nil
}

// RenewNonHumanIdentitySession renews a session with a new assertion.
func (c nonHumanCalls) RenewNonHumanIdentitySession(ctx context.Context, req *connect.Request[identitypb.RenewNonHumanIdentitySessionRequest]) (*connect.Response[identitypb.RenewNonHumanIdentitySessionResponse], error) {
	token, err := c.nonHumans.Renew(ctx, req.Msg.GetAssertion())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.RenewNonHumanIdentitySessionResponse{Token: nonHumanTokenProto(token)}), nil
}

// RotateNonHumanIdentityKey gives an identity its next key, on the word of one it holds.
func (c nonHumanCalls) RotateNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.RotateNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RotateNonHumanIdentityKeyResponse], error) {
	next, previous, err := c.nonHumans.Rotate(ctx, req.Msg.GetAssertion())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RotateNonHumanIdentityKeyResponse{
		Key:         nonHumanKeyProto(next),
		PreviousKey: nonHumanKeyProto(previous),
	}), nil
}

// CreateProjectNonHumanIdentity makes an identity for a person of a project, from its console.
func (c nonHumanCalls) CreateProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.CreateProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.CreateProjectNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	made, err := c.nonHumans.Create(ctx, nonhuman.SurfaceProject, newNonHumanOf(req.Msg.GetRequest()))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CreateProjectNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(made)}), nil
}

// UpdateProjectNonHumanIdentity changes the name and the picture of an identity of a project, from its console.
func (c nonHumanCalls) UpdateProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.UpdateProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.UpdateProjectNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	updated, err := c.nonHumans.Update(ctx, nonhuman.SurfaceProject, inner.GetNonHumanIdentityId(), inner.GetName(), inner.GetAvatarUrl())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.UpdateProjectNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(updated)}), nil
}

// DeactivateProjectNonHumanIdentity suspends an identity of a project, from its console.
func (c nonHumanCalls) DeactivateProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.DeactivateProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.DeactivateProjectNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	if err := c.nonHumans.Deactivate(ctx, nonhuman.SurfaceProject, inner.GetNonHumanIdentityId(), inner.GetReason()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeactivateProjectNonHumanIdentityResponse{}), nil
}

// ReactivateProjectNonHumanIdentity opens a suspended identity of a project again, from its console.
func (c nonHumanCalls) ReactivateProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.ReactivateProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.ReactivateProjectNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	if err := c.nonHumans.Reactivate(ctx, nonhuman.SurfaceProject, req.Msg.GetRequest().GetNonHumanIdentityId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ReactivateProjectNonHumanIdentityResponse{}), nil
}

// DeleteProjectNonHumanIdentity deletes an identity of a project for good, from its console.
func (c nonHumanCalls) DeleteProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.DeleteProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.DeleteProjectNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	if err := c.nonHumans.Delete(ctx, nonhuman.SurfaceProject, req.Msg.GetRequest().GetNonHumanIdentityId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeleteProjectNonHumanIdentityResponse{}), nil
}

// TransferProjectNonHumanIdentity offers an identity of a project to another person, from its console.
func (c nonHumanCalls) TransferProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.TransferProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.TransferProjectNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	offered, err := c.nonHumans.Transfer(ctx, nonhuman.SurfaceProject, inner.GetNonHumanIdentityId(), inner.GetNewOwnerUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.TransferProjectNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(offered)}), nil
}

// AddProjectNonHumanIdentityKey adds a key to an identity of a project, from its console.
func (c nonHumanCalls) AddProjectNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.AddProjectNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.AddProjectNonHumanIdentityKeyResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	key, err := c.nonHumans.AddKey(ctx, nonhuman.SurfaceProject, newNonHumanKeyOf(req.Msg.GetRequest()))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AddProjectNonHumanIdentityKeyResponse{Key: nonHumanKeyProto(key)}), nil
}

// ListProjectNonHumanIdentityKeys lists the keys of an identity of a project, from its console.
func (c nonHumanCalls) ListProjectNonHumanIdentityKeys(ctx context.Context, req *connect.Request[identitypb.ListProjectNonHumanIdentityKeysRequest]) (*connect.Response[identitypb.ListProjectNonHumanIdentityKeysResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	keys, err := c.nonHumans.Keys(ctx, nonhuman.SurfaceProject, req.Msg.GetRequest().GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListProjectNonHumanIdentityKeysResponse{Keys: nonHumanKeysProto(keys)}), nil
}

// RevokeProjectNonHumanIdentityKey stops a key of an identity of a project, from its console.
func (c nonHumanCalls) RevokeProjectNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.RevokeProjectNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.RevokeProjectNonHumanIdentityKeyResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	reason, err := keyReasonOf(inner.GetReason())
	if err != nil {
		return nil, err
	}
	key, err := c.nonHumans.RevokeKey(ctx, nonhuman.SurfaceProject, inner.GetNonHumanIdentityId(), inner.GetKeyId(), reason)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeProjectNonHumanIdentityKeyResponse{Key: nonHumanKeyProto(key)}), nil
}

// ListProjectNonHumanIdentitySessions lists where an identity of a project is signed in, from its console.
func (c nonHumanCalls) ListProjectNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.ListProjectNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.ListProjectNonHumanIdentitySessionsResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	open, err := c.nonHumans.Sessions(ctx, nonhuman.SurfaceProject, req.Msg.GetRequest().GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListProjectNonHumanIdentitySessionsResponse{Sessions: nonHumanSessionsProto(open)}), nil
}

// RevokeProjectNonHumanIdentitySessions ends the sessions of an identity of a project, from its console.
func (c nonHumanCalls) RevokeProjectNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.RevokeProjectNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.RevokeProjectNonHumanIdentitySessionsResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	ended, err := c.nonHumans.RevokeSessions(ctx, nonhuman.SurfaceProject, inner.GetNonHumanIdentityId(), inner.GetSessionId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeProjectNonHumanIdentitySessionsResponse{Revoked: intToProtoInt32(ended)}), nil
}

// SetProjectNonHumanIdentityRole gives an identity of a project a role in it, from its console.
func (c nonHumanCalls) SetProjectNonHumanIdentityRole(ctx context.Context, req *connect.Request[identitypb.SetProjectNonHumanIdentityRoleRequest]) (*connect.Response[identitypb.SetProjectNonHumanIdentityRoleResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	changed, err := c.nonHumans.SetRole(ctx, nonhuman.SurfaceProject, inner.GetNonHumanIdentityId(), inner.GetRole())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetProjectNonHumanIdentityRoleResponse{NonHumanIdentity: nonHumanProto(changed)}), nil
}

// SetProjectNonHumanIdentityAllowedNetworks says from which networks an identity of a project may sign in, from its console.
func (c nonHumanCalls) SetProjectNonHumanIdentityAllowedNetworks(ctx context.Context, req *connect.Request[identitypb.SetProjectNonHumanIdentityAllowedNetworksRequest]) (*connect.Response[identitypb.SetProjectNonHumanIdentityAllowedNetworksResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	changed, err := c.nonHumans.SetNetworks(ctx, nonhuman.SurfaceProject, inner.GetNonHumanIdentityId(), inner.GetAllowedNetworks())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetProjectNonHumanIdentityAllowedNetworksResponse{NonHumanIdentity: nonHumanProto(changed)}), nil
}

// SuspendProjectNonHumanIdentities suspends the identities of a project or of a person at once, from the project's
// console. A console reaches no company's places.
func (c nonHumanCalls) SuspendProjectNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.SuspendProjectNonHumanIdentitiesRequest]) (*connect.Response[identitypb.SuspendProjectNonHumanIdentitiesResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	suspended, err := c.nonHumans.Suspend(ctx, nonhuman.SurfaceProject, nonHumanScopeOf(inner), inner.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SuspendProjectNonHumanIdentitiesResponse{NonHumanIdentityIds: suspended}), nil
}

// ListProjectNonHumanIdentities returns a page of a project's identities, for its console.
func (c nonHumanCalls) ListProjectNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.ListProjectNonHumanIdentitiesRequest]) (*connect.Response[identitypb.ListProjectNonHumanIdentitiesResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	found, next, total, actions, err := c.nonHumans.Page(ctx, req.Msg.GetSearch(), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListProjectNonHumanIdentitiesResponse{
		NonHumanIdentities: nonHumansProto(found),
		NextCursor:         next,
		TotalCount:         intToProtoInt32(total),
		AllowedActions:     actions,
	}), nil
}

// GetProjectNonHumanIdentity returns one identity of a project, for its console.
func (c nonHumanCalls) GetProjectNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.GetProjectNonHumanIdentityRequest]) (*connect.Response[identitypb.GetProjectNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	found, err := c.nonHumans.Get(ctx, nonhuman.SurfaceProject, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetProjectNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(found)}), nil
}

// AdminCreateNonHumanIdentity makes an identity for a person of a project, for the server's operators.
func (c nonHumanCalls) AdminCreateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminCreateNonHumanIdentityRequest]) (*connect.Response[identitypb.AdminCreateNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	made, err := c.nonHumans.Create(ctx, nonhuman.SurfaceOperator, newNonHumanOf(req.Msg.GetRequest()))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminCreateNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(made)}), nil
}

// AdminUpdateNonHumanIdentity changes the name and the picture of an identity of a project, for the server's operators.
func (c nonHumanCalls) AdminUpdateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminUpdateNonHumanIdentityRequest]) (*connect.Response[identitypb.AdminUpdateNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	updated, err := c.nonHumans.Update(ctx, nonhuman.SurfaceOperator, inner.GetNonHumanIdentityId(), inner.GetName(), inner.GetAvatarUrl())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminUpdateNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(updated)}), nil
}

// AdminDeactivateNonHumanIdentity suspends an identity of a project, for the server's operators.
func (c nonHumanCalls) AdminDeactivateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminDeactivateNonHumanIdentityRequest]) (*connect.Response[identitypb.AdminDeactivateNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	if err := c.nonHumans.Deactivate(ctx, nonhuman.SurfaceOperator, inner.GetNonHumanIdentityId(), inner.GetReason()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminDeactivateNonHumanIdentityResponse{}), nil
}

// AdminReactivateNonHumanIdentity opens a suspended identity of a project again, for the server's operators.
func (c nonHumanCalls) AdminReactivateNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminReactivateNonHumanIdentityRequest]) (*connect.Response[identitypb.AdminReactivateNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	if err := c.nonHumans.Reactivate(ctx, nonhuman.SurfaceOperator, req.Msg.GetRequest().GetNonHumanIdentityId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminReactivateNonHumanIdentityResponse{}), nil
}

// AdminDeleteNonHumanIdentity deletes an identity of a project for good, for the server's operators.
func (c nonHumanCalls) AdminDeleteNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminDeleteNonHumanIdentityRequest]) (*connect.Response[identitypb.AdminDeleteNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	if err := c.nonHumans.Delete(ctx, nonhuman.SurfaceOperator, req.Msg.GetRequest().GetNonHumanIdentityId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminDeleteNonHumanIdentityResponse{}), nil
}

// AdminTransferNonHumanIdentity offers an identity of a project to another person, for the server's operators.
func (c nonHumanCalls) AdminTransferNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminTransferNonHumanIdentityRequest]) (*connect.Response[identitypb.AdminTransferNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	offered, err := c.nonHumans.Transfer(ctx, nonhuman.SurfaceOperator, inner.GetNonHumanIdentityId(), inner.GetNewOwnerUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminTransferNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(offered)}), nil
}

// AdminAddNonHumanIdentityKey adds a key to an identity of a project, for the server's operators.
func (c nonHumanCalls) AdminAddNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.AdminAddNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.AdminAddNonHumanIdentityKeyResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	key, err := c.nonHumans.AddKey(ctx, nonhuman.SurfaceOperator, newNonHumanKeyOf(req.Msg.GetRequest()))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminAddNonHumanIdentityKeyResponse{Key: nonHumanKeyProto(key)}), nil
}

// AdminListNonHumanIdentityKeys lists the keys of an identity of a project, for the server's operators.
func (c nonHumanCalls) AdminListNonHumanIdentityKeys(ctx context.Context, req *connect.Request[identitypb.AdminListNonHumanIdentityKeysRequest]) (*connect.Response[identitypb.AdminListNonHumanIdentityKeysResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	keys, err := c.nonHumans.Keys(ctx, nonhuman.SurfaceOperator, req.Msg.GetRequest().GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminListNonHumanIdentityKeysResponse{Keys: nonHumanKeysProto(keys)}), nil
}

// AdminRevokeNonHumanIdentityKey stops a key of an identity of a project, for the server's operators.
func (c nonHumanCalls) AdminRevokeNonHumanIdentityKey(ctx context.Context, req *connect.Request[identitypb.AdminRevokeNonHumanIdentityKeyRequest]) (*connect.Response[identitypb.AdminRevokeNonHumanIdentityKeyResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	reason, err := keyReasonOf(inner.GetReason())
	if err != nil {
		return nil, err
	}
	key, err := c.nonHumans.RevokeKey(ctx, nonhuman.SurfaceOperator, inner.GetNonHumanIdentityId(), inner.GetKeyId(), reason)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminRevokeNonHumanIdentityKeyResponse{Key: nonHumanKeyProto(key)}), nil
}

// AdminListNonHumanIdentitySessions lists where an identity of a project is signed in, for the server's operators.
func (c nonHumanCalls) AdminListNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.AdminListNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.AdminListNonHumanIdentitySessionsResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	open, err := c.nonHumans.Sessions(ctx, nonhuman.SurfaceOperator, req.Msg.GetRequest().GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminListNonHumanIdentitySessionsResponse{Sessions: nonHumanSessionsProto(open)}), nil
}

// AdminRevokeNonHumanIdentitySessions ends the sessions of an identity of a project, for the server's operators.
func (c nonHumanCalls) AdminRevokeNonHumanIdentitySessions(ctx context.Context, req *connect.Request[identitypb.AdminRevokeNonHumanIdentitySessionsRequest]) (*connect.Response[identitypb.AdminRevokeNonHumanIdentitySessionsResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	ended, err := c.nonHumans.RevokeSessions(ctx, nonhuman.SurfaceOperator, inner.GetNonHumanIdentityId(), inner.GetSessionId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminRevokeNonHumanIdentitySessionsResponse{Revoked: intToProtoInt32(ended)}), nil
}

// AdminSetNonHumanIdentityRole gives an identity of a project a role in it, for the server's operators.
func (c nonHumanCalls) AdminSetNonHumanIdentityRole(ctx context.Context, req *connect.Request[identitypb.AdminSetNonHumanIdentityRoleRequest]) (*connect.Response[identitypb.AdminSetNonHumanIdentityRoleResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	changed, err := c.nonHumans.SetRole(ctx, nonhuman.SurfaceOperator, inner.GetNonHumanIdentityId(), inner.GetRole())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminSetNonHumanIdentityRoleResponse{NonHumanIdentity: nonHumanProto(changed)}), nil
}

// AdminSetNonHumanIdentityAllowedNetworks says from which networks an identity of a project may sign in, for the server's operators.
func (c nonHumanCalls) AdminSetNonHumanIdentityAllowedNetworks(ctx context.Context, req *connect.Request[identitypb.AdminSetNonHumanIdentityAllowedNetworksRequest]) (*connect.Response[identitypb.AdminSetNonHumanIdentityAllowedNetworksResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	changed, err := c.nonHumans.SetNetworks(ctx, nonhuman.SurfaceOperator, inner.GetNonHumanIdentityId(), inner.GetAllowedNetworks())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminSetNonHumanIdentityAllowedNetworksResponse{NonHumanIdentity: nonHumanProto(changed)}), nil
}

// AdminSuspendNonHumanIdentities suspends the identities of a project, of a person or in a company, at once, for the server's operators.
func (c nonHumanCalls) AdminSuspendNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.AdminSuspendNonHumanIdentitiesRequest]) (*connect.Response[identitypb.AdminSuspendNonHumanIdentitiesResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	suspended, err := c.nonHumans.Suspend(ctx, nonhuman.SurfaceOperator, nonHumanScopeOf(inner), inner.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminSuspendNonHumanIdentitiesResponse{NonHumanIdentityIds: suspended}), nil
}

// AdminListNonHumanIdentities lists the identities one person owns in a project, or a company's own, for the server's operators.
func (c nonHumanCalls) AdminListNonHumanIdentities(ctx context.Context, req *connect.Request[identitypb.AdminListNonHumanIdentitiesRequest]) (*connect.Response[identitypb.AdminListNonHumanIdentitiesResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	found, err := c.nonHumans.List(ctx, nonhuman.SurfaceOperator, inner.GetOwnerUserId(), inner.GetTenantId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminListNonHumanIdentitiesResponse{NonHumanIdentities: nonHumansProto(found)}), nil
}

// AdminGetNonHumanIdentity returns one identity of a project, for the server's operators.
func (c nonHumanCalls) AdminGetNonHumanIdentity(ctx context.Context, req *connect.Request[identitypb.AdminGetNonHumanIdentityRequest]) (*connect.Response[identitypb.AdminGetNonHumanIdentityResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	found, err := c.nonHumans.Get(ctx, nonhuman.SurfaceOperator, req.Msg.GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminGetNonHumanIdentityResponse{NonHumanIdentity: nonHumanProto(found)}), nil
}

// AdminAddNonHumanIdentityTenantMember brings an identity of a project into a company, for the server's operators.
func (c nonHumanCalls) AdminAddNonHumanIdentityTenantMember(ctx context.Context, req *connect.Request[identitypb.AdminAddNonHumanIdentityTenantMemberRequest]) (*connect.Response[identitypb.AdminAddNonHumanIdentityTenantMemberResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	inner := req.Msg.GetRequest()
	place, err := c.nonHumans.AddToTenant(ctx, nonhuman.SurfaceOperator, inner.GetTenantId(), inner.GetNonHumanIdentityId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminAddNonHumanIdentityTenantMemberResponse{Membership: memberProto(store.Member{TenantMembership: place})}), nil
}
