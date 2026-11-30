package connect

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

const operatorIdentity = "identity-1"

// operatorCalls are the seventeen operator RPCs on a project's non-human
// identities, each a call on operatorIdentity of projectID made with secret
// as the admin secret, so one table checks the whole surface.
func operatorCalls(ctx context.Context, h *IdentityHandler, projectID, secret string) map[string]func() error {
	calls := map[string]func() error{}
	add := func(name string, run func() error) { calls[name] = run }
	add("AdminCreateNonHumanIdentity", func() error {
		_, err := h.AdminCreateNonHumanIdentity(ctx, withAdminSecret(&identitypb.AdminCreateNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.CreateNonHumanIdentityRequest{Name: "Builder", OwnerUserId: "owner"},
		}, secret))
		return err
	})
	add("AdminListNonHumanIdentities", func() error {
		_, err := h.AdminListNonHumanIdentities(ctx, withAdminSecret(&identitypb.AdminListNonHumanIdentitiesRequest{
			ProjectId: projectID, Request: &identitypb.ListNonHumanIdentitiesRequest{OwnerUserId: "owner"},
		}, secret))
		return err
	})
	add("AdminGetNonHumanIdentity", func() error {
		_, err := h.AdminGetNonHumanIdentity(ctx, withAdminSecret(&identitypb.AdminGetNonHumanIdentityRequest{ProjectId: projectID, NonHumanIdentityId: operatorIdentity}, secret))
		return err
	})
	add("AdminUpdateNonHumanIdentity", func() error {
		_, err := h.AdminUpdateNonHumanIdentity(ctx, withAdminSecret(&identitypb.AdminUpdateNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.UpdateNonHumanIdentityRequest{NonHumanIdentityId: operatorIdentity, Name: "Renamed"},
		}, secret))
		return err
	})
	add("AdminDeactivateNonHumanIdentity", func() error {
		_, err := h.AdminDeactivateNonHumanIdentity(ctx, withAdminSecret(&identitypb.AdminDeactivateNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: operatorIdentity},
		}, secret))
		return err
	})
	add("AdminReactivateNonHumanIdentity", func() error {
		_, err := h.AdminReactivateNonHumanIdentity(ctx, withAdminSecret(&identitypb.AdminReactivateNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: operatorIdentity},
		}, secret))
		return err
	})
	add("AdminDeleteNonHumanIdentity", func() error {
		_, err := h.AdminDeleteNonHumanIdentity(ctx, withAdminSecret(&identitypb.AdminDeleteNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: operatorIdentity},
		}, secret))
		return err
	})
	add("AdminTransferNonHumanIdentity", func() error {
		_, err := h.AdminTransferNonHumanIdentity(ctx, withAdminSecret(&identitypb.AdminTransferNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: operatorIdentity, NewOwnerUserId: "owner"},
		}, secret))
		return err
	})
	add("AdminAddNonHumanIdentityKey", func() error {
		_, err := h.AdminAddNonHumanIdentityKey(ctx, withAdminSecret(&identitypb.AdminAddNonHumanIdentityKeyRequest{
			ProjectId: projectID, Request: &identitypb.AddNonHumanIdentityKeyRequest{
				NonHumanIdentityId: operatorIdentity, Name: "ci", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519,
			},
		}, secret))
		return err
	})
	add("AdminListNonHumanIdentityKeys", func() error {
		_, err := h.AdminListNonHumanIdentityKeys(ctx, withAdminSecret(&identitypb.AdminListNonHumanIdentityKeysRequest{
			ProjectId: projectID, Request: &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: operatorIdentity},
		}, secret))
		return err
	})
	add("AdminRevokeNonHumanIdentityKey", func() error {
		_, err := h.AdminRevokeNonHumanIdentityKey(ctx, withAdminSecret(&identitypb.AdminRevokeNonHumanIdentityKeyRequest{
			ProjectId: projectID, Request: &identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: operatorIdentity, KeyId: "key-1"},
		}, secret))
		return err
	})
	add("AdminListNonHumanIdentitySessions", func() error {
		_, err := h.AdminListNonHumanIdentitySessions(ctx, withAdminSecret(&identitypb.AdminListNonHumanIdentitySessionsRequest{
			ProjectId: projectID, Request: &identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: operatorIdentity},
		}, secret))
		return err
	})
	add("AdminRevokeNonHumanIdentitySessions", func() error {
		_, err := h.AdminRevokeNonHumanIdentitySessions(ctx, withAdminSecret(&identitypb.AdminRevokeNonHumanIdentitySessionsRequest{
			ProjectId: projectID, Request: &identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: operatorIdentity},
		}, secret))
		return err
	})
	add("AdminSetNonHumanIdentityRole", func() error {
		_, err := h.AdminSetNonHumanIdentityRole(ctx, withAdminSecret(&identitypb.AdminSetNonHumanIdentityRoleRequest{
			ProjectId: projectID, Request: &identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: operatorIdentity, Role: service.RoleMember},
		}, secret))
		return err
	})
	add("AdminSetNonHumanIdentityAllowedNetworks", func() error {
		_, err := h.AdminSetNonHumanIdentityAllowedNetworks(ctx, withAdminSecret(&identitypb.AdminSetNonHumanIdentityAllowedNetworksRequest{
			ProjectId: projectID, Request: &identitypb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: operatorIdentity},
		}, secret))
		return err
	})
	add("AdminSuspendNonHumanIdentities", func() error {
		_, err := h.AdminSuspendNonHumanIdentities(ctx, withAdminSecret(&identitypb.AdminSuspendNonHumanIdentitiesRequest{
			ProjectId: projectID, Request: &identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: true}},
		}, secret))
		return err
	})
	add("AdminAddNonHumanIdentityTenantMember", func() error {
		_, err := h.AdminAddNonHumanIdentityTenantMember(ctx, withAdminSecret(&identitypb.AdminAddNonHumanIdentityTenantMemberRequest{
			ProjectId: projectID, Request: &identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: "tenant-1", NonHumanIdentityId: operatorIdentity},
		}, secret))
		return err
	})
	return calls
}

func TestAdminNonHumanIdentityRPCs_RefusalCodes(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	ctx := context.Background()

	t.Run("there are seventeen", func(t *testing.T) {
		assert.Len(t, operatorCalls(ctx, r.h, runtimeProject, runtimeOperator), 17)
	})
	t.Run("no control plane", func(t *testing.T) {
		h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
		for name, call := range operatorCalls(ctx, h, runtimeProject, runtimeOperator) {
			assert.Equal(t, connect.CodeUnimplemented, connect.CodeOf(call()), name)
		}
	})
	t.Run("no non-human identity services behind the operator", func(t *testing.T) {
		bare := service.NewControlPlaneAdminService(runtimeOperator, false, nil, nil, nil, nil, nil, nil, nil, nil, nil, zap.NewNop())
		h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, bare, nil, testConfig())
		for name, call := range operatorCalls(ctx, h, runtimeProject, runtimeOperator) {
			assert.Equal(t, connect.CodeUnimplemented, connect.CodeOf(call()), name)
		}
	})
	t.Run("a wrong or missing admin secret", func(t *testing.T) {
		for _, secret := range []string{"wrong-secret", ""} {
			for name, call := range operatorCalls(ctx, r.h, runtimeProject, secret) {
				assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(call()), name)
			}
		}
	})
	t.Run("a project that does not exist", func(t *testing.T) {
		for name, call := range operatorCalls(ctx, r.h, "no-such-project", runtimeOperator) {
			assert.Equal(t, connect.CodeNotFound, connect.CodeOf(call()), name)
		}
	})
	t.Run("no project named", func(t *testing.T) {
		for name, call := range operatorCalls(ctx, r.h, "  ", runtimeOperator) {
			assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(call()), name)
		}
	})
}

// The operator creates, reads, changes and removes a project's identities
// through the same service methods the project's owners use: the answers
// carry what the project's own would, and each write is recorded with the
// operator as its actor.
func TestAdminNonHumanIdentityRPCs_OperatorManagesAnIdentity(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	ctx := context.Background()

	created, err := r.h.AdminCreateNonHumanIdentity(ctx, byOperator(&identitypb.AdminCreateNonHumanIdentityRequest{
		ProjectId: runtimeProject,
		Request:   &identitypb.CreateNonHumanIdentityRequest{Name: "Builder", AvatarUrl: "https://cdn.example.test/a.png", OwnerUserId: r.owner.ID, ClientRequestId: "request-1"},
	}))
	require.NoError(t, err)
	identity := created.Msg.GetNonHumanIdentity()
	id := identity.GetId()
	assert.Equal(t, identitypb.UserKind_USER_KIND_NON_HUMAN, identity.GetKind())
	assert.Equal(t, r.owner.ID, identity.GetOwnerUserId())
	assert.Equal(t, "Builder", identity.GetName())
	assert.Equal(t, "https://cdn.example.test/a.png", identity.GetAvatarUrl())
	createdAudit := r.audit.of(audit.EventNonHumanIdentityCreated)
	require.Len(t, createdAudit, 1)
	assert.Equal(t, service.OperatorActorID, createdAudit[0].actor, "the operator is the actor of what it does")
	assert.Equal(t, id, createdAudit[0].target)

	replay, err := r.h.AdminCreateNonHumanIdentity(ctx, byOperator(&identitypb.AdminCreateNonHumanIdentityRequest{
		ProjectId: runtimeProject,
		Request:   &identitypb.CreateNonHumanIdentityRequest{Name: "Builder", AvatarUrl: "https://cdn.example.test/a.png", OwnerUserId: r.owner.ID, ClientRequestId: "request-1"},
	}))
	require.NoError(t, err)
	assert.Equal(t, id, replay.Msg.GetNonHumanIdentity().GetId(), "a repeated request id is the same identity")

	listed, err := r.h.AdminListNonHumanIdentities(ctx, byOperator(&identitypb.AdminListNonHumanIdentitiesRequest{
		ProjectId: runtimeProject, Request: &identitypb.ListNonHumanIdentitiesRequest{OwnerUserId: r.owner.ID},
	}))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetNonHumanIdentities(), 1)
	assert.Equal(t, id, listed.Msg.GetNonHumanIdentities()[0].GetId())

	got, err := r.h.AdminGetNonHumanIdentity(ctx, byOperator(&identitypb.AdminGetNonHumanIdentityRequest{ProjectId: runtimeProject, NonHumanIdentityId: id}))
	require.NoError(t, err)
	assert.Equal(t, id, got.Msg.GetNonHumanIdentity().GetId())
	assert.Equal(t, service.RoleMember, got.Msg.GetNonHumanIdentity().GetEffectiveRole())

	updated, err := r.h.AdminUpdateNonHumanIdentity(ctx, byOperator(&identitypb.AdminUpdateNonHumanIdentityRequest{
		ProjectId: runtimeProject, Request: &identitypb.UpdateNonHumanIdentityRequest{NonHumanIdentityId: id, Name: "Renamed"},
	}))
	require.NoError(t, err)
	assert.Equal(t, "Renamed", updated.Msg.GetNonHumanIdentity().GetName())

	withRole, err := r.h.AdminSetNonHumanIdentityRole(ctx, byOperator(&identitypb.AdminSetNonHumanIdentityRoleRequest{
		ProjectId: runtimeProject, Request: &identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: id, Role: service.RoleMember},
	}))
	require.NoError(t, err)
	assert.Equal(t, service.RoleMember, withRole.Msg.GetNonHumanIdentity().GetRole())

	confined, err := r.h.AdminSetNonHumanIdentityAllowedNetworks(ctx, byOperator(&identitypb.AdminSetNonHumanIdentityAllowedNetworksRequest{
		ProjectId: runtimeProject, Request: &identitypb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: id, AllowedNetworks: []string{"203.0.113.0/24"}},
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"203.0.113.0/24"}, confined.Msg.GetNonHumanIdentity().GetAllowedNetworks())

	_, err = r.h.AdminDeactivateNonHumanIdentity(ctx, byOperator(&identitypb.AdminDeactivateNonHumanIdentityRequest{
		ProjectId: runtimeProject, Request: &identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: id, Reason: "drill"},
	}))
	require.NoError(t, err)
	stored, err := r.store.GetUser(r.ctx, id)
	require.NoError(t, err)
	assert.Equal(t, service.StatusDeactivated, stored.Status)

	_, err = r.h.AdminReactivateNonHumanIdentity(ctx, byOperator(&identitypb.AdminReactivateNonHumanIdentityRequest{
		ProjectId: runtimeProject, Request: &identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: id},
	}))
	require.NoError(t, err)
	stored, err = r.store.GetUser(r.ctx, id)
	require.NoError(t, err)
	assert.Equal(t, service.StatusActive, stored.Status)

	offered, err := r.h.AdminTransferNonHumanIdentity(ctx, byOperator(&identitypb.AdminTransferNonHumanIdentityRequest{
		ProjectId: runtimeProject, Request: &identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: id, NewOwnerUserId: r.peer.ID},
	}))
	require.NoError(t, err)
	assert.Equal(t, r.owner.ID, offered.Msg.GetNonHumanIdentity().GetOwnerUserId(), "an offer leaves the owner until it is accepted")
	assert.Equal(t, r.peer.ID, offered.Msg.GetNonHumanIdentity().GetPendingOwnerUserId())

	_, err = r.h.AdminDeleteNonHumanIdentity(ctx, byOperator(&identitypb.AdminDeleteNonHumanIdentityRequest{
		ProjectId: runtimeProject, Request: &identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: id},
	}))
	require.NoError(t, err)
	_, err = r.h.AdminGetNonHumanIdentity(ctx, byOperator(&identitypb.AdminGetNonHumanIdentityRequest{ProjectId: runtimeProject, NonHumanIdentityId: id}))
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err), "the deleted identity is gone")
	assert.Len(t, r.audit.of(audit.EventNonHumanIdentityDeleted), 1)
}

// The operator is told the role an identity acts with in the project the
// call names, not in the one the request itself resolved to.
func TestAdminNonHumanIdentityRPCs_EffectiveRoleIsTheNamedProjects(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	r.projects[runtimeProject] = service.ProjectNonHumanIdentitiesConfig{AllowAdminRoles: true}
	// The request resolved to a project that forbids admin roles.
	ctx := service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: "other-project"})

	created, err := r.h.AdminCreateNonHumanIdentity(ctx, byOperator(&identitypb.AdminCreateNonHumanIdentityRequest{
		ProjectId: runtimeProject, Request: &identitypb.CreateNonHumanIdentityRequest{Name: "Builder", OwnerUserId: r.owner.ID},
	}))
	require.NoError(t, err)
	id := created.Msg.GetNonHumanIdentity().GetId()
	withRole, err := r.h.AdminSetNonHumanIdentityRole(ctx, byOperator(&identitypb.AdminSetNonHumanIdentityRoleRequest{
		ProjectId: runtimeProject, Request: &identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: id, Role: service.RoleAdmin},
	}))
	require.NoError(t, err)
	got, err := r.h.AdminGetNonHumanIdentity(ctx, byOperator(&identitypb.AdminGetNonHumanIdentityRequest{ProjectId: runtimeProject, NonHumanIdentityId: id}))
	require.NoError(t, err)
	listed, err := r.h.AdminListNonHumanIdentities(ctx, byOperator(&identitypb.AdminListNonHumanIdentitiesRequest{
		ProjectId: runtimeProject, Request: &identitypb.ListNonHumanIdentitiesRequest{OwnerUserId: r.owner.ID},
	}))
	require.NoError(t, err)
	require.Len(t, listed.Msg.GetNonHumanIdentities(), 1)

	assert.Equal(t, service.RoleAdmin, withRole.Msg.GetNonHumanIdentity().GetEffectiveRole())
	assert.Equal(t, service.RoleAdmin, got.Msg.GetNonHumanIdentity().GetEffectiveRole())
	assert.Equal(t, service.RoleAdmin, listed.Msg.GetNonHumanIdentities()[0].GetEffectiveRole())
}

// The operator enrolls a key without a session, lists and revokes it, and
// ends the sessions the identity signed in to.
func TestAdminNonHumanIdentityRPCs_OperatorManagesKeysAndSessions(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	ctx := context.Background()
	created, err := r.h.AdminCreateNonHumanIdentity(ctx, byOperator(&identitypb.AdminCreateNonHumanIdentityRequest{
		ProjectId: runtimeProject, Request: &identitypb.CreateNonHumanIdentityRequest{Name: "Builder", OwnerUserId: r.owner.ID},
	}))
	require.NoError(t, err)
	id := created.Msg.GetNonHumanIdentity().GetId()
	k := newIdentityKey(t)

	added, err := r.h.AdminAddNonHumanIdentityKey(ctx, byOperator(&identitypb.AdminAddNonHumanIdentityKeyRequest{
		ProjectId: runtimeProject, Request: &identitypb.AddNonHumanIdentityKeyRequest{
			NonHumanIdentityId: id, Name: "ci", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, PublicKey: k.der,
		},
	}))
	require.NoError(t, err)
	k.id = added.Msg.GetKey().GetKeyId()
	assert.Equal(t, service.NonHumanIdentityKeyCreatedByOperator, added.Msg.GetKey().GetCreatedBy())
	assert.Equal(t, identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, added.Msg.GetKey().GetAlgorithm())

	keys, err := r.h.AdminListNonHumanIdentityKeys(ctx, byOperator(&identitypb.AdminListNonHumanIdentityKeysRequest{
		ProjectId: runtimeProject, Request: &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: id},
	}))
	require.NoError(t, err)
	require.Len(t, keys.Msg.GetKeys(), 1)
	assert.Equal(t, k.id, keys.Msg.GetKeys()[0].GetKeyId())

	signedIn, err := r.h.SignInNonHumanIdentity(r.ctx, marked(&identitypb.SignInNonHumanIdentityRequest{Assertion: r.assertion(t, k, id, "")}, map[string]string{"X-Client-IP": runtimeAddress}))
	require.NoError(t, err)

	sessions, err := r.h.AdminListNonHumanIdentitySessions(ctx, byOperator(&identitypb.AdminListNonHumanIdentitySessionsRequest{
		ProjectId: runtimeProject, Request: &identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: id},
	}))
	require.NoError(t, err)
	require.Len(t, sessions.Msg.GetSessions(), 1)
	assert.Equal(t, signedIn.Msg.GetToken().GetSessionId(), sessions.Msg.GetSessions()[0].GetSessionId())

	ended, err := r.h.AdminRevokeNonHumanIdentitySessions(ctx, byOperator(&identitypb.AdminRevokeNonHumanIdentitySessionsRequest{
		ProjectId: runtimeProject, Request: &identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: id},
	}))
	require.NoError(t, err)
	assert.EqualValues(t, 1, ended.Msg.GetRevoked())

	_, err = r.h.AdminRevokeNonHumanIdentityKey(ctx, byOperator(&identitypb.AdminRevokeNonHumanIdentityKeyRequest{
		ProjectId: runtimeProject, Request: &identitypb.RevokeNonHumanIdentityKeyRequest{
			NonHumanIdentityId: id, KeyId: k.id,
			Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED,
		},
	}))
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err), "expiry is not a reason an operator gives")

	revoked, err := r.h.AdminRevokeNonHumanIdentityKey(ctx, byOperator(&identitypb.AdminRevokeNonHumanIdentityKeyRequest{
		ProjectId: runtimeProject, Request: &identitypb.RevokeNonHumanIdentityKeyRequest{
			NonHumanIdentityId: id, KeyId: k.id,
			Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED,
		},
	}))
	require.NoError(t, err)
	assert.NotNil(t, revoked.Msg.GetKey().GetRevokedAt())
	assert.Equal(t, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED, revoked.Msg.GetKey().GetRevocationReason())

	_, err = r.h.SignInNonHumanIdentity(r.ctx, marked(&identitypb.SignInNonHumanIdentityRequest{Assertion: r.assertion(t, k, id, "")}, nil))
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "a revoked key signs nothing in")
}

// The operator's kill switch names one scope; the project's throws every
// active identity and reports which it suspended.
func TestAdminSuspendNonHumanIdentities_ProjectScope(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	ctx := context.Background()
	var made []string
	for _, owner := range []*service.User{r.owner, r.peer} {
		created, err := r.h.AdminCreateNonHumanIdentity(ctx, byOperator(&identitypb.AdminCreateNonHumanIdentityRequest{
			ProjectId: runtimeProject, Request: &identitypb.CreateNonHumanIdentityRequest{Name: "Builder", OwnerUserId: owner.ID},
		}))
		require.NoError(t, err)
		made = append(made, created.Msg.GetNonHumanIdentity().GetId())
	}

	_, err := r.h.AdminSuspendNonHumanIdentities(ctx, byOperator(&identitypb.AdminSuspendNonHumanIdentitiesRequest{
		ProjectId: runtimeProject, Request: &identitypb.SuspendNonHumanIdentitiesRequest{},
	}))
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err), "a switch with no scope is refused")

	suspended, err := r.h.AdminSuspendNonHumanIdentities(ctx, byOperator(&identitypb.AdminSuspendNonHumanIdentitiesRequest{
		ProjectId: runtimeProject, Request: &identitypb.SuspendNonHumanIdentitiesRequest{
			Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: true}, Reason: "drill",
		},
	}))
	require.NoError(t, err)
	assert.ElementsMatch(t, made, suspended.Msg.GetNonHumanIdentityIds())
	for _, id := range made {
		stored, err := r.store.GetUser(r.ctx, id)
		require.NoError(t, err)
		assert.Equal(t, service.StatusDeactivated, stored.Status)
	}
}

// Without a membership service the operator has no tenants to add an
// identity to, and the call says so.
func TestAdminAddNonHumanIdentityTenantMember_NoMembershipService(t *testing.T) {
	r := newNonHumanIdentityRuntime(t)
	_, err := r.h.AdminAddNonHumanIdentityTenantMember(context.Background(), byOperator(&identitypb.AdminAddNonHumanIdentityTenantMemberRequest{
		ProjectId: runtimeProject, Request: &identitypb.AddNonHumanIdentityTenantMemberRequest{TenantId: "tenant-1", NonHumanIdentityId: "x"},
	}))
	assert.Equal(t, connect.CodeUnimplemented, connect.CodeOf(err))
}
