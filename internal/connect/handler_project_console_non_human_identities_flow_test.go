package connect

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/passkeys"
)

const consoleFlowSession = "console-session-1"

// memoryConsole is the console over a store that keeps non-human identities,
// their keys and sessions: the project's accounts live in the project's own
// store and the console's session in the developer project's.
type memoryConsole struct {
	*consoleHandlerFixture
	// project is the store of the project the console manages.
	project service.Repository
	owner   string
	peer    string
}

func newMemoryConsole(t *testing.T) *memoryConsole {
	t.Helper()
	cfg := testConfig()
	cfg.NonHumanIdentitiesEnabled = true
	passkeysSvc, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin})
	require.NoError(t, err)
	root := memory.New()
	project := root.WithProject(usersTestProject)
	auth := service.NewAuthServiceWithOAuth(root, cfg, testKeyRing(t), passkeysSvc,
		audit.NewLogger(nil, consoleTestProject, zap.NewNop()),
		[]byte("01234567890123456789012345678901"), []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		nil, nil, zap.NewNop(), nil).WithNonHumanIdentityLimiter(allowAll{}).WithAccountPurger(repoPurger{store: project})
	f := newConsoleHandlerFixtureOver(everyIdentityAction, root, auth)
	f.store.addProject(usersTestProject, consoleTestOwner)

	ctx := context.Background()
	seed := func(address string) string {
		id, err := project.CreateUser(ctx, &service.User{Email: address, Name: address, Role: service.RoleMember, Status: service.StatusActive, EmailVerified: true})
		require.NoError(t, err)
		return id
	}
	_, err = root.WithProject(consoleTestProject).CreateSession(ctx, &service.SessionRecord{SID: consoleFlowSession, UserID: consoleTestOwner, CreatedAtMs: time.Now().UnixMilli(), SecondFactor: true})
	require.NoError(t, err)
	return &memoryConsole{consoleHandlerFixture: f, project: project, owner: seed("owner@example.test"), peer: seed("peer@example.test")}
}

// call is msg as the console owner's request, from the session the owner
// proved a second factor in.
func consoleOwnerCall[T any](msg *T) *connect.Request[T] {
	req := consoleRequest(msg, consoleTestOwner)
	req.Header().Set(middleware.AuthenticatedSessionIDHeader, consoleFlowSession)
	req.Header().Set("X-Client-IP", runtimeAddress)
	return req
}

// A project owner runs a project's non-human identity from creation to
// deletion in the console, and each answer carries what the service did.
func TestProjectNonHumanIdentityRPCs_OwnerManagesAnIdentity(t *testing.T) {
	c := newMemoryConsole(t)
	ctx := consoleContext()
	project := usersTestProject

	created, err := c.h.CreateProjectNonHumanIdentity(ctx, consoleOwnerCall(&identitypb.CreateProjectNonHumanIdentityRequest{
		ProjectId: project, Request: &identitypb.CreateNonHumanIdentityRequest{Name: "Builder", OwnerUserId: c.owner},
	}))
	require.NoError(t, err)
	id := created.Msg.GetNonHumanIdentity().GetId()
	assert.Equal(t, identitypb.UserKind_USER_KIND_NON_HUMAN, created.Msg.GetNonHumanIdentity().GetKind())
	assert.Equal(t, c.owner, created.Msg.GetNonHumanIdentity().GetOwnerUserId())

	// The console lists accounts from the graph store, which the in-memory
	// repository does not serve, so the page is empty here; what it must
	// still carry is the actions the console settings allow.
	listed, err := c.h.ListProjectNonHumanIdentities(ctx, consoleOwnerCall(&identitypb.ListProjectNonHumanIdentitiesRequest{ProjectId: project, Limit: 10}))
	require.NoError(t, err)
	assert.Empty(t, listed.Msg.GetNonHumanIdentities())
	assert.Contains(t, listed.Msg.GetAllowedActions(), service.NonHumanIdentityActionAddKey)
	assert.Contains(t, listed.Msg.GetAllowedActions(), service.NonHumanIdentityActionSuspendAll)

	got, err := c.h.GetProjectNonHumanIdentity(ctx, consoleOwnerCall(&identitypb.GetProjectNonHumanIdentityRequest{ProjectId: project, NonHumanIdentityId: id}))
	require.NoError(t, err)
	assert.Equal(t, "Builder", got.Msg.GetNonHumanIdentity().GetName())

	updated, err := c.h.UpdateProjectNonHumanIdentity(ctx, consoleOwnerCall(&identitypb.UpdateProjectNonHumanIdentityRequest{
		ProjectId: project, Request: &identitypb.UpdateNonHumanIdentityRequest{NonHumanIdentityId: id, Name: "Renamed"},
	}))
	require.NoError(t, err)
	assert.Equal(t, "Renamed", updated.Msg.GetNonHumanIdentity().GetName())

	withRole, err := c.h.SetProjectNonHumanIdentityRole(ctx, consoleOwnerCall(&identitypb.SetProjectNonHumanIdentityRoleRequest{
		ProjectId: project, Request: &identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: id, Role: service.RoleMember},
	}))
	require.NoError(t, err)
	assert.Equal(t, service.RoleMember, withRole.Msg.GetNonHumanIdentity().GetRole())

	confined, err := c.h.SetProjectNonHumanIdentityAllowedNetworks(ctx, consoleOwnerCall(&identitypb.SetProjectNonHumanIdentityAllowedNetworksRequest{
		ProjectId: project, Request: &identitypb.SetNonHumanIdentityAllowedNetworksRequest{NonHumanIdentityId: id, AllowedNetworks: []string{"203.0.113.0/24"}},
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"203.0.113.0/24"}, confined.Msg.GetNonHumanIdentity().GetAllowedNetworks())

	_, err = c.h.DeactivateProjectNonHumanIdentity(ctx, consoleOwnerCall(&identitypb.DeactivateProjectNonHumanIdentityRequest{
		ProjectId: project, Request: &identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: id, Reason: "drill"},
	}))
	require.NoError(t, err)
	stored, err := c.project.GetUser(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, service.StatusDeactivated, stored.Status)

	_, err = c.h.ReactivateProjectNonHumanIdentity(ctx, consoleOwnerCall(&identitypb.ReactivateProjectNonHumanIdentityRequest{
		ProjectId: project, Request: &identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: id},
	}))
	require.NoError(t, err)
	stored, err = c.project.GetUser(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, service.StatusActive, stored.Status)

	offered, err := c.h.TransferProjectNonHumanIdentity(ctx, consoleOwnerCall(&identitypb.TransferProjectNonHumanIdentityRequest{
		ProjectId: project, Request: &identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: id, NewOwnerUserId: c.peer},
	}))
	require.NoError(t, err)
	assert.Equal(t, c.peer, offered.Msg.GetNonHumanIdentity().GetPendingOwnerUserId())

	suspended, err := c.h.SuspendProjectNonHumanIdentities(ctx, consoleOwnerCall(&identitypb.SuspendProjectNonHumanIdentitiesRequest{
		ProjectId: project, Request: &identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: true}},
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{id}, suspended.Msg.GetNonHumanIdentityIds())

	_, err = c.h.DeleteProjectNonHumanIdentity(ctx, consoleOwnerCall(&identitypb.DeleteProjectNonHumanIdentityRequest{
		ProjectId: project, Request: &identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: id},
	}))
	require.NoError(t, err)
	_, err = c.h.GetProjectNonHumanIdentity(ctx, consoleOwnerCall(&identitypb.GetProjectNonHumanIdentityRequest{ProjectId: project, NonHumanIdentityId: id}))
	assert.Error(t, err, "a deleted identity is gone")
}

// A project owner enrols and revokes an identity's keys from a session that
// proved a second factor, and ends the sessions the identity has open.
func TestProjectNonHumanIdentityRPCs_OwnerManagesKeysAndSessions(t *testing.T) {
	c := newMemoryConsole(t)
	ctx := consoleContext()
	project := usersTestProject
	created, err := c.h.CreateProjectNonHumanIdentity(ctx, consoleOwnerCall(&identitypb.CreateProjectNonHumanIdentityRequest{
		ProjectId: project, Request: &identitypb.CreateNonHumanIdentityRequest{Name: "Builder", OwnerUserId: c.owner},
	}))
	require.NoError(t, err)
	id := created.Msg.GetNonHumanIdentity().GetId()
	k := newIdentityKey(t)

	added, err := c.h.AddProjectNonHumanIdentityKey(ctx, consoleOwnerCall(&identitypb.AddProjectNonHumanIdentityKeyRequest{
		ProjectId: project, Request: &identitypb.AddNonHumanIdentityKeyRequest{
			NonHumanIdentityId: id, Name: "ci", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, PublicKey: k.der,
		},
	}))
	require.NoError(t, err)
	assert.Equal(t, "ci", added.Msg.GetKey().GetName())
	assert.Equal(t, k.der, added.Msg.GetKey().GetPublicKey())

	keys, err := c.h.ListProjectNonHumanIdentityKeys(ctx, consoleOwnerCall(&identitypb.ListProjectNonHumanIdentityKeysRequest{
		ProjectId: project, Request: &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: id},
	}))
	require.NoError(t, err)
	require.Len(t, keys.Msg.GetKeys(), 1)

	_, err = c.h.RevokeProjectNonHumanIdentityKey(ctx, consoleOwnerCall(&identitypb.RevokeProjectNonHumanIdentityKeyRequest{
		ProjectId: project, Request: &identitypb.RevokeNonHumanIdentityKeyRequest{
			NonHumanIdentityId: id, KeyId: added.Msg.GetKey().GetKeyId(),
			Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_EXPIRED,
		},
	}))
	requireCode(t, err, connect.CodeInvalidArgument)

	revoked, err := c.h.RevokeProjectNonHumanIdentityKey(ctx, consoleOwnerCall(&identitypb.RevokeProjectNonHumanIdentityKeyRequest{
		ProjectId: project, Request: &identitypb.RevokeNonHumanIdentityKeyRequest{
			NonHumanIdentityId: id, KeyId: added.Msg.GetKey().GetKeyId(),
			Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_COMPROMISED,
		},
	}))
	require.NoError(t, err)
	assert.NotNil(t, revoked.Msg.GetKey().GetRevokedAt())

	sessions, err := c.h.ListProjectNonHumanIdentitySessions(ctx, consoleOwnerCall(&identitypb.ListProjectNonHumanIdentitySessionsRequest{
		ProjectId: project, Request: &identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: id},
	}))
	require.NoError(t, err)
	assert.Empty(t, sessions.Msg.GetSessions())

	ended, err := c.h.RevokeProjectNonHumanIdentitySessions(ctx, consoleOwnerCall(&identitypb.RevokeProjectNonHumanIdentitySessionsRequest{
		ProjectId: project, Request: &identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: id},
	}))
	require.NoError(t, err)
	assert.EqualValues(t, 0, ended.Msg.GetRevoked())
}
