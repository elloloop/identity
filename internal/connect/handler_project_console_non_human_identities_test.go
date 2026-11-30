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
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/passkeys"
)

const (
	identitiesTestIdentity = "identity-1"
	identitiesTestOwner    = "user-alice"
)

// everyIdentityAction lists every action a member may take on a project's
// non-human identities, delete included.
const everyIdentityAction = `{"owner_non_human_identity_actions": ["create", "update", "deactivate", "reactivate", "delete", "transfer", "add_key", "revoke_key", "revoke_sessions", "set_role", "set_allowed_networks", "suspend_all"]}`

// newProjectNonHumanIdentitiesFixture is a console whose owner is a member of
// usersTestProject, with the service that acts on the project's non-human
// identities wired over the console's repository.
func newProjectNonHumanIdentitiesFixture(t *testing.T, console string) *consoleHandlerFixture {
	t.Helper()
	f := newConsoleHandlerFixtureWith(console, func(repo *fakeRepo) *service.AuthService {
		cfg := testConfig()
		cfg.NonHumanIdentitiesEnabled = true
		passkeysSvc, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin})
		require.NoError(t, err)
		return service.NewAuthServiceWithOAuth(repo, cfg, testKeyRing(t), passkeysSvc,
			audit.NewLogger(nil, consoleTestProject, zap.NewNop()),
			[]byte("01234567890123456789012345678901"), []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
			nil, nil, zap.NewNop(), nil)
	})
	f.store.addProject(usersTestProject, consoleTestOwner)
	return f
}

// projectNonHumanIdentityCalls are the sixteen console RPCs on a project's
// non-human identities, each as a call on identitiesTestIdentity of
// projectID from the caller usersRequest names.
func projectNonHumanIdentityCalls(ctx context.Context, h *IdentityHandler, projectID string) map[string]func() error {
	calls := map[string]func() error{}
	add := func(name string, run func() error) { calls[name] = run }
	add("ListProjectNonHumanIdentities", func() error {
		_, err := h.ListProjectNonHumanIdentities(ctx, usersRequest(&identitypb.ListProjectNonHumanIdentitiesRequest{ProjectId: projectID}))
		return err
	})
	add("GetProjectNonHumanIdentity", func() error {
		_, err := h.GetProjectNonHumanIdentity(ctx, usersRequest(&identitypb.GetProjectNonHumanIdentityRequest{ProjectId: projectID, NonHumanIdentityId: identitiesTestIdentity}))
		return err
	})
	add("CreateProjectNonHumanIdentity", func() error {
		_, err := h.CreateProjectNonHumanIdentity(ctx, usersRequest(&identitypb.CreateProjectNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.CreateNonHumanIdentityRequest{Name: "Builder", OwnerUserId: identitiesTestOwner},
		}))
		return err
	})
	add("UpdateProjectNonHumanIdentity", func() error {
		_, err := h.UpdateProjectNonHumanIdentity(ctx, usersRequest(&identitypb.UpdateProjectNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.UpdateNonHumanIdentityRequest{NonHumanIdentityId: identitiesTestIdentity, Name: "Renamed"},
		}))
		return err
	})
	add("DeactivateProjectNonHumanIdentity", func() error {
		_, err := h.DeactivateProjectNonHumanIdentity(ctx, usersRequest(&identitypb.DeactivateProjectNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: identitiesTestIdentity},
		}))
		return err
	})
	add("ReactivateProjectNonHumanIdentity", func() error {
		_, err := h.ReactivateProjectNonHumanIdentity(ctx, usersRequest(&identitypb.ReactivateProjectNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: identitiesTestIdentity},
		}))
		return err
	})
	add("DeleteProjectNonHumanIdentity", func() error {
		_, err := h.DeleteProjectNonHumanIdentity(ctx, usersRequest(&identitypb.DeleteProjectNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.DeleteNonHumanIdentityRequest{NonHumanIdentityId: identitiesTestIdentity},
		}))
		return err
	})
	add("TransferProjectNonHumanIdentity", func() error {
		_, err := h.TransferProjectNonHumanIdentity(ctx, usersRequest(&identitypb.TransferProjectNonHumanIdentityRequest{
			ProjectId: projectID, Request: &identitypb.TransferNonHumanIdentityRequest{NonHumanIdentityId: identitiesTestIdentity, NewOwnerUserId: identitiesTestOwner},
		}))
		return err
	})
	add("AddProjectNonHumanIdentityKey", func() error {
		_, err := h.AddProjectNonHumanIdentityKey(ctx, usersRequest(&identitypb.AddProjectNonHumanIdentityKeyRequest{
			ProjectId: projectID, Request: &identitypb.AddNonHumanIdentityKeyRequest{
				NonHumanIdentityId: identitiesTestIdentity, Name: "ci", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519,
			},
		}))
		return err
	})
	add("ListProjectNonHumanIdentityKeys", func() error {
		_, err := h.ListProjectNonHumanIdentityKeys(ctx, usersRequest(&identitypb.ListProjectNonHumanIdentityKeysRequest{
			ProjectId: projectID, Request: &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: identitiesTestIdentity},
		}))
		return err
	})
	add("RevokeProjectNonHumanIdentityKey", func() error {
		_, err := h.RevokeProjectNonHumanIdentityKey(ctx, usersRequest(&identitypb.RevokeProjectNonHumanIdentityKeyRequest{
			ProjectId: projectID, Request: &identitypb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: identitiesTestIdentity, KeyId: "key-1"},
		}))
		return err
	})
	add("ListProjectNonHumanIdentitySessions", func() error {
		_, err := h.ListProjectNonHumanIdentitySessions(ctx, usersRequest(&identitypb.ListProjectNonHumanIdentitySessionsRequest{
			ProjectId: projectID, Request: &identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: identitiesTestIdentity},
		}))
		return err
	})
	add("RevokeProjectNonHumanIdentitySessions", func() error {
		_, err := h.RevokeProjectNonHumanIdentitySessions(ctx, usersRequest(&identitypb.RevokeProjectNonHumanIdentitySessionsRequest{
			ProjectId: projectID, Request: &identitypb.RevokeNonHumanIdentitySessionsRequest{NonHumanIdentityId: identitiesTestIdentity},
		}))
		return err
	})
	add("SetProjectNonHumanIdentityRole", func() error {
		_, err := h.SetProjectNonHumanIdentityRole(ctx, usersRequest(&identitypb.SetProjectNonHumanIdentityRoleRequest{
			ProjectId: projectID, Request: &identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: identitiesTestIdentity, Role: "member"},
		}))
		return err
	})
	add("SetProjectNonHumanIdentityAllowedNetworks", func() error {
		_, err := h.SetProjectNonHumanIdentityAllowedNetworks(ctx, usersRequest(&identitypb.SetProjectNonHumanIdentityAllowedNetworksRequest{
			ProjectId: projectID, Request: &identitypb.SetNonHumanIdentityAllowedNetworksRequest{
				NonHumanIdentityId: identitiesTestIdentity, AllowedNetworks: []string{"203.0.113.0/24"},
			},
		}))
		return err
	})
	add("SuspendProjectNonHumanIdentities", func() error {
		_, err := h.SuspendProjectNonHumanIdentities(ctx, usersRequest(&identitypb.SuspendProjectNonHumanIdentitiesRequest{
			ProjectId: projectID, Request: &identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_Project{Project: true}},
		}))
		return err
	})
	return calls
}

// identityReadsOnly are the RPCs on non-human identities that change nothing.
var identityReadsOnly = map[string]bool{
	"ListProjectNonHumanIdentities":       true,
	"GetProjectNonHumanIdentity":          true,
	"ListProjectNonHumanIdentityKeys":     true,
	"ListProjectNonHumanIdentitySessions": true,
}

func TestProjectNonHumanIdentityRPCs_RefusalCodes(t *testing.T) {
	ctx := consoleContext()

	t.Run("there are sixteen", func(t *testing.T) {
		assert.Len(t, projectNonHumanIdentityCalls(ctx, nil, usersTestProject), 16)
	})
	t.Run("no console", func(t *testing.T) {
		h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
		for _, call := range projectNonHumanIdentityCalls(ctx, h, usersTestProject) {
			requireCode(t, call(), connect.CodeUnimplemented)
		}
	})
	t.Run("no identity service", func(t *testing.T) {
		f := newConsoleHandlerFixture(everyIdentityAction)
		f.store.addProject(usersTestProject, consoleTestOwner)
		for _, call := range projectNonHumanIdentityCalls(ctx, f.h, usersTestProject) {
			requireCode(t, call(), connect.CodeUnimplemented)
		}
	})
	t.Run("no session", func(t *testing.T) {
		f := newProjectNonHumanIdentitiesFixture(t, everyIdentityAction)
		as("", 0, func() {
			for _, call := range projectNonHumanIdentityCalls(ctx, f.h, usersTestProject) {
				requireCode(t, call(), connect.CodeUnauthenticated)
			}
		})
	})
	t.Run("not a member", func(t *testing.T) {
		f := newProjectNonHumanIdentitiesFixture(t, everyIdentityAction)
		as("user-other", 0, func() {
			for _, call := range projectNonHumanIdentityCalls(ctx, f.h, usersTestProject) {
				requireCode(t, call(), connect.CodePermissionDenied)
			}
		})
		for _, call := range projectNonHumanIdentityCalls(ctx, f.h, "no-such-project") {
			requireCode(t, call(), connect.CodePermissionDenied)
		}
	})
	t.Run("an unverified account", func(t *testing.T) {
		f := newProjectNonHumanIdentitiesFixture(t, everyIdentityAction)
		as("user-unverified", 0, func() {
			for _, call := range projectNonHumanIdentityCalls(ctx, f.h, usersTestProject) {
				requireCode(t, call(), connect.CodeFailedPrecondition)
			}
		})
	})
	t.Run("an action the server does not list", func(t *testing.T) {
		f := newProjectNonHumanIdentitiesFixture(t, `{"owner_non_human_identity_actions": []}`)
		for name, call := range projectNonHumanIdentityCalls(ctx, f.h, usersTestProject) {
			if identityReadsOnly[name] {
				continue
			}
			err := call()
			requireCode(t, err, connect.CodeFailedPrecondition)
			assert.Contains(t, err.Error(), "owner_action_disabled", name)
		}
	})
	t.Run("a stale sign-in", func(t *testing.T) {
		f := newProjectNonHumanIdentitiesFixture(t, everyIdentityAction)
		as(consoleTestOwner, time.Hour, func() {
			for name, call := range projectNonHumanIdentityCalls(ctx, f.h, usersTestProject) {
				if identityReadsOnly[name] {
					continue
				}
				err := call()
				requireCode(t, err, connect.CodeFailedPrecondition)
				assert.Contains(t, err.Error(), "reauthentication_required", name)
			}
		})
	})
}

// The console does not suspend a tenant's identities.
func TestSuspendProjectNonHumanIdentities_RefusesATenantScope(t *testing.T) {
	f := newProjectNonHumanIdentitiesFixture(t, everyIdentityAction)
	_, err := f.h.SuspendProjectNonHumanIdentities(consoleContext(), usersRequest(&identitypb.SuspendProjectNonHumanIdentitiesRequest{
		ProjectId: usersTestProject,
		Request:   &identitypb.SuspendNonHumanIdentitiesRequest{Scope: &identitypb.SuspendNonHumanIdentitiesRequest_TenantId{TenantId: "tenant-1"}},
	}))
	requireCode(t, err, connect.CodeInvalidArgument)
}

// A listing says which actions the server lets the caller take, so a page
// offers none it would refuse; delete is off unless the server lists it.
func TestListProjectNonHumanIdentities_ReportsTheAllowedActions(t *testing.T) {
	ctx := consoleContext()
	list := func(f *consoleHandlerFixture) *identitypb.ListProjectNonHumanIdentitiesResponse {
		resp, err := f.h.ListProjectNonHumanIdentities(ctx, usersRequest(&identitypb.ListProjectNonHumanIdentitiesRequest{ProjectId: usersTestProject}))
		require.NoError(t, err)
		return resp.Msg
	}

	byDefault := list(newProjectNonHumanIdentitiesFixture(t, `{}`))
	assert.NotContains(t, byDefault.GetAllowedActions(), "delete")
	assert.Contains(t, byDefault.GetAllowedActions(), "add_key")
	assert.Empty(t, byDefault.GetNonHumanIdentities())

	listed := list(newProjectNonHumanIdentitiesFixture(t, `{"owner_non_human_identity_actions": ["suspend_all", "delete"]}`))
	assert.ElementsMatch(t, []string{"suspend_all", "delete"}, listed.GetAllowedActions())
}
