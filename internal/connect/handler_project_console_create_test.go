package connect

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

func TestCreateProjectRPC(t *testing.T) {
	f := newConsoleHandlerFixture(`{"self_service_projects": true}`)
	res, err := f.h.CreateProject(consoleContext(), consoleRequest(
		&identitypb.CreateProjectRequest{Name: "Acme"}, consoleTestOwner))
	require.NoError(t, err)

	made := res.Msg.GetProject()
	assert.Equal(t, "Acme", made.GetName())
	assert.Equal(t, service.ProjectRoleOwner, made.GetRole())
	assert.NotEmpty(t, made.GetPublishableKey())
	assert.NotEmpty(t, made.GetProjectId())
	assert.False(t, made.GetCreatedAt().AsTime().IsZero())
	assert.Equal(t, consoleTestOwner, f.store.owners[made.GetProjectId()])
}

func TestCreateProjectRPCRefusals(t *testing.T) {
	ask := &identitypb.CreateProjectRequest{Name: "Acme"}
	open := `{"self_service_projects": true}`
	for name, tc := range map[string]struct {
		handler *IdentityHandler
		req     *connect.Request[identitypb.CreateProjectRequest]
		code    connect.Code
	}{
		"no console": {
			NewIdentityHandler(nil, nil, testConfig()), consoleRequest(ask, consoleTestOwner), connect.CodeUnimplemented,
		},
		"no session": {newConsoleHandlerFixture(open).h, connect.NewRequest(ask), connect.CodeUnauthenticated},
		"an address that is not proved": {
			newConsoleHandlerFixture(open).h, consoleRequest(ask, "user-unverified"), connect.CodeFailedPrecondition,
		},
		"a console where nobody makes their own": {
			newConsoleHandlerFixture(`{}`).h, consoleRequest(ask, consoleTestOwner), connect.CodeFailedPrecondition,
		},
		"no name": {
			newConsoleHandlerFixture(open).h,
			consoleRequest(&identitypb.CreateProjectRequest{}, consoleTestOwner), connect.CodeInvalidArgument,
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := tc.handler.CreateProject(consoleContext(), tc.req)
			requireCode(t, err, tc.code)
		})
	}
}

// The operator reads which secrets a project has set, and never what they hold.
func TestAdminListProjectSecretsRPC(t *testing.T) {
	ctx := consoleContext()
	f := newSecretsConsole()
	_, err := f.h.SetProjectSecret(ctx, secretsCall(&identitypb.SetProjectSecretRequest{
		ProjectId: usersTestProject, Name: service.ProjectSecretWhatsAppAccessToken, Value: secretsTestToken,
	}))
	require.NoError(t, err)
	ask := connect.NewRequest(&identitypb.AdminListProjectSecretsRequest{ProjectId: usersTestProject})

	res, err := f.h.AdminListProjectSecrets(asOperator(ctx), ask)
	require.NoError(t, err)
	set := map[string]bool{}
	for _, s := range res.Msg.GetSecrets() {
		assert.NotEmpty(t, s.GetDescription(), s.GetName())
		set[s.GetName()] = s.GetSet()
	}
	assert.True(t, set[service.ProjectSecretWhatsAppAccessToken])
	assert.NotContains(t, res.Msg.String(), secretsTestToken)

	_, err = f.h.AdminListProjectSecrets(somebody(ctx), ask)
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = NewIdentityHandler(nil, nil, testConfig()).AdminListProjectSecrets(asOperator(ctx), ask)
	requireCode(t, err, connect.CodeUnimplemented)
}
