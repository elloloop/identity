package connect

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

const (
	secretsTestToken   = "EAAB-handler-test-token-0123456789"
	secretsTestSession = "secrets-console-session"
	// secretsTestConsole lets the project's owners edit the phone section,
	// which the WhatsApp token belongs to.
	secretsTestConsole = `{"owner_editable_settings": ["phone"]}`
)

// newSecretsConsole is a console whose owner is a member of usersTestProject.
func newSecretsConsole() *consoleHandlerFixture {
	f := newConsoleHandlerFixture(secretsTestConsole)
	f.store.addProject(usersTestProject, consoleTestOwner)
	return f
}

func secretsCall[T any](msg *T) *connect.Request[T] {
	req := consoleRequest(msg, consoleTestOwner)
	req.Header().Set(middleware.AuthenticatedSessionIDHeader, secretsTestSession)
	return req
}

// The console's secret RPCs set a secret, report only its status, and clear
// it, and no response carries the value.
func TestProjectSecretRPCs_ConsoleSetsListsAndClears(t *testing.T) {
	ctx := consoleContext()
	f := newSecretsConsole()

	set, err := f.h.SetProjectSecret(ctx, secretsCall(&identitypb.SetProjectSecretRequest{
		ProjectId: usersTestProject, Name: service.ProjectSecretWhatsAppAccessToken, Value: secretsTestToken,
	}))
	require.NoError(t, err)
	assert.Equal(t, service.ProjectSecretWhatsAppAccessToken, set.Msg.GetSecret().GetName())
	assert.True(t, set.Msg.GetSecret().GetSet())
	assert.NotZero(t, set.Msg.GetSecret().GetSetAtMs())
	assert.NotContains(t, set.Msg.String(), secretsTestToken)
	assert.NotContains(t, f.store.config[usersTestProject], secretsTestToken, "the config holds a ciphertext")

	listed, err := f.h.ListProjectSecrets(ctx, secretsCall(&identitypb.ListProjectSecretsRequest{ProjectId: usersTestProject}))
	require.NoError(t, err)
	require.NotEmpty(t, listed.Msg.GetSecrets())
	assert.True(t, listed.Msg.GetSecrets()[0].GetSet())
	assert.NotEmpty(t, listed.Msg.GetSecrets()[0].GetDescription())
	assert.NotContains(t, listed.Msg.String(), secretsTestToken)

	cleared, err := f.h.SetProjectSecret(ctx, secretsCall(&identitypb.SetProjectSecretRequest{
		ProjectId: usersTestProject, Name: service.ProjectSecretWhatsAppAccessToken,
	}))
	require.NoError(t, err)
	assert.False(t, cleared.Msg.GetSecret().GetSet())
	assert.Zero(t, cleared.Msg.GetSecret().GetSetAtMs())
}

func TestProjectSecretRPCs_ConsoleRefusals(t *testing.T) {
	ctx := consoleContext()
	msg := func(name string) *identitypb.SetProjectSecretRequest {
		return &identitypb.SetProjectSecretRequest{ProjectId: usersTestProject, Name: name, Value: secretsTestToken}
	}
	set := func(f *consoleHandlerFixture, req *connect.Request[identitypb.SetProjectSecretRequest]) error {
		_, err := f.h.SetProjectSecret(ctx, req)
		return err
	}

	t.Run("no session", func(t *testing.T) {
		f := newSecretsConsole()
		requireCode(t, set(f, connect.NewRequest(msg(service.ProjectSecretWhatsAppAccessToken))), connect.CodeUnauthenticated)
		_, err := f.h.ListProjectSecrets(ctx, connect.NewRequest(&identitypb.ListProjectSecretsRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnauthenticated)
	})
	t.Run("no console", func(t *testing.T) {
		h := NewIdentityHandler(nil, nil, testConfig())
		_, err := h.SetProjectSecret(ctx, secretsCall(msg(service.ProjectSecretWhatsAppAccessToken)))
		requireCode(t, err, connect.CodeUnimplemented)
		_, err = h.ListProjectSecrets(ctx, secretsCall(&identitypb.ListProjectSecretsRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnimplemented)
	})
	t.Run("an unknown secret", func(t *testing.T) {
		f := newSecretsConsole()
		requireCode(t, set(f, secretsCall(msg("phone.whatsapp.nothing"))), connect.CodeInvalidArgument)
	})
	t.Run("a project the caller is not a member of", func(t *testing.T) {
		f := newSecretsConsole()
		other := msg(service.ProjectSecretWhatsAppAccessToken)
		other.ProjectId = "project-not-mine"
		requireCode(t, set(f, secretsCall(other)), connect.CodePermissionDenied)
		_, err := f.h.ListProjectSecrets(ctx, secretsCall(&identitypb.ListProjectSecretsRequest{ProjectId: "project-not-mine"}))
		requireCode(t, err, connect.CodePermissionDenied)
	})
	t.Run("a section the operator keeps", func(t *testing.T) {
		f := newSecretsConsole()
		f.store.config[consoleTestProject] = `{"console": {"owner_editable_settings": ["access"]}}`
		requireCode(t, set(f, secretsCall(msg(service.ProjectSecretWhatsAppAccessToken))), connect.CodePermissionDenied)
		assert.NotContains(t, f.store.config[usersTestProject], "access_token_enc")
	})
}
