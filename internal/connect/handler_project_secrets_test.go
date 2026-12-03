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

const (
	secretsTestToken   = "EAAB-handler-test-token-0123456789"
	secretsTestSession = "secrets-console-session"
	// secretsTestConsole lets the project's owners edit the phone section,
	// which the WhatsApp token belongs to.
	secretsTestConsole = `{"owner_editable_settings": ["phone"]}`
)

// newSecretsConsole is a console whose owner is a member of usersTestProject,
// signed in with a live session that did or did not prove a second factor.
func newSecretsConsole(ctx context.Context, t *testing.T, secondFactor bool) *consoleHandlerFixture {
	t.Helper()
	root := memory.New()
	cfg := testConfig()
	passkeysSvc, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin})
	require.NoError(t, err)
	auth := service.NewAuthServiceWithOAuth(root, cfg, testKeyRing(t), passkeysSvc,
		audit.NewLogger(nil, consoleTestProject, zap.NewNop()),
		[]byte("01234567890123456789012345678901"), []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		nil, nil, zap.NewNop(), nil)
	f := newConsoleHandlerFixtureOver(secretsTestConsole, root, auth)
	f.store.addProject(usersTestProject, consoleTestOwner)
	_, err = root.WithProject(consoleTestProject).CreateSession(ctx, &service.SessionRecord{
		SID: secretsTestSession, UserID: consoleTestOwner, CreatedAtMs: time.Now().UnixMilli(), SecondFactor: secondFactor,
	})
	require.NoError(t, err)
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
	f := newSecretsConsole(ctx, t, true)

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
		f := newSecretsConsole(ctx, t, true)
		requireCode(t, set(f, connect.NewRequest(msg(service.ProjectSecretWhatsAppAccessToken))), connect.CodeUnauthenticated)
		_, err := f.h.ListProjectSecrets(ctx, connect.NewRequest(&identitypb.ListProjectSecretsRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnauthenticated)
	})
	t.Run("no console", func(t *testing.T) {
		h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
		_, err := h.SetProjectSecret(ctx, secretsCall(msg(service.ProjectSecretWhatsAppAccessToken)))
		requireCode(t, err, connect.CodeUnimplemented)
		_, err = h.ListProjectSecrets(ctx, secretsCall(&identitypb.ListProjectSecretsRequest{ProjectId: usersTestProject}))
		requireCode(t, err, connect.CodeUnimplemented)
	})
	t.Run("no second factor", func(t *testing.T) {
		f := newSecretsConsole(ctx, t, false)
		requireCode(t, set(f, secretsCall(msg(service.ProjectSecretWhatsAppAccessToken))), connect.CodeFailedPrecondition)
		assert.NotContains(t, f.store.config[usersTestProject], "access_token_enc")
	})
	t.Run("an unknown secret", func(t *testing.T) {
		f := newSecretsConsole(ctx, t, true)
		requireCode(t, set(f, secretsCall(msg("phone.whatsapp.nothing"))), connect.CodeInvalidArgument)
	})
	t.Run("a project the caller is not a member of", func(t *testing.T) {
		f := newSecretsConsole(ctx, t, true)
		other := msg(service.ProjectSecretWhatsAppAccessToken)
		other.ProjectId = "project-not-mine"
		requireCode(t, set(f, secretsCall(other)), connect.CodePermissionDenied)
		_, err := f.h.ListProjectSecrets(ctx, secretsCall(&identitypb.ListProjectSecretsRequest{ProjectId: "project-not-mine"}))
		requireCode(t, err, connect.CodePermissionDenied)
	})
	t.Run("a section the operator keeps", func(t *testing.T) {
		f := newSecretsConsole(ctx, t, true)
		f.store.config[consoleTestProject] = `{"console": {"owner_editable_settings": ["access"]}}`
		requireCode(t, set(f, secretsCall(msg(service.ProjectSecretWhatsAppAccessToken))), connect.CodePermissionDenied)
		assert.NotContains(t, f.store.config[usersTestProject], "access_token_enc")
	})
}

// The operator's secret RPCs need the admin secret, set and clear a secret,
// and report only its status.
func TestProjectSecretRPCs_OperatorSetsListsAndClears(t *testing.T) {
	ctx := context.Background()
	f := newSecretsConsole(ctx, t, true)

	set, err := f.h.AdminSetProjectSecret(ctx, withAdminSecret(&identitypb.AdminSetProjectSecretRequest{
		ProjectId: usersTestProject, Name: service.ProjectSecretWhatsAppAccessToken, Value: secretsTestToken,
	}, consoleTestSecret))
	require.NoError(t, err)
	assert.True(t, set.Msg.GetSecret().GetSet())
	assert.NotContains(t, set.Msg.String(), secretsTestToken)

	listed, err := f.h.AdminListProjectSecrets(ctx, withAdminSecret(&identitypb.AdminListProjectSecretsRequest{ProjectId: usersTestProject}, consoleTestSecret))
	require.NoError(t, err)
	require.NotEmpty(t, listed.Msg.GetSecrets())
	assert.True(t, listed.Msg.GetSecrets()[0].GetSet())

	cleared, err := f.h.AdminSetProjectSecret(ctx, withAdminSecret(&identitypb.AdminSetProjectSecretRequest{
		ProjectId: usersTestProject, Name: service.ProjectSecretWhatsAppAccessToken,
	}, consoleTestSecret))
	require.NoError(t, err)
	assert.False(t, cleared.Msg.GetSecret().GetSet())

	_, err = f.h.AdminSetProjectSecret(ctx, withAdminSecret(&identitypb.AdminSetProjectSecretRequest{
		ProjectId: usersTestProject, Name: service.ProjectSecretWhatsAppAccessToken, Value: secretsTestToken,
	}, "wrong-secret"))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = f.h.AdminListProjectSecrets(ctx, withAdminSecret(&identitypb.AdminListProjectSecretsRequest{ProjectId: usersTestProject}, "wrong-secret"))
	requireCode(t, err, connect.CodePermissionDenied)
}

func TestProjectSecretRPCs_OperatorSurfaceOff(t *testing.T) {
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
	_, err := h.AdminSetProjectSecret(context.Background(), withAdminSecret(&identitypb.AdminSetProjectSecretRequest{ProjectId: "p"}, consoleTestSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = h.AdminListProjectSecrets(context.Background(), withAdminSecret(&identitypb.AdminListProjectSecretsRequest{ProjectId: "p"}, consoleTestSecret))
	requireCode(t, err, connect.CodeUnimplemented)
}
