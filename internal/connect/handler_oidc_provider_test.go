package connect

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

type oidcHandlerProjects map[string]*service.ResolvedProject

func (p oidcHandlerProjects) ResolveByID(_ context.Context, id string) (*service.ResolvedProject, error) {
	return p[id], nil
}

func TestOIDCHandlersWithoutServices(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client := startAdminServer(t, nil)

	_, err := client.GetOIDCAuthorization(ctx, connect.NewRequest(&identitypb.GetOIDCAuthorizationRequest{RequestId: "request-1"}))
	requireCode(t, err, connect.CodeFailedPrecondition)
	_, err = client.DecideOIDCAuthorization(ctx, connect.NewRequest(&identitypb.DecideOIDCAuthorizationRequest{RequestId: "request-1", ExpectedRevision: 1, Approve: true}))
	requireCode(t, err, connect.CodeFailedPrecondition)
	_, err = client.AdminGetOIDCClient(ctx, withAdminSecret(&identitypb.AdminGetOIDCClientRequest{ProjectId: "proj", ClientId: "client-1"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)

	operator := service.NewControlPlaneAdminService(handlerAdminSecret, false, handlerSecretsKey(), nil, nil, nil, nil, nil, nil, nil, nil, nil)
	client = startAdminServer(t, operator)
	_, err = client.AdminListOIDCClients(ctx, withAdminSecret(&identitypb.AdminListOIDCClientsRequest{ProjectId: "proj"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeFailedPrecondition)
}

func TestAdminOIDCClientLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	cfg.DefaultProjectID = config.DefaultProjectIDFallback
	cfg.OIDCProviderEnabled = true
	cfg.RevocationMode = config.RevocationModeSession
	cfg.JWTIssuer = "https://auth.example.test"
	cfg.JWTAudience = "https://api.example.test"
	cfg.JWTRequireAudience = true

	repo := memory.New()
	auditLog := audit.NewLogger(nil, cfg.DefaultProjectID, nil)
	auth := service.NewAuthService(repo, cfg, testKeyRing(t), nil, auditLog, nil, handlerSecretsKey(), nil, nil, nil)
	projects := oidcHandlerProjects{cfg.DefaultProjectID: {
		ID: cfg.DefaultProjectID, StorageScopeID: cfg.DefaultProjectID, OIDCProvider: service.ProjectOIDCProviderConfig{Enabled: true},
	}}
	provider, err := service.NewOIDCProviderService(auth, repo, projects, nil, nil)
	require.NoError(t, err)
	operator := service.NewControlPlaneAdminService(handlerAdminSecret, false, handlerSecretsKey(), nil, nil, nil, nil, nil, nil, nil, auditLog, nil)
	client := startAdminServer(t, operator.WithOIDCProvider(provider, projects))

	settings := &identitypb.OIDCClientSettings{
		Name:                   "Example dashboard",
		RedirectUris:           []string{"https://dashboard.example.test/sign-in"},
		PostLogoutRedirectUris: []string{"https://dashboard.example.test/signed-out"},
		Scopes:                 []string{"openid", "profile"},
		RequirePkce:            true,
		RequireConsent:         true,
		AccessTokenSeconds:     300,
		IdTokenSeconds:         300,
	}
	create, err := client.AdminCreateOIDCClient(ctx, withAdminSecret(&identitypb.AdminCreateOIDCClientRequest{
		ProjectId: cfg.DefaultProjectID, Type: identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: settings,
	}, handlerAdminSecret))
	require.NoError(t, err)
	created := create.Msg.GetClient()
	require.NotEmpty(t, create.Msg.GetClientSecret())
	require.NotEmpty(t, created.GetClientId())
	require.Equal(t, identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, created.GetType())
	require.EqualValues(t, 1, created.GetRevision())
	require.Positive(t, created.GetCreatedAtMs())
	require.Equal(t, created.GetCreatedAtMs(), created.GetUpdatedAtMs())
	require.Equal(t, created.GetCreatedAtMs(), created.GetSecretRotatedAtMs())
	require.True(t, proto.Equal(settings, created.GetSettings()))

	get, err := client.AdminGetOIDCClient(ctx, withAdminSecret(&identitypb.AdminGetOIDCClientRequest{
		ProjectId: cfg.DefaultProjectID, ClientId: created.GetClientId(),
	}, handlerAdminSecret))
	require.NoError(t, err)
	require.True(t, proto.Equal(created, get.Msg.GetClient()))

	list, err := client.AdminListOIDCClients(ctx, withAdminSecret(&identitypb.AdminListOIDCClientsRequest{
		ProjectId: cfg.DefaultProjectID, Limit: 1,
	}, handlerAdminSecret))
	require.NoError(t, err)
	require.Len(t, list.Msg.GetClients(), 1)
	require.True(t, proto.Equal(created, list.Msg.GetClients()[0]))

	settings.Name = "Example dashboard staging"
	settings.Disabled = true
	updateRequest := &identitypb.AdminUpdateOIDCClientRequest{
		ProjectId: cfg.DefaultProjectID, ClientId: created.GetClientId(), ExpectedRevision: created.GetRevision(), Settings: settings,
	}
	updated, err := client.AdminUpdateOIDCClient(ctx, withAdminSecret(updateRequest, handlerAdminSecret))
	require.NoError(t, err)
	require.EqualValues(t, 2, updated.Msg.GetClient().GetRevision())
	require.True(t, proto.Equal(settings, updated.Msg.GetClient().GetSettings()))
	_, err = client.AdminUpdateOIDCClient(ctx, withAdminSecret(updateRequest, handlerAdminSecret))
	requireCode(t, err, connect.CodeAborted)

	rotated, err := client.AdminRotateOIDCClientSecret(ctx, withAdminSecret(&identitypb.AdminRotateOIDCClientSecretRequest{
		ProjectId: cfg.DefaultProjectID, ClientId: created.GetClientId(), ExpectedRevision: updated.Msg.GetClient().GetRevision(),
	}, handlerAdminSecret))
	require.NoError(t, err)
	require.NotEmpty(t, rotated.Msg.GetClientSecret())
	require.NotEqual(t, create.Msg.GetClientSecret(), rotated.Msg.GetClientSecret())
	require.Equal(t, created.GetClientId(), rotated.Msg.GetClient().GetClientId())
	require.EqualValues(t, 3, rotated.Msg.GetClient().GetRevision())
	require.True(t, proto.Equal(settings, rotated.Msg.GetClient().GetSettings()))
}
