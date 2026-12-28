//go:build smoke

package smoke

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

// TestAFreshServerIsRunByItsFirstAdmin goes the way of the page on platform admins at the quick start's server, which
// nobody has set up: whoever has the admin secret and the server's log gets as far as changing a project.
func TestAFreshServerIsRunByItsFirstAdmin(t *testing.T) {
	settings := quickstartSettings(t, repoRoot(t))
	baseURL, out, stop := quickstartStart(t, settings)
	name(t, firstAdmin(t, baseURL, settings["GATEWAY_ADMIN_API_SECRET"], out), "default", "Acme")
	stop()
}

// staffKeyLine is the line that says how to reach the staff project before it has an address.
var staffKeyLine = regexp.MustCompile(`staff_project_ensured.*"publishable_key": *"([^"]+)"`)

// firstAdmin makes the first platform admin of a server and signs them in with two steps, as a change asks for. It
// uses nothing but the admin secret and what the server has logged. The client it returns sends the admin's calls.
func firstAdmin(t *testing.T, baseURL, secret string, out *captureBuf) identityv1connect.IdentityServiceClient {
	t.Helper()
	const address = "admin@acme.example"
	ctx := t.Context()
	line := staffKeyLine.FindStringSubmatch(out.String())
	require.NotNil(t, line, "the server did not log the key of its staff project")
	toStaff := map[string]string{"X-Project-Key": line[1]}

	made, err := calling(baseURL, map[string]string{"X-Admin-Secret": secret}).CreateFirstPlatformAdmin(ctx,
		connect.NewRequest(&identitypb.CreateFirstPlatformAdminRequest{Email: address}))
	require.NoError(t, err)

	login := &identitypb.PasswordLoginRequest{Email: address, Password: made.Msg.GetGeneratedPassword()}
	first, err := calling(baseURL, toStaff).PasswordLogin(ctx, connect.NewRequest(login))
	require.NoError(t, err)
	begun := calling(baseURL, toStaff, map[string]string{"Authorization": "Bearer " + first.Msg.GetAccessToken()})
	app, err := begun.BeginTotpSetup(ctx, connect.NewRequest(&identitypb.BeginTotpSetupRequest{}))
	require.NoError(t, err, "the first admin cannot add an authenticator app")
	now := time.Now()
	code, err := totp.GenerateCode(app.Msg.GetSecret(), now)
	require.NoError(t, err)
	_, err = begun.VerifyTotpSetup(ctx, connect.NewRequest(&identitypb.VerifyTotpSetupRequest{Code: code}))
	require.NoError(t, err)

	again, err := calling(baseURL, toStaff).PasswordLogin(ctx, connect.NewRequest(login))
	require.NoError(t, err)
	// A code works once, so this is the one after it.
	code, err = totp.GenerateCode(app.Msg.GetSecret(), now.Add(30*time.Second))
	require.NoError(t, err)
	both, err := calling(baseURL, toStaff).VerifyTotp(ctx, connect.NewRequest(&identitypb.VerifyTotpRequest{
		LoginChallengeId: again.Msg.GetLoginChallengeId(), Code: code,
	}))
	require.NoError(t, err)
	return calling(baseURL, toStaff, map[string]string{"Authorization": "Bearer " + both.Msg.GetAccessToken()})
}

// name gives a project the name its people see. Without one it sends no mail and shows none to an authenticator app.
func name(t *testing.T, admin identityv1connect.IdentityServiceClient, projectID, name string) {
	t.Helper()
	now, err := admin.GetProjectConfig(t.Context(), connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: projectID}))
	require.NoError(t, err)
	config := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(now.Msg.GetConfigJson()), &config))
	config["look"] = map[string]any{"name": name}
	changed, err := json.Marshal(config)
	require.NoError(t, err)
	version := now.Msg.GetVersion()
	_, err = admin.UpsertProjectConfig(t.Context(), connect.NewRequest(&identitypb.UpsertProjectConfigRequest{
		ProjectId: projectID, ConfigJson: string(changed), ExpectedVersion: &version,
	}))
	require.NoError(t, err)
}

// calling is a client that sends these headers with every call.
func calling(baseURL string, headers ...map[string]string) identityv1connect.IdentityServiceClient {
	return identityv1connect.NewIdentityServiceClient(&http.Client{Timeout: 10 * time.Second}, baseURL,
		connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				for _, some := range headers {
					for name, value := range some {
						req.Header().Set(name, value)
					}
				}
				return next(ctx, req)
			}
		})))
}
