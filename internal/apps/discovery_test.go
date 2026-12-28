package apps

import (
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestIssuer(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	issuer, err := b.Issuer(b.ctx)
	require.NoError(t, err)
	assert.Equal(t, ownersOrigin+"/oidc", issuer)

	b.d.Origins = tokensOrigin{origin: "https://sign-in.acme.example"}
	issuer, err = b.Issuer(b.ctx)
	require.NoError(t, err)
	assert.Equal(t, "https://sign-in.acme.example/oidc", issuer, "each project has a name of its own")

	b.d.Origins = tokensOrigin{}
	issuer, err = b.Issuer(b.ctx)
	require.ErrorIs(t, err, errNoOrigin)
	assert.Empty(t, issuer)
	b.d.Origins = tokensOrigin{fault: errTokens}
	_, err = b.Issuer(b.ctx)
	require.ErrorIs(t, err, errTokens)
}

func TestDiscovery(t *testing.T) {
	t.Parallel()

	t.Run("a client library reads it, and every address is on the project's origin", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		read, err := client.Discover(b.ctx, ownersOrigin+IssuerPath, b.web())
		require.NoError(t, err)
		assert.Equal(t, ownersOrigin+"/oidc/authorize", read.AuthorizationEndpoint)
		assert.Equal(t, ownersOrigin+"/oidc/token", read.TokenEndpoint)
		assert.Equal(t, ownersOrigin+"/oidc/userinfo", read.UserinfoEndpoint)
		assert.Equal(t, ownersOrigin+"/oidc/end-session", read.EndSessionEndpoint)
		assert.Equal(t, ownersOrigin+"/.well-known/jwks.json", read.JwksURI)
		assert.True(t, read.BackChannelLogoutSupported)
		assert.True(t, read.BackChannelLogoutSessionSupported)
		assert.Empty(t, read.RegistrationEndpoint, "no app registers itself")

		b.d.Origins = tokensOrigin{origin: "https://sign-in.acme.example"}
		says, err := b.Discovery(b.ctx)
		require.NoError(t, err)
		for name, value := range says {
			if address, isText := value.(string); isText {
				assert.True(t, strings.HasPrefix(address, "https://sign-in.acme.example/"), name)
			}
		}
	})

	t.Run("an app that asks for all it names gets all of it", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		says, err := b.Discovery(b.ctx)
		require.NoError(t, err)
		acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
		b.hasName(t, alice, identity.KindUsername, "alice.example")
		picture := "https://pictures.example.com/alice"
		changed, err := store.NewUsers(b.db).Change(b.ctx, alice.id, store.UserChange{AvatarURL: &picture}, b.now())
		require.NoError(t, err)
		require.True(t, changed)
		b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		scopes := says["scopes_supported"].([]string)
		app, _ := b.ofCompany(t, acme, ownersUntold, func(r *Registration) { r.Scopes = scopes })
		assert.ElementsMatch(t, scopes, app.Client.Scopes, "each scope is one an app may be given")

		first := b.redeems(t, b.codeFor(t, app, alice))
		claims := b.checksOut(t, app, first, tokensNonce)
		assert.Equal(t, says["id_token_signing_alg_values_supported"], []string{string(claims.SignatureAlg)})
		told := make([]string, 0, len(claims.Claims))
		for name := range claims.Claims {
			told = append(told, name)
		}
		// The purpose is a word between this service and itself, which no app asks for.
		told = slices.DeleteFunc(told, func(name string) bool { return name == "purpose" })
		assert.ElementsMatch(t, says["claims_supported"], told)
		_, err = b.RenewTokens(b.ctx, &app, first.RenewalToken, "")
		require.NoError(t, err)
		assert.Equal(t, []string{string(oidc.GrantTypeCode), string(oidc.GrantTypeRefreshToken)}, says["grant_types_supported"])
	})

	t.Run("each word of a request that it names is one that is taken, and no other is", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		says, err := b.Discovery(b.ctx)
		require.NoError(t, err)
		app, _ := b.own(t)
		for named, set := range map[string]func(req *AuthorizeRequest, value string){
			"response_types_supported":         func(req *AuthorizeRequest, value string) { req.ResponseType = value },
			"response_modes_supported":         func(req *AuthorizeRequest, value string) { req.ResponseMode = value },
			"code_challenge_methods_supported": func(req *AuthorizeRequest, value string) { req.CodeChallengeMethod = value },
			"prompt_values_supported":          func(req *AuthorizeRequest, value string) { req.Prompt = value },
		} {
			asked := func(value string) *ProtocolError {
				req := AuthorizeRequest{
					ResponseType: "code", Scope: ScopeOpenID, CodeChallenge: tokensChallenge, CodeChallengeMethod: "S256",
				}
				set(&req, value)
				_, refused := parseAuthorize(app.Client, req)
				return refused
			}
			for _, value := range says[named].([]string) {
				refused := asked(value)
				if value == promptNone { // It is understood, and the answer to it is always that somebody has to be asked.
					require.NotNil(t, refused)
					assert.Equal(t, "login_required", refused.Code)
					continue
				}
				assert.Nil(t, refused, "%s: %s", named, value)
			}
			assert.NotNil(t, asked("another"), named)
		}
		_, refused := parseAuthorize(app.Client, AuthorizeRequest{ResponseType: "code", Scope: ScopeOpenID, RequestObject: true})
		require.NotNil(t, refused)
		assert.Equal(t, false, says["request_parameter_supported"])
		assert.Equal(t, false, says["request_uri_parameter_supported"])
	})

	t.Run("a project whose provider is off says nothing of one", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		b.settings.provider.On = false
		says, err := b.Discovery(b.ctx)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
		assert.Nil(t, says)
	})

	t.Run("a project without an origin says nothing at all", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		b.d.Origins = tokensOrigin{}
		says, err := b.Discovery(b.ctx)
		require.ErrorIs(t, err, errNoOrigin)
		assert.Nil(t, says)
	})
}
