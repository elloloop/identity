package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

const (
	oidcTestIssuer = "https://auth.example.test"
	// oidcTestProviderIssuer is the provider's issuer for the default project:
	// the access tokens' issuer and the path /oidc.
	oidcTestProviderIssuer = oidcTestIssuer + service.OIDCIssuerPath
	oidcTestRedirect       = "https://dashboards.example.test/login/generic_oauth"
	oidcTestLogout         = "https://dashboards.example.test/login"
	oidcTestPassword       = "Offline-test-Password123!"
)

type oidcFixture struct {
	cfg    *config.Config
	server *httptest.Server
	client identityconnect.IdentityServiceClient
	repo   service.Repository
	signer *jwttest.Signer
	userID string
	token  string
	// confidential is a confidential client and its secret; public a public
	// client; plain a confidential client that does not require PKCE.
	confidential, public, plain *service.OIDCClient
	secret, plainSecret         string
}

// oidcStoredProjects is the control plane's record of each project's
// stored oidc_provider section, as ResolveByID reads it.
type oidcStoredProjects map[string]service.ProjectOIDCProviderConfig

func (p oidcStoredProjects) ResolveByID(_ context.Context, id string) (*service.ResolvedProject, error) {
	stored, ok := p[id]
	if !ok {
		return nil, nil
	}
	return &service.ResolvedProject{ID: id, StorageScopeID: id, OIDCProvider: stored}, nil
}

func newOIDCFixture(t *testing.T, tune ...func(*config.Config)) *oidcFixture {
	t.Helper()
	ctx := context.Background()
	cfg := newTestConfig()
	cfg.DefaultProjectID = config.DefaultProjectIDFallback
	cfg.JWTIssuer = oidcTestIssuer
	cfg.RevocationMode = config.RevocationModeSession
	cfg.SessionCacheTTLSeconds = 60
	cfg.OIDCProviderEnabled = true
	cfg.JWTAudience = "https://api.example.test"
	cfg.JWTRequireAudience = true
	for _, f := range tune {
		f(cfg)
	}
	repo := memory.New()
	signer := jwttest.NewSigner(t, "oidc-test-key")
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Identity test", Origin: "http://localhost:9002"})
	require.NoError(t, err)
	projects := oidcStoredProjects{cfg.DefaultProjectID: {Enabled: true}}
	built, err := New(Deps{Config: cfg, Logger: zap.NewNop(), Signer: signer, Repo: repo, DB: repo, ProjectScopes: projects, Passkeys: pk, TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH")})
	require.NoError(t, err)
	server := httptest.NewServer(built.Handler)
	t.Cleanup(server.Close)
	client := identityconnect.NewIdentityServiceClient(server.Client(), server.URL)
	signed, err := client.PasswordSignup(ctx, connect.NewRequest(&identitypb.PasswordSignupRequest{Email: "alice@example.com", Password: oidcTestPassword}))
	require.NoError(t, err)

	f := &oidcFixture{cfg: cfg, server: server, client: client, repo: repo.WithProject(cfg.DefaultProjectID), signer: signer, userID: signed.Msg.User.Id, token: signed.Msg.AccessToken}
	f.confidential, f.secret = f.createClient(t, "oidc_confidential", service.OIDCClientConfidential, true)
	f.public, _ = f.createClient(t, "oidc_public", service.OIDCClientPublic, true)
	f.plain, f.plainSecret = f.createClient(t, "oidc_plain", service.OIDCClientConfidential, false)
	return f
}

// createClient registers a client in the store, as the operator's call
// would, and returns it with its secret.
func (f *oidcFixture) createClient(t *testing.T, id, clientType string, pkce bool) (*service.OIDCClient, string) {
	t.Helper()
	client := &service.OIDCClient{ID: id, Type: clientType, Revision: 1, CreatedAtMs: 1, UpdatedAtMs: 1}
	settings := oidcTestSettings(pkce)
	client.Name, client.RedirectURIs, client.PostLogoutRedirectURIs, client.Scopes = settings.Name, settings.RedirectURIs, settings.PostLogoutRedirectURIs, settings.Scopes
	client.RequirePKCE, client.RequireConsent = settings.RequirePKCE, settings.RequireConsent
	client.AccessTokenSeconds, client.IDTokenSeconds = service.DefaultOIDCAccessTokenSeconds, service.DefaultOIDCIDTokenSeconds
	secret := ""
	if clientType == service.OIDCClientConfidential {
		secret = "oidcs_" + id + "_test_secret"
		sum := sha256.Sum256([]byte(secret))
		client.SecretHash = hex.EncodeToString(sum[:])
	}
	require.NoError(t, f.repo.(service.OIDCProviderRepository).CreateOIDCClient(context.Background(), client))
	return client, secret
}

// updateClient changes a client in the store, as an update call would.
func (f *oidcFixture) updateClient(t *testing.T, client *service.OIDCClient, change func(*service.OIDCClient)) *service.OIDCClient {
	t.Helper()
	next := client.Clone()
	change(next)
	next.Revision, next.UpdatedAtMs = client.Revision+1, client.UpdatedAtMs+1
	require.NoError(t, f.repo.(service.OIDCProviderRepository).UpdateOIDCClient(context.Background(), next, client.Revision))
	return next
}

func oidcTestSettings(pkce bool) service.OIDCClientSettings {
	return service.OIDCClientSettings{
		Name: "Acme dashboards", RedirectURIs: []string{oidcTestRedirect}, PostLogoutRedirectURIs: []string{oidcTestLogout},
		Scopes: []string{"openid", "profile", "email", "groups", "roles"}, RequirePKCE: pkce, RequireConsent: true,
	}
}

func oidcVerifier() (string, string) {
	verifier := strings.Repeat("v", 64)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func (f *oidcFixture) noRedirect() *http.Client {
	c := *f.server.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// httpResult is what a helper read of a response; its caller closes it.
type httpResult struct {
	StatusCode int
	Header     http.Header
	Body       string
}

func readResult(t *testing.T, resp *http.Response) httpResult {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return httpResult{StatusCode: resp.StatusCode, Header: resp.Header, Body: string(body)}
}

// authorize sends an authorization request and returns the response.
func (f *oidcFixture) authorize(t *testing.T, params url.Values) httpResult {
	t.Helper()
	resp, err := f.noRedirect().Get(f.server.URL + service.OIDCAuthorizePath + "?" + params.Encode())
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	return readResult(t, resp)
}

func (f *oidcFixture) request(client *service.OIDCClient, challenge string) url.Values {
	params := url.Values{
		"response_type": {"code"}, "client_id": {client.ID}, "redirect_uri": {oidcTestRedirect},
		"scope": {"openid profile email groups roles"}, "state": {"rp-state"}, "nonce": {"rp-nonce"},
	}
	if challenge != "" {
		params.Set("code_challenge", challenge)
		params.Set("code_challenge_method", "S256")
	}
	return params
}

// start sends a valid request and returns the pending request id.
func (f *oidcFixture) start(t *testing.T, params url.Values) string {
	t.Helper()
	resp := f.authorize(t, params)
	require.Equal(t, http.StatusFound, resp.StatusCode, resp.Body)
	location, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, oidcTestIssuer+service.OIDCSignInPagePath, location.Scheme+"://"+location.Host+location.Path)
	return location.Query().Get("request_id")
}

func (f *oidcFixture) view(t *testing.T, token, id string) (*identitypb.GetOIDCAuthorizationResponse, error) {
	t.Helper()
	req := connect.NewRequest(&identitypb.GetOIDCAuthorizationRequest{RequestId: id})
	req.Header().Set("Authorization", "Bearer "+token)
	resp, err := f.client.GetOIDCAuthorization(context.Background(), req)
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (f *oidcFixture) decide(t *testing.T, token, id string, revision int64, approve bool) (*url.URL, error) {
	t.Helper()
	req := connect.NewRequest(&identitypb.DecideOIDCAuthorizationRequest{RequestId: id, ExpectedRevision: revision, Approve: approve})
	req.Header().Set("Authorization", "Bearer "+token)
	resp, err := f.client.DecideOIDCAuthorization(context.Background(), req)
	if err != nil {
		return nil, err
	}
	return url.Parse(resp.Msg.RedirectUri)
}

// signInFor signs the fixture's human in again, as the hosted page has them
// do for every request (a request takes only a sign-in made at or after
// it), and keeps the new session's access token as f.token.
func (f *oidcFixture) signInFor(t *testing.T) {
	t.Helper()
	f.token, _ = f.signInWithRefresh(t)
}

// code runs a request through approval and returns the code.
func (f *oidcFixture) code(t *testing.T, params url.Values) string {
	t.Helper()
	id := f.start(t, params)
	f.signInFor(t)
	view, err := f.view(t, f.token, id)
	require.NoError(t, err)
	callback, err := f.decide(t, f.token, id, view.Revision, true)
	require.NoError(t, err)
	require.Equal(t, "rp-state", callback.Query().Get("state"))
	require.Equal(t, oidcTestProviderIssuer, callback.Query().Get("iss"), "RFC 9207: every response names its issuer")
	return callback.Query().Get("code")
}

type tokenCall struct {
	clientID, secret string
	basic            bool
	form             url.Values
}

func (f *oidcFixture) exchange(t *testing.T, call tokenCall) (httpResult, map[string]any) {
	t.Helper()
	form := url.Values{}
	for k, v := range call.form {
		form[k] = v
	}
	if !call.basic {
		form.Set("client_id", call.clientID)
		if call.secret != "" {
			form.Set("client_secret", call.secret)
		}
	}
	req, err := http.NewRequest(http.MethodPost, f.server.URL+service.OIDCTokenPath, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if call.basic {
		req.SetBasicAuth(url.QueryEscape(call.clientID), url.QueryEscape(call.secret))
	}
	resp, err := f.server.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	result := readResult(t, resp)
	var data map[string]any
	require.NoError(t, json.Unmarshal([]byte(result.Body), &data))
	return result, data
}

func codeForm(code, verifier string) url.Values {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {oidcTestRedirect}}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	return form
}

func (f *oidcFixture) userinfo(t *testing.T, accessToken string) (httpResult, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.server.URL+service.OIDCUserInfoPath, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := f.server.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	result := readResult(t, resp)
	var data map[string]any
	_ = json.Unmarshal([]byte(result.Body), &data)
	return result, data
}

// signInWithRefresh signs the fixture's human in again and returns the new
// session's access and refresh tokens.
func (f *oidcFixture) signInWithRefresh(t *testing.T) (string, string) {
	t.Helper()
	signed, err := f.client.PasswordLogin(context.Background(), connect.NewRequest(&identitypb.PasswordLoginRequest{Email: "alice@example.com", Password: oidcTestPassword}))
	require.NoError(t, err)
	return signed.Msg.AccessToken, signed.Msg.RefreshToken
}

// tokens runs the whole flow for the confidential client.
func (f *oidcFixture) tokens(t *testing.T) map[string]any {
	t.Helper()
	verifier, challenge := oidcVerifier()
	code := f.code(t, f.request(f.confidential, challenge))
	resp, tokens := f.exchange(t, tokenCall{clientID: f.confidential.ID, secret: f.secret, basic: true, form: codeForm(code, verifier)})
	require.Equal(t, http.StatusOK, resp.StatusCode, tokens)
	return tokens
}

func TestOIDCProvider_FullFlowIssuesVerifiableTokens(t *testing.T) {
	f := newOIDCFixture(t)
	tokens := f.tokens(t)
	require.Equal(t, "Bearer", tokens["token_type"])
	require.Equal(t, "openid profile email groups roles", tokens["scope"])
	require.NotContains(t, tokens, "refresh_token")
	access, _ := tokens["access_token"].(string)
	idToken, _ := tokens["id_token"].(string)
	require.True(t, strings.HasPrefix(access, "oidca_"))

	_, err := jwtpkg.VerifyAccessToken(idToken, f.signer, "", "", false)
	require.Error(t, err, "an ID token never authenticates a request to the service")
	_, err = jwtpkg.VerifyAccessToken(access, f.signer, "", "", false)
	require.Error(t, err)

	claims := decodeJWTClaims(t, idToken)
	require.Equal(t, oidcTestProviderIssuer, claims["iss"])
	require.Equal(t, []any{f.confidential.ID}, claims["aud"], "one audience, serialized as a list")
	require.Equal(t, f.confidential.ID, claims["azp"])
	require.Equal(t, f.userID, claims["sub"])
	require.Equal(t, "rp-nonce", claims["nonce"])
	require.Equal(t, jwtpkg.AccessTokenHash(access), claims["at_hash"])
	require.NotEmpty(t, claims["sid"])
	require.NotZero(t, claims["auth_time"])
	require.InDelta(t, float64(service.DefaultOIDCIDTokenSeconds), claims["exp"].(float64)-claims["iat"].(float64), 1)
	require.Equal(t, "alice@example.com", claims["email"])
	require.Equal(t, []any{}, claims["groups"])
	require.Equal(t, []any{}, claims["tenants"])
	require.NotEmpty(t, claims["role"])

	resp, info := f.userinfo(t, access)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, f.userID, info["sub"])
	require.Equal(t, "alice@example.com", info["email"])
	require.Equal(t, true, info["email_verified"] == false || info["email_verified"] == true)
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
}

func decodeJWTClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(raw, &claims))
	return claims
}

func TestOIDCProvider_ClaimsFollowGrantedScopes(t *testing.T) {
	f := newOIDCFixture(t)
	verifier, challenge := oidcVerifier()
	params := f.request(f.confidential, challenge)
	params.Set("scope", "openid email offline_access")
	code := f.code(t, params)
	resp, tokens := f.exchange(t, tokenCall{clientID: f.confidential.ID, secret: f.secret, basic: true, form: codeForm(code, verifier)})
	require.Equal(t, http.StatusOK, resp.StatusCode, tokens)
	require.Equal(t, "openid email", tokens["scope"], "offline_access is ignored")
	require.NotContains(t, tokens, "refresh_token")
	_, info := f.userinfo(t, tokens["access_token"].(string))
	require.Equal(t, "alice@example.com", info["email"])
	for _, claim := range []string{"name", "preferred_username", "groups", "role", "tenants"} {
		require.NotContains(t, info, claim, "a scope not granted releases nothing")
	}
}

// The issuer has the path /oidc, so its discovery document is at
// /oidc/.well-known/openid-configuration (OIDC Discovery §4). The root path
// serves none: it would describe an issuer the provider does not have.
func TestOIDCProvider_DiscoveryIsServedUnderTheIssuersPath(t *testing.T) {
	f := newOIDCFixture(t)
	resp, err := f.server.Client().Get(f.server.URL + "/oidc/.well-known/openid-configuration")
	require.NoError(t, err)
	result := readResult(t, resp)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, result.StatusCode)
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(result.Body), &doc))
	require.Equal(t, oidcTestIssuer+"/oidc", doc["issuer"])
	require.Equal(t, oidcTestIssuer+"/oidc/authorize", doc["authorization_endpoint"])
	require.Equal(t, oidcTestIssuer+"/.well-known/jwks.json", doc["jwks_uri"])

	root, err := f.server.Client().Get(f.server.URL + "/.well-known/openid-configuration")
	require.NoError(t, err)
	_ = root.Body.Close()
	require.NotEqual(t, http.StatusOK, root.StatusCode, "no document at the root")
}

// A downstream service that checks only the issuer of the service's access
// tokens, and not their audience, still refuses an ID token: the provider's
// issuer is never the access tokens'.
func TestOIDCProvider_AVerifierPinningOnlyTheIssuerRefusesAnIDToken(t *testing.T) {
	f := newOIDCFixture(t)
	idToken := f.tokens(t)["id_token"].(string)
	verifier := newDownstreamVerifier(t, f, f.token)
	verifier.audience = nil
	require.NoError(t, verifier.accepts(f.token), "the control")
	require.Error(t, verifier.accepts(idToken))
	require.Equal(t, oidcTestIssuer+"/oidc", decodeJWTClaims(t, idToken)["iss"])
}

func TestOIDCProvider_DiscoveryNamesTheConfiguredIssuerWhateverTheHost(t *testing.T) {
	f := newOIDCFixture(t)
	req, err := http.NewRequest(http.MethodGet, f.server.URL+service.OIDCDiscoveryPath, nil)
	require.NoError(t, err)
	req.Host = "attacker.example.test"
	resp, err := f.server.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var doc map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&doc))
	require.Equal(t, oidcTestProviderIssuer, doc["issuer"])
	require.Equal(t, oidcTestIssuer+"/.well-known/jwks.json", doc["jwks_uri"])
	require.Equal(t, oidcTestIssuer+"/oidc/end-session", doc["end_session_endpoint"])
	require.Equal(t, []any{"authorization_code"}, doc["grant_types_supported"])
	require.Equal(t, []any{"S256"}, doc["code_challenge_methods_supported"])
	require.Equal(t, true, doc["authorization_response_iss_parameter_supported"])
	require.NotContains(t, doc["scopes_supported"], "offline_access")
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
}

func TestOIDCProvider_OffServesNothing(t *testing.T) {
	cfg := newTestConfig()
	cfg.DefaultProjectID = config.DefaultProjectIDFallback
	repo := memory.New()
	built, err := New(Deps{Config: cfg, Logger: zap.NewNop(), Signer: jwttest.NewSigner(t, "k"), Repo: repo, DB: repo, TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH")})
	require.NoError(t, err)
	server := httptest.NewServer(built.Handler)
	t.Cleanup(server.Close)
	for _, path := range []string{service.OIDCDiscoveryPath, service.OIDCAuthorizePath, service.OIDCUserInfoPath, service.OIDCEndSessionPath, service.OIDCSignInPagePath + "?request_id=x"} {
		resp, err := server.Client().Get(server.URL + path)
		require.NoError(t, err)
		_ = resp.Body.Close()
		if path == service.OIDCSignInPagePath+"?request_id=x" {
			body, _ := io.ReadAll(resp.Body)
			require.NotContains(t, string(body), "oidc-config", "the sign-in page is not served")
			continue
		}
		require.Equal(t, http.StatusNotFound, resp.StatusCode, path)
	}
	client := identityconnect.NewIdentityServiceClient(server.Client(), server.URL)
	_, err = client.GetOIDCAuthorization(context.Background(), connect.NewRequest(&identitypb.GetOIDCAuthorizationRequest{RequestId: "x"}))
	require.Error(t, err)
}

func TestOIDCProvider_RedirectURIIsMatchedExactlyAndNeverReflectedUnregistered(t *testing.T) {
	f := newOIDCFixture(t)
	_, challenge := oidcVerifier()
	for _, redirect := range []string{
		"https://attacker.example.test/cb",
		oidcTestRedirect + "/extra",
		oidcTestRedirect + "?next=/",
		oidcTestRedirect + "#frag",
		strings.ToUpper(oidcTestRedirect),
		"",
	} {
		params := f.request(f.confidential, challenge)
		params.Set("redirect_uri", redirect)
		params.Set("response_type", "token")
		resp := f.authorize(t, params)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, redirect)
		require.Empty(t, resp.Header.Get("Location"), "no error is redirected to an unregistered URI")
	}
	params := f.request(f.confidential, challenge)
	params.Set("client_id", "oidc_unknown")
	resp := f.authorize(t, params)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Empty(t, resp.Header.Get("Location"))
}

// An oversized state is refused with a page, not a redirect, and the page
// does not carry it back either.
func TestOIDCProvider_AnOversizedStateIsRefusedWithoutEchoingIt(t *testing.T) {
	f := newOIDCFixture(t)
	_, challenge := oidcVerifier()
	state := "rp-" + strings.Repeat("x", 1100)
	params := f.request(f.confidential, challenge)
	params.Set("state", state)
	resp := f.authorize(t, params)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Empty(t, resp.Header.Get("Location"))
	require.NotContains(t, resp.Body, strings.Repeat("x", 64))
}

func TestOIDCProvider_RefusalsAfterTheRedirectIsKnownCarryStateAndIssuer(t *testing.T) {
	f := newOIDCFixture(t)
	_, challenge := oidcVerifier()
	cases := map[string]func(url.Values){
		"unsupported_response_type": func(p url.Values) { p.Set("response_type", "token") },
		"invalid_scope":             func(p url.Values) { p.Set("scope", "profile") },
		"login_required":            func(p url.Values) { p.Set("prompt", "none") },
		"request_not_supported":     func(p url.Values) { p.Set("request", "eyJ") },
		"invalid_request":           func(p url.Values) { p.Set("code_challenge_method", "plain") },
	}
	for want, mutate := range cases {
		t.Run(want, func(t *testing.T) {
			params := f.request(f.confidential, challenge)
			mutate(params)
			resp := f.authorize(t, params)
			require.Equal(t, http.StatusFound, resp.StatusCode)
			location, err := url.Parse(resp.Header.Get("Location"))
			require.NoError(t, err)
			require.Equal(t, oidcTestRedirect, location.Scheme+"://"+location.Host+location.Path)
			require.Equal(t, want, location.Query().Get("error"))
			require.Equal(t, "rp-state", location.Query().Get("state"))
			require.Equal(t, oidcTestProviderIssuer, location.Query().Get("iss"))
			require.Empty(t, location.Query().Get("code"))
		})
	}
	params := f.request(f.confidential, challenge)
	params.Set("scope", "openid <script>alert(1)</script>")
	location, err := url.Parse(f.authorize(t, params).Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "invalid_scope", location.Query().Get("error"))
	require.Equal(t, "a requested scope is not registered for the client", location.Query().Get("error_description"),
		"a refusal never echoes what the request asked for")
}

func TestOIDCProvider_PKCERequiredForPublicClientsAndNoDowngrade(t *testing.T) {
	f := newOIDCFixture(t)
	resp := f.authorize(t, f.request(f.public, ""))
	location, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "invalid_request", location.Query().Get("error"), "a public client must send an S256 challenge")

	verifier, challenge := oidcVerifier()
	code := f.code(t, f.request(f.public, challenge))
	wrong, body := f.exchange(t, tokenCall{clientID: f.public.ID, form: codeForm(code, strings.Repeat("w", 64))})
	require.Equal(t, http.StatusBadRequest, wrong.StatusCode)
	require.Equal(t, "invalid_grant", body["error"])
	missing, body := f.exchange(t, tokenCall{clientID: f.public.ID, form: codeForm(code, "")})
	require.Equal(t, http.StatusBadRequest, missing.StatusCode)
	require.Equal(t, "invalid_grant", body["error"])
	ok, tokens := f.exchange(t, tokenCall{clientID: f.public.ID, form: codeForm(code, verifier)})
	require.Equal(t, http.StatusOK, ok.StatusCode, "a wrong proof leaves the code unspent: %v", tokens)

	plainCode := f.code(t, f.request(f.plain, ""))
	downgrade, body := f.exchange(t, tokenCall{clientID: f.plain.ID, secret: f.plainSecret, basic: true, form: codeForm(plainCode, verifier)})
	require.Equal(t, http.StatusBadRequest, downgrade.StatusCode, "a verifier for a request that sent no challenge is refused")
	require.Equal(t, "invalid_grant", body["error"])
}

func TestOIDCProvider_CodeIsSingleUseAndReuseRevokesItsToken(t *testing.T) {
	f := newOIDCFixture(t)
	verifier, challenge := oidcVerifier()
	code := f.code(t, f.request(f.confidential, challenge))
	first, tokens := f.exchange(t, tokenCall{clientID: f.confidential.ID, secret: f.secret, basic: true, form: codeForm(code, verifier)})
	require.Equal(t, http.StatusOK, first.StatusCode)
	access := tokens["access_token"].(string)
	resp, _ := f.userinfo(t, access)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	again, body := f.exchange(t, tokenCall{clientID: f.confidential.ID, secret: f.secret, basic: true, form: codeForm(code, verifier)})
	require.Equal(t, http.StatusBadRequest, again.StatusCode)
	require.Equal(t, "invalid_grant", body["error"])
	resp, _ = f.userinfo(t, access)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "RFC 6749 §4.1.2: a reused code revokes what it issued")
	require.Contains(t, resp.Header.Get("WWW-Authenticate"), `error="invalid_token"`)
}

func TestOIDCProvider_CodeIsBoundToClientAndRedirect(t *testing.T) {
	f := newOIDCFixture(t)
	verifier, challenge := oidcVerifier()
	code := f.code(t, f.request(f.confidential, challenge))
	other, body := f.exchange(t, tokenCall{clientID: f.plain.ID, secret: f.plainSecret, basic: true, form: codeForm(code, verifier)})
	require.Equal(t, http.StatusBadRequest, other.StatusCode)
	require.Equal(t, "invalid_grant", body["error"])
	form := codeForm(code, verifier)
	form.Set("redirect_uri", oidcTestLogout)
	moved, body := f.exchange(t, tokenCall{clientID: f.confidential.ID, secret: f.secret, basic: true, form: form})
	require.Equal(t, http.StatusBadRequest, moved.StatusCode)
	require.Equal(t, "invalid_grant", body["error"])
	ok, _ := f.exchange(t, tokenCall{clientID: f.confidential.ID, secret: f.secret, basic: true, form: codeForm(code, verifier)})
	require.Equal(t, http.StatusOK, ok.StatusCode, "a mismatched attempt does not spend the code")
}

func TestOIDCProvider_ClientAuthentication(t *testing.T) {
	f := newOIDCFixture(t)
	verifier, challenge := oidcVerifier()
	code := f.code(t, f.request(f.confidential, challenge))
	for name, call := range map[string]tokenCall{
		"wrong secret":            {clientID: f.confidential.ID, secret: "oidcs_wrong", basic: true},
		"no secret":               {clientID: f.confidential.ID, basic: false},
		"unknown client":          {clientID: "oidc_unknown", secret: f.secret, basic: true},
		"public client secret":    {clientID: f.public.ID, secret: "anything", basic: false},
		"other client's secret":   {clientID: f.confidential.ID, secret: f.plainSecret, basic: true},
		"secret of wrong client ": {clientID: f.plain.ID, secret: f.secret, basic: false},
	} {
		call.form = codeForm(code, verifier)
		resp, body := f.exchange(t, call)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, name)
		require.Equal(t, "invalid_client", body["error"], name)
		require.Empty(t, body["error_description"], "%s: no detail tells an unknown client from a wrong secret", name)
		require.Equal(t, `Basic realm="oidc"`, resp.Header.Get("WWW-Authenticate"), name)
	}
	both, body := f.exchange(t, tokenCall{clientID: f.confidential.ID, secret: f.secret, basic: true, form: func() url.Values {
		form := codeForm(code, verifier)
		form.Set("client_id", f.confidential.ID)
		form.Set("client_secret", f.secret)
		return form
	}()})
	require.Equal(t, http.StatusBadRequest, both.StatusCode, "two authentication methods at once are refused")
	require.Equal(t, "invalid_request", body["error"])
	post, tokens := f.exchange(t, tokenCall{clientID: f.confidential.ID, secret: f.secret, basic: false, form: codeForm(code, verifier)})
	require.Equal(t, http.StatusOK, post.StatusCode, "client_secret_post works: %v", tokens)
}

func TestOIDCProvider_RefreshGrantIsNotOffered(t *testing.T) {
	f := newOIDCFixture(t)
	resp, body := f.exchange(t, tokenCall{clientID: f.confidential.ID, secret: f.secret, basic: true, form: url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, "unsupported_grant_type", body["error"])
}

// No error the token endpoint gives repeats text from the request: not an
// unsupported grant type, nor an assertion type the provider does not take.
func TestOIDCProvider_TokenErrorsCarryNoRequestText(t *testing.T) {
	f := newOIDCFixture(t)
	const injected = `"><svg/onload=alert(1)>Call-+1-555-0100`
	for name, form := range map[string]url.Values{
		"grant type":     {"grant_type": {injected}},
		"assertion type": {"grant_type": {"authorization_code"}, "code": {"x"}, "redirect_uri": {oidcTestRedirect}, "client_assertion_type": {injected}, "client_assertion": {"x"}},
		"no grant type":  {"code": {"x"}},
	} {
		resp, body := f.exchange(t, tokenCall{clientID: f.confidential.ID, secret: f.secret, basic: true, form: form})
		require.GreaterOrEqual(t, resp.StatusCode, http.StatusBadRequest, name)
		require.NotContains(t, resp.Body, "svg", name)
		require.NotContains(t, resp.Body, "555", name)
		require.NotEmpty(t, body["error"], name)
	}
}

func TestOIDCProvider_ConsentIsPerClientRevisionAndPromptConsentAsksAgain(t *testing.T) {
	f := newOIDCFixture(t)
	_, challenge := oidcVerifier()
	id := f.start(t, f.request(f.confidential, challenge))
	f.signInFor(t)
	view, err := f.view(t, f.token, id)
	require.NoError(t, err)
	require.True(t, view.ConsentRequired)
	require.Equal(t, "Acme dashboards", view.ClientName)
	_, err = f.decide(t, f.token, id, view.Revision, true)
	require.NoError(t, err)

	id = f.start(t, f.request(f.confidential, challenge))
	f.signInFor(t)
	view, err = f.view(t, f.token, id)
	require.NoError(t, err)
	require.False(t, view.ConsentRequired, "consent given for these scopes covers the next request")

	params := f.request(f.confidential, challenge)
	params.Set("prompt", "consent")
	id = f.start(t, params)
	f.signInFor(t)
	view, err = f.view(t, f.token, id)
	require.NoError(t, err)
	require.True(t, view.ConsentRequired)

	f.confidential = f.updateClient(t, f.confidential, func(c *service.OIDCClient) { c.Name = "Acme dashboards (renamed)" })
	id = f.start(t, f.request(f.confidential, challenge))
	f.signInFor(t)
	view, err = f.view(t, f.token, id)
	require.NoError(t, err)
	require.True(t, view.ConsentRequired, "a client change asks again")
}

func TestOIDCProvider_DenyReturnsAccessDenied(t *testing.T) {
	f := newOIDCFixture(t)
	_, challenge := oidcVerifier()
	id := f.start(t, f.request(f.confidential, challenge))
	f.signInFor(t)
	view, err := f.view(t, f.token, id)
	require.NoError(t, err)
	callback, err := f.decide(t, f.token, id, view.Revision, false)
	require.NoError(t, err)
	require.Equal(t, "access_denied", callback.Query().Get("error"))
	require.Equal(t, "rp-state", callback.Query().Get("state"))
	require.Equal(t, oidcTestProviderIssuer, callback.Query().Get("iss"))
	_, err = f.decide(t, f.token, id, view.Revision+1, true)
	require.Error(t, err, "a decision is terminal")
}

func TestOIDCProvider_HumanSessionIsRequired(t *testing.T) {
	f := newOIDCFixture(t)
	_, challenge := oidcVerifier()
	id := f.start(t, f.request(f.confidential, challenge))

	_, err := f.view(t, "", id)
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))

	delegated, err := f.signer.SignDelegatedAccessToken(context.Background(), jwtpkg.DelegatedAccessClaims{
		Sub: "nhi-1", Kind: "non_human", Actor: jwtpkg.DelegatedActor{Sub: f.userID}, Issuer: oidcTestIssuer, Project: f.cfg.DefaultProjectID,
		Audience: []string{"https://files.example.test"}, ClientID: "desktop", Scope: "files:read", GrantID: "g", SID: "s",
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Minute).Unix(), JWTID: strings.Repeat("j", 22),
	})
	require.NoError(t, err)
	_, err = f.view(t, delegated, id)
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "a delegated token is no human session")

	idToken := f.tokens(t)["id_token"].(string)
	_, err = f.view(t, idToken, id)
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "an ID token is no session")

	fresh, refresh := f.signInWithRefresh(t)
	logout := connect.NewRequest(&identitypb.LogoutRequest{RefreshToken: refresh})
	logout.Header().Set("Authorization", "Bearer "+fresh)
	_, err = f.client.Logout(context.Background(), logout)
	require.NoError(t, err)
	_, err = f.view(t, fresh, id)
	require.Error(t, err, "an ended session decides nothing")
}

func TestOIDCProvider_AccessTokenEndsWithTheSessionAndTheClient(t *testing.T) {
	f := newOIDCFixture(t)
	tokens := f.tokens(t)
	access := tokens["access_token"].(string)
	idToken := tokens["id_token"].(string)

	resp, _ := f.userinfo(t, access)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	end, err := f.noRedirect().Get(f.server.URL + service.OIDCEndSessionPath + "?" + url.Values{
		"id_token_hint": {idToken}, "post_logout_redirect_uri": {oidcTestLogout}, "state": {"bye"},
	}.Encode())
	require.NoError(t, err)
	_ = end.Body.Close()
	require.Equal(t, http.StatusFound, end.StatusCode)
	location, err := url.Parse(end.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, oidcTestLogout+"?state=bye", location.String())
	resp, _ = f.userinfo(t, access)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "the session the hint names has ended, and its token with it")

	f.token, _ = f.signInWithRefresh(t)
	second := f.tokens(t)["access_token"].(string)
	f.updateClient(t, f.confidential, func(c *service.OIDCClient) { c.Disabled = true })
	resp, _ = f.userinfo(t, second)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "disabling the client ends its tokens")
}

// oldHint is an ID token of the fixture's human for session sid, issued
// outside the five-minute immediate logout window while the session is still live.
func (f *oidcFixture) oldHint(t *testing.T, sid string) string {
	t.Helper()
	issued := time.Now().Add(-6 * time.Minute).Unix()
	claims, err := jwtpkg.IDTokenClaims{
		OIDCUserClaims: jwtpkg.OIDCUserClaims{Subject: f.userID},
		Issuer:         oidcTestProviderIssuer, Audience: f.confidential.ID, AuthorizedParty: f.confidential.ID,
		IssuedAt: issued, ExpiresAt: issued + 300, AuthTime: issued, AccessTokenHash: "x", SessionID: sid, Purpose: jwtpkg.IDTokenPurpose,
	}.ClaimsMap()
	require.NoError(t, err)
	token, err := f.signer.SignClaims(context.Background(), claims)
	require.NoError(t, err)
	return token
}

// confirmPost is a sign-out confirmation POST: the form, the headers that
// say where it came from, and the browser cookie it carries ("" for none).
type confirmPost struct {
	form            url.Values
	origin, referer string
	browser         string
}

func (f *oidcFixture) postEndSession(t *testing.T, post confirmPost) httpResult {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.server.URL+service.OIDCEndSessionPath, strings.NewReader(post.form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if post.origin != "" {
		req.Header.Set("Origin", post.origin)
	}
	if post.referer != "" {
		req.Header.Set("Referer", post.referer)
	}
	if post.browser != "" {
		req.AddCookie(oidcLogoutCookie(post.browser, int(service.OIDCEndSessionConfirmationLifetime.Seconds())))
	}
	resp, err := f.noRedirect().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	return readResult(t, resp)
}

// confirmationPage asks for a sign-out with an old hint and returns the
// page and the browser cookie it set.
func (f *oidcFixture) confirmationPage(t *testing.T, hint string) (httpResult, *http.Cookie) {
	t.Helper()
	resp, err := f.noRedirect().Get(f.server.URL + service.OIDCEndSessionPath + "?" + url.Values{
		"id_token_hint": {hint}, "post_logout_redirect_uri": {oidcTestLogout}, "state": {"bye"},
	}.Encode())
	require.NoError(t, err)
	page := readResult(t, resp)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, page.StatusCode)
	var browser *http.Cookie
	for _, cookie := range resp.Cookies() {
		if cookie.Name == oidcLogoutBrowserCookie {
			browser = cookie
		}
	}
	require.NotNil(t, browser, "the page binds its confirmation to the browser shown it")
	return page, browser
}

// A hint older than any session may last could have been kept to sign the
// human out by a link: the human is asked first, on a page whose POST
// carries a ticket only the service mints, and nothing ends until then.
// The ticket confirms only in the browser that was shown the page, posting
// from this origin: the hint alone, a replayed ticket, or a form another
// site submits ends nothing.
func TestOIDCProvider_AnOldHintSignsOutOnlyOnConfirmation(t *testing.T) {
	f := newOIDCFixture(t)
	tokens := f.tokens(t)
	access := tokens["access_token"].(string)
	sid := decodeJWTClaims(t, tokens["id_token"].(string))["sid"].(string)
	hint := f.oldHint(t, sid)

	page, browser := f.confirmationPage(t, hint)
	require.Contains(t, page.Header.Get("Content-Security-Policy"), "form-action 'self'")
	require.Contains(t, page.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'")
	require.Equal(t, "strict-origin", page.Header.Get("Referrer-Policy"), "the page's form must say its origin, and only its origin")
	require.Contains(t, page.Body, `<meta name="referrer" content="strict-origin">`)
	require.NotContains(t, page.Body, "<script")
	require.Contains(t, page.Body, "Acme dashboards")
	require.True(t, strings.HasPrefix(browser.Name, "__Host-"))
	require.True(t, browser.Secure)
	require.True(t, browser.HttpOnly)
	require.Equal(t, http.SameSiteStrictMode, browser.SameSite)
	require.Equal(t, "/", browser.Path)
	require.Empty(t, browser.Domain)
	require.Equal(t, int(service.OIDCEndSessionConfirmationLifetime.Seconds()), browser.MaxAge)
	require.NotContains(t, page.Body, browser.Value, "the page never carries the browser's secret")
	userinfo, _ := f.userinfo(t, access)
	require.Equal(t, http.StatusOK, userinfo.StatusCode, "showing the page ends nothing")

	ticket := hiddenField(t, page.Body, "confirm_ticket")
	ticketClaims := decodeJWTClaims(t, ticket)
	require.Equal(t, oidcTestIssuer+"/oidc/end-session", ticketClaims["iss"])
	require.Equal(t, []any{"urn:identity:oidc:logout-confirmation"}, ticketClaims["aud"])
	require.NotContains(t, ticketClaims, "sub")
	require.Equal(t, f.confidential.ID, ticketClaims["client_id"])

	_, otherBrowser := f.confirmationPage(t, hint)
	form := url.Values{"confirm_ticket": {ticket}, "client_id": {f.confidential.ID}, "post_logout_redirect_uri": {oidcTestLogout}, "state": {"bye"}}
	for name, c := range map[string]struct {
		post confirmPost
		want int
	}{
		"another origin":                       {confirmPost{form: form, origin: "https://attacker.example.test", browser: browser.Value}, http.StatusForbidden},
		"an opaque origin":                     {confirmPost{form: form, origin: "null", browser: browser.Value}, http.StatusForbidden},
		"another origin with our referer":      {confirmPost{form: form, origin: "https://attacker.example.test", referer: oidcTestIssuer + "/", browser: browser.Value}, http.StatusForbidden},
		"no origin and no referer":             {confirmPost{form: form, browser: browser.Value}, http.StatusForbidden},
		"no origin and another site's referer": {confirmPost{form: form, referer: "https://attacker.example.test/", browser: browser.Value}, http.StatusForbidden},
		"a referer that only names our host":   {confirmPost{form: form, referer: "https://" + strings.TrimPrefix(oidcTestIssuer, "https://") + "@attacker.example.test/", browser: browser.Value}, http.StatusForbidden},
		"no browser cookie":                    {confirmPost{form: form, origin: oidcTestIssuer}, http.StatusBadRequest},
		"another browser's cookie":             {confirmPost{form: form, origin: oidcTestIssuer, browser: otherBrowser.Value}, http.StatusBadRequest},
		"a tampered ticket":                    {confirmPost{form: url.Values{"confirm_ticket": {ticket + "x"}, "client_id": {f.confidential.ID}}, origin: oidcTestIssuer, browser: browser.Value}, http.StatusBadRequest},
		"another client":                       {confirmPost{form: url.Values{"confirm_ticket": {ticket}, "client_id": {f.plain.ID}}, origin: oidcTestIssuer, browser: browser.Value}, http.StatusBadRequest},
		"an ID token as the ticket":            {confirmPost{form: url.Values{"confirm_ticket": {hint}, "client_id": {f.confidential.ID}}, origin: oidcTestIssuer, browser: browser.Value}, http.StatusBadRequest},
		"an oversized state":                   {confirmPost{form: url.Values{"confirm_ticket": {ticket}, "client_id": {f.confidential.ID}, "state": {strings.Repeat("s", 1025)}}, origin: oidcTestIssuer, browser: browser.Value}, http.StatusBadRequest},
	} {
		refused := f.postEndSession(t, c.post)
		require.Equal(t, c.want, refused.StatusCode, name)
		require.NotContains(t, refused.Body, "sssssssss", name)
	}
	userinfo, _ = f.userinfo(t, access)
	require.Equal(t, http.StatusOK, userinfo.StatusCode, "no refused post ended the session")

	confirmed := f.postEndSession(t, confirmPost{form: form, referer: oidcTestIssuer + "/", browser: browser.Value})
	require.Equal(t, http.StatusSeeOther, confirmed.StatusCode, "a browser that sends no Origin is placed by its Referer")
	require.Equal(t, oidcTestLogout+"?state=bye", confirmed.Header.Get("Location"))
	cleared := (&http.Response{Header: confirmed.Header}).Cookies()
	require.Len(t, cleared, 1)
	require.Equal(t, oidcLogoutBrowserCookie, cleared[0].Name)
	require.Negative(t, cleared[0].MaxAge, "the cookie served its one confirmation")
	userinfo, _ = f.userinfo(t, access)
	require.Equal(t, http.StatusUnauthorized, userinfo.StatusCode, "the confirmation ended the session")
}

// End-session refuses an oversized state or post_logout_redirect_uri with a
// bare 400, never a redirect or a page that repeats it.
func TestOIDCProvider_EndSessionRefusesOversizedEchoes(t *testing.T) {
	f := newOIDCFixture(t)
	sid := decodeJWTClaims(t, f.tokens(t)["id_token"].(string))["sid"].(string)
	hint := f.oldHint(t, sid)
	longRedirect := oidcTestLogout + "?" + strings.Repeat("r", 2048)
	for name, params := range map[string]url.Values{
		"a long state":                {"client_id": {f.confidential.ID}, "post_logout_redirect_uri": {oidcTestLogout}, "state": {strings.Repeat("s", 1025)}},
		"a long redirect":             {"client_id": {f.confidential.ID}, "post_logout_redirect_uri": {longRedirect}},
		"a long state with a hint":    {"id_token_hint": {hint}, "state": {strings.Repeat("s", 1025)}},
		"a long redirect with a hint": {"id_token_hint": {hint}, "post_logout_redirect_uri": {longRedirect}},
	} {
		resp, err := f.noRedirect().Get(f.server.URL + service.OIDCEndSessionPath + "?" + params.Encode())
		require.NoError(t, err)
		result := readResult(t, resp)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, result.StatusCode, name)
		require.Empty(t, result.Header.Get("Location"), name)
		require.Empty(t, resp.Cookies(), name)
		require.NotContains(t, result.Body, "sssssssss", name)
		require.NotContains(t, result.Body, "rrrrrrrrr", name)
	}
}

// The hosted page's decision takes only a sign-in made at or after the
// request: an access token the human already held from before it, however
// recent, decides nothing, so no other page or holder of such a token can
// answer a relying party's request for them.
func TestOIDCProvider_ADecisionTakesOnlyASignInMadeAtOrAfterTheRequest(t *testing.T) {
	f := newOIDCFixture(t)
	earlier := f.token
	// auth_time is whole seconds and a sign-in in the request's own second
	// counts, so the request is made in a later second than the sign-in.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second + 10*time.Millisecond)))
	_, challenge := oidcVerifier()
	id := f.start(t, f.request(f.confidential, challenge))
	_, err := f.view(t, earlier, id)
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err), "a sign-in from before the request")
	_, err = f.decide(t, earlier, id, 1, true)
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err), "a sign-in from before the request approves nothing")
	f.signInFor(t)
	_, err = f.view(t, f.token, id)
	require.NoError(t, err, "a sign-in made after the request")
}

func hiddenField(t *testing.T, body, name string) string {
	t.Helper()
	marker := `name="` + name + `" value="`
	_, rest, found := strings.Cut(body, marker)
	require.True(t, found, "no %s field", name)
	value, _, terminated := strings.Cut(rest, `"`)
	require.True(t, terminated, "unterminated %s field", name)
	return value
}

// Booting the provider without a required audience on the service's own
// access tokens is refused, naming what to set.
func TestOIDCProvider_BootNeedsTheServiceAudience(t *testing.T) {
	cfg := newTestConfig()
	cfg.DefaultProjectID = config.DefaultProjectIDFallback
	cfg.JWTIssuer = oidcTestIssuer
	cfg.RevocationMode = config.RevocationModeSession
	cfg.OIDCProviderEnabled = true
	repo := memory.New()
	_, err := New(Deps{Config: cfg, Logger: zap.NewNop(), Signer: jwttest.NewSigner(t, "k"), Repo: repo, DB: repo, TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH")})
	require.Error(t, err)
	require.Contains(t, err.Error(), "GATEWAY_JWT_AUDIENCE")
	require.Contains(t, err.Error(), "GATEWAY_JWT_REQUIRE_AUD")
}

func TestOIDCProvider_EndSessionRedirectsOnlyToARegisteredURI(t *testing.T) {
	f := newOIDCFixture(t)
	for _, params := range []url.Values{
		{"client_id": {f.confidential.ID}, "post_logout_redirect_uri": {"https://attacker.example.test/"}},
		{"client_id": {f.confidential.ID}, "post_logout_redirect_uri": {oidcTestLogout + "/x"}},
		{"post_logout_redirect_uri": {oidcTestLogout}},
	} {
		resp, err := f.noRedirect().Get(f.server.URL + service.OIDCEndSessionPath + "?" + params.Encode())
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusFound, resp.StatusCode)
		require.Equal(t, oidcTestIssuer+service.OIDCSignedOutPagePath, resp.Header.Get("Location"))
	}
	forged, err := jwttest.NewSigner(t, "other").SignClaims(context.Background(), map[string]any{"iss": oidcTestProviderIssuer, "sub": f.userID, "aud": f.confidential.ID, "sid": "x", "purpose": jwtpkg.IDTokenPurpose, "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()})
	require.NoError(t, err)
	resp, err := f.noRedirect().Get(f.server.URL + service.OIDCEndSessionPath + "?" + url.Values{"id_token_hint": {forged}}.Encode())
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "a hint signed by another key is refused")
}

func TestOIDCProvider_RequestShapeAndHeaders(t *testing.T) {
	f := newOIDCFixture(t)
	resp, err := f.server.Client().Get(f.server.URL + service.OIDCTokenPath)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)

	resp, err = f.server.Client().Get(f.server.URL + service.OIDCUserInfoPath + "?access_token=oidca_x")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "no access token in a URL")

	resp, err = f.noRedirect().Get(f.server.URL + service.OIDCAuthorizePath + "?client_id=a&client_id=b")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "a repeated parameter is refused")
	require.Equal(t, "DENY", resp.Header.Get("X-Frame-Options"))
	require.Contains(t, resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'")
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))

	resp, err = f.server.Client().Get(f.server.URL + service.OIDCUserInfoPath)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Equal(t, "Bearer", resp.Header.Get("WWW-Authenticate"))

	page, err := f.server.Client().Get(f.server.URL + service.OIDCSignInPagePath + "?request_id=x")
	require.NoError(t, err)
	_ = page.Body.Close()
	require.Equal(t, http.StatusOK, page.StatusCode)
	require.Contains(t, page.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'")
	require.Equal(t, "DENY", page.Header.Get("X-Frame-Options"))
}

func TestOIDCProvider_TokenEndpointIsRateLimited(t *testing.T) {
	f := newOIDCFixture(t, func(c *config.Config) { c.OIDCProviderTokenPerIP = 2 })
	var last int
	for range 3 {
		resp, _ := f.tokenStatus(t)
		last = resp
	}
	require.Equal(t, http.StatusTooManyRequests, last)
}

func (f *oidcFixture) tokenStatus(t *testing.T) (int, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.server.URL+service.OIDCTokenPath, strings.NewReader(url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "redirect_uri": {oidcTestRedirect}}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(f.confidential.ID, "oidcs_wrong")
	resp, err := f.server.Client().Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// OIDC Core §3.1.2.1: the authorization endpoint takes POST as well as GET.
func TestOIDCProvider_AuthorizeByPOST(t *testing.T) {
	f := newOIDCFixture(t)
	_, challenge := oidcVerifier()
	resp, err := f.noRedirect().PostForm(f.server.URL+service.OIDCAuthorizePath, f.request(f.confidential, challenge))
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	location, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, service.OIDCSignInPagePath, location.Path)
	require.NotEmpty(t, location.Query().Get("request_id"))
}

type oidcSweepProjects []string

func (p oidcSweepProjects) ListProjectIDs(context.Context) ([]string, error) { return p, nil }

// The sweep deletes, project by project, requests nothing in which can still
// be used, and leaves a live access token's record.
func TestOIDCProvider_SweepDeletesOnlyWhatIsSpent(t *testing.T) {
	f := newOIDCFixture(t)
	_, challenge := oidcVerifier()
	stale := f.start(t, f.request(f.confidential, challenge))
	tokens := f.tokens(t)
	base := f.repo
	require.NoError(t, sweepOIDCProvider(context.Background(), base, oidcSweepProjects{f.cfg.DefaultProjectID}, "", time.Now().Add(service.OIDCRequestLifetime+time.Minute).UnixMilli(), 100))
	gone, err := f.repo.(service.OIDCProviderRepository).GetOIDCAuthorization(context.Background(), stale)
	require.NoError(t, err)
	require.Nil(t, gone, "a request that expired unanswered is deleted")
	resp, _ := f.userinfo(t, tokens["access_token"].(string))
	require.Equal(t, http.StatusOK, resp.StatusCode, "an access token still in date keeps its record")
}

// The default-deny gate refuses a non-human identity's token every OpenID
// Connect call, whatever its role: none is on its list, and nothing about the
// provider is a non-human identity's to call.
func TestOIDCProvider_NonHumanIdentityGateRefusesEveryCall(t *testing.T) {
	for _, procedure := range OIDCProviderProcedures {
		for _, role := range []string{service.RoleMember, service.RoleAdmin} {
			require.False(t, middleware.NonHumanIdentityMayCall(procedure, role), "%s as %s", procedure, role)
		}
	}
}

func TestBuildRateLimits_OIDCProviderPathsLimited(t *testing.T) {
	cfg := &config.Config{RateLimitWindowSeconds: 60, OIDCProviderEnabled: true, OIDCProviderPerIP: 7, OIDCProviderTokenPerIP: 3}
	byPath := map[string]middleware.PathLimit{}
	for _, l := range buildRateLimits(cfg) {
		byPath[l.PathPrefix] = l
	}
	require.Equal(t, "oidc_provider_token", byPath[service.OIDCTokenPath].Tag)
	for _, path := range append([]string{service.OIDCAuthorizePath, service.OIDCUserInfoPath, service.OIDCEndSessionPath}, OIDCProviderProcedures...) {
		require.Equal(t, "oidc_provider", byPath[path].Tag, path)
	}
	off := &config.Config{RateLimitWindowSeconds: 60}
	for _, l := range buildRateLimits(off) {
		require.NotContains(t, l.Tag, "oidc_provider", "no limits for a provider that is off")
	}
}
