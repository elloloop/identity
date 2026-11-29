package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

const (
	testNonHumanIdentityResource  = "https://files.example.test"
	testResourceSecret = "offline-test-resource-secret-not-real"
)

type nonHumanIdentityOAuthHTTPFixture struct {
	cfg                 *config.Config
	server              *httptest.Server
	client              identityconnect.IdentityServiceClient
	repo                service.Repository
	signer              jwt.Signer
	owner, nonHumanIdentity, token string
	clientID            string
}

func newNonHumanIdentityOAuthHTTPFixture(t *testing.T) *nonHumanIdentityOAuthHTTPFixture {
	t.Helper()
	return newNonHumanIdentityOAuthHTTPFixtureWithDB(t, func(repo *memory.Repo) service.DB { return repo })
}

// newNonHumanIdentityOAuthHTTPFixtureWithDB is
// newNonHumanIdentityOAuthHTTPFixture with the graph DB the app (and its audit
// logger) writes to wrapped by db, so a test can observe writes.
func newNonHumanIdentityOAuthHTTPFixtureWithDB(t *testing.T, db func(*memory.Repo) service.DB) *nonHumanIdentityOAuthHTTPFixture {
	t.Helper()
	ctx := context.Background()
	cfg := newTestConfig()
	cfg.DefaultProjectID = config.DefaultProjectIDFallback
	cfg.JWTIssuer = "https://auth.example.test"
	cfg.NonHumanIdentitiesEnabled = true
	cfg.NonHumanIdentityOAuthEnabled = true
	cfg.RevocationMode = config.RevocationModeSession
	cfg.SessionCacheTTLSeconds = 60
	cfg.NonHumanIdentityOAuthAccessSeconds = config.DefaultNonHumanIdentityOAuthAccessSeconds
	cfg.NonHumanIdentityOAuthConsentSeconds = config.DefaultNonHumanIdentityOAuthConsentSeconds
	cfg.NonHumanIdentityOAuthRefreshIdleSeconds = config.DefaultNonHumanIdentityOAuthRefreshIdleSeconds
	sum := sha256.Sum256([]byte(testResourceSecret))
	cfg.NonHumanIdentityOAuthResourceCredentialsJSON = fmt.Sprintf(`[{"id":"files-resource","project_id":"%s","resource":"%s","secret_sha256":"%s"}]`, cfg.DefaultProjectID, testNonHumanIdentityResource, hex.EncodeToString(sum[:]))
	repo := memory.New()
	signer := jwttest.NewSigner(t, "delegation-test-key")
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Identity test", Origin: "http://localhost:9002"})
	require.NoError(t, err)
	built, err := New(Deps{Config: cfg, Logger: zap.NewNop(), Signer: signer, Repo: repo, DB: db(repo), Passkeys: pk, TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH")})
	require.NoError(t, err)
	server := httptest.NewServer(built.Handler)
	t.Cleanup(server.Close)
	client := identityconnect.NewIdentityServiceClient(server.Client(), server.URL)
	signed, err := client.PasswordSignup(ctx, connect.NewRequest(&identitypb.PasswordSignupRequest{Email: "owner@example.com", Password: "Offline-test-Password123!"}))
	require.NoError(t, err)
	req := connect.NewRequest(&identitypb.CreateNonHumanIdentityRequest{Name: "Example assistant"})
	req.Header().Set("Authorization", "Bearer "+signed.Msg.AccessToken)
	nonHumanIdentity, err := client.CreateNonHumanIdentity(ctx, req)
	require.NoError(t, err)
	scoped := repo.WithProject(cfg.DefaultProjectID)
	registration := &service.OAuthClient{ID: "desktop-client", Kind: service.OAuthClientNativePublic, Revision: 1, CreatedAt: 1, UpdatedAt: 1, Registration: service.OAuthClientRegistration{Name: "Example desktop", RedirectURIs: []string{"http://127.0.0.1/callback"}, Resources: []service.OAuthResourceBounds{{Resource: testNonHumanIdentityResource, Product: "files", Scopes: []string{"files:read"}}}, GrantTypes: []string{service.OAuthGrantAuthorizationCode, service.OAuthGrantRefreshToken}}}
	require.NoError(t, scoped.CreateOAuthClient(ctx, registration))
	return &nonHumanIdentityOAuthHTTPFixture{cfg: cfg, server: server, client: client, repo: scoped, signer: signer, owner: signed.Msg.User.Id, nonHumanIdentity: nonHumanIdentity.Msg.NonHumanIdentity.Id, token: signed.Msg.AccessToken, clientID: registration.ID}
}

func (f *nonHumanIdentityOAuthHTTPFixture) start(t *testing.T) (string, string) {
	t.Helper()
	verifier := strings.Repeat("v", 64)
	sum := sha256.Sum256([]byte(verifier))
	params := url.Values{"response_type": {"code"}, "client_id": {f.clientID}, "redirect_uri": {"http://127.0.0.1:31821/callback"}, "resource": {testNonHumanIdentityResource}, "scope": {"files:read"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "state": {"caller-state"}}
	client := *f.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(f.server.URL + nonHumanIdentityOAuthAuthorizePath + "?" + params.Encode())
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	require.Equal(t, http.StatusFound, resp.StatusCode, string(body))
	location, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, nonHumanIdentityOAuthConsentPath, location.Path)
	return location.Query().Get("request_id"), verifier
}

func (f *nonHumanIdentityOAuthHTTPFixture) consent(t *testing.T, id string) *identitypb.GetNonHumanIdentityAuthorizationResponse {
	t.Helper()
	req := connect.NewRequest(&identitypb.GetNonHumanIdentityAuthorizationRequest{RequestId: id})
	req.Header().Set("Authorization", "Bearer "+f.token)
	response, err := f.client.GetNonHumanIdentityAuthorization(context.Background(), req)
	require.NoError(t, err)
	return response.Msg
}

func (f *nonHumanIdentityOAuthHTTPFixture) approve(t *testing.T, id string, revision int64) string {
	t.Helper()
	req := connect.NewRequest(&identitypb.DecideNonHumanIdentityAuthorizationRequest{RequestId: id, ExpectedRevision: revision, Decision: identitypb.NonHumanIdentityAuthorizationDecision_NON_HUMAN_IDENTITY_AUTHORIZATION_DECISION_APPROVE, NonHumanIdentityId: f.nonHumanIdentity})
	req.Header().Set("Authorization", "Bearer "+f.token)
	response, err := f.client.DecideNonHumanIdentityAuthorization(context.Background(), req)
	require.NoError(t, err)
	callback, err := url.Parse(response.Msg.RedirectUri)
	require.NoError(t, err)
	require.Equal(t, "caller-state", callback.Query().Get("state"))
	require.Equal(t, "https://auth.example.test", callback.Query().Get("iss"))
	return callback.Query().Get("code")
}

func (f *nonHumanIdentityOAuthHTTPFixture) post(t *testing.T, path string, form url.Values, basic bool) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.server.URL+path, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth("files-resource", testResourceSecret)
	}
	response, err := f.server.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	require.Equal(t, "no-store", response.Header.Get("Cache-Control"))
	var data map[string]any
	err = json.NewDecoder(response.Body).Decode(&data)
	require.NoError(t, err)
	return response.StatusCode, data
}

func (f *nonHumanIdentityOAuthHTTPFixture) exchangeForm(code, verifier string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {f.clientID}, "redirect_uri": {"http://127.0.0.1:31821/callback"}, "resource": {testNonHumanIdentityResource}, "code": {code}, "code_verifier": {verifier}}
}

func TestNonHumanIdentityOAuthServedJourneyAndCurrentResourceAdmission(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	id, verifier := f.start(t)
	view := f.consent(t, id)
	require.Len(t, view.NonHumanIdentities, 1)
	require.Equal(t, f.nonHumanIdentity, view.NonHumanIdentities[0].Id)
	require.Equal(t, "files", view.Product)
	require.Equal(t, []string{"files:read"}, view.Scopes)
	code := f.approve(t, id, view.Revision)
	status, invalid := f.post(t, nonHumanIdentityOAuthTokenPath, f.exchangeForm(code, strings.Repeat("w", 64)), false)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", invalid["error"])
	status, tokens := f.post(t, nonHumanIdentityOAuthTokenPath, f.exchangeForm(code, verifier), false)
	require.Equal(t, http.StatusOK, status)
	require.NotContains(t, tokens, "id_token")
	access := tokens["access_token"].(string)
	refresh := tokens["refresh_token"].(string)
	principal, err := jwt.VerifyDelegatedAccessToken(access, f.signer, "https://auth.example.test", config.DefaultProjectIDFallback, testNonHumanIdentityResource)
	require.NoError(t, err)
	require.Equal(t, f.nonHumanIdentity, principal.Sub)
	require.Equal(t, f.owner, principal.Actor.Sub)
	_, err = jwt.VerifyAccessToken(access, f.signer, "", "", false)
	require.Error(t, err, "non-human identity OAuth token must never become a human session")
	status, active := f.post(t, nonHumanIdentityOAuthIntrospectPath, url.Values{"token": {access}}, true)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, true, active["active"])
	require.Equal(t, f.nonHumanIdentity, active["sub"])
	listRequest := connect.NewRequest(&identitypb.ListNonHumanIdentityDelegationsRequest{Limit: 1})
	listRequest.Header().Set("Authorization", "Bearer "+f.token)
	listed, err := f.client.ListNonHumanIdentityDelegations(context.Background(), listRequest)
	require.NoError(t, err)
	require.Len(t, listed.Msg.Delegations, 1)
	require.Equal(t, id, listed.Msg.Delegations[0].DelegationId)
	require.Equal(t, f.nonHumanIdentity, listed.Msg.Delegations[0].NonHumanIdentityId)
	require.NotContains(t, fmt.Sprint(listed.Msg), refresh)
	listRequest.Msg.Limit = service.MaxNonHumanIdentityOAuthListLimit + 1
	_, err = f.client.ListNonHumanIdentityDelegations(context.Background(), listRequest)
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))

	// A resource makes the authoritative check for every request, even while a
	// correctly signed access token remains within its local expiry.
	req := connect.NewRequest(&identitypb.RevokeNonHumanIdentityDelegationRequest{DelegationId: id})
	req.Header().Set("Authorization", "Bearer "+f.token)
	_, err = f.client.RevokeNonHumanIdentityDelegation(context.Background(), req)
	require.NoError(t, err)
	_, inactive := f.post(t, nonHumanIdentityOAuthIntrospectPath, url.Values{"token": {access}}, true)
	require.Equal(t, false, inactive["active"])
	require.Len(t, inactive, 1)
	status, _ = f.post(t, nonHumanIdentityOAuthTokenPath, url.Values{"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "resource": {testNonHumanIdentityResource}, "refresh_token": {refresh}}, false)
	require.Equal(t, http.StatusBadRequest, status)
}

func TestNonHumanIdentityOAuthIssuedTokenHonorsShortenedHumanSessionLifetime(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	id, verifier := f.start(t)
	view := f.consent(t, id)
	code := f.approve(t, id, view.GetRevision())
	f.cfg.RefreshExpirySeconds = 30
	status, response := f.post(t, nonHumanIdentityOAuthTokenPath, f.exchangeForm(code, verifier), false)
	require.Equal(t, http.StatusOK, status)
	claims, err := jwt.VerifyDelegatedAccessToken(response["access_token"].(string), f.signer, f.cfg.JWTIssuer, f.cfg.DefaultProjectID, testNonHumanIdentityResource)
	require.NoError(t, err)
	require.LessOrEqual(t, claims.ExpiresAt-claims.IssuedAt, int64(30))
	require.LessOrEqual(t, response["expires_in"].(float64), float64(30))
}

func TestNonHumanIdentityOAuthRotationReplayAndCodeConcurrency(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	id, v := f.start(t)
	code := f.approve(t, id, f.consent(t, id).Revision)
	var group sync.WaitGroup
	var winners atomic.Int32
	var tokenMu sync.Mutex
	var token map[string]any
	for range 6 {
		group.Go(func() {
			req, _ := http.NewRequest(http.MethodPost, f.server.URL+nonHumanIdentityOAuthTokenPath, strings.NewReader(f.exchangeForm(code, v).Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			res, err := f.server.Client().Do(req)
			if err != nil {
				return
			}
			defer func() { _ = res.Body.Close() }()
			if res.StatusCode == http.StatusOK {
				var got map[string]any
				if json.NewDecoder(res.Body).Decode(&got) == nil {
					winners.Add(1)
					tokenMu.Lock()
					token = got
					tokenMu.Unlock()
				}
			}
		})
	}
	group.Wait()
	require.EqualValues(t, 1, winners.Load())
	refresh := token["refresh_token"].(string)
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "resource": {testNonHumanIdentityResource}, "refresh_token": {refresh}}
	status, next := f.post(t, nonHumanIdentityOAuthTokenPath, form, false)
	require.Equal(t, http.StatusOK, status)
	require.NotEqual(t, refresh, next["refresh_token"])
	status, _ = f.post(t, nonHumanIdentityOAuthTokenPath, form, false)
	require.Equal(t, http.StatusBadRequest, status)
	_, inactive := f.post(t, nonHumanIdentityOAuthIntrospectPath, url.Values{"token": {next["access_token"].(string)}}, true)
	require.Equal(t, false, inactive["active"])
}

func TestNonHumanIdentityOAuthConsentNeedsRecentLiveSIDAndRejectsSpoofedSID(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	id, _ := f.start(t)
	claims, err := jwt.VerifyAccessToken(f.token, f.signer, "", "", false)
	require.NoError(t, err)
	require.NotEmpty(t, claims.SID)
	require.Positive(t, claims.AuthTime)
	f.consent(t, id) // Prime ordinary middleware cache before raw authority revocation.
	legacy, err := f.signer.SignAccessToken(context.Background(), jwt.Claims{Sub: f.owner, Tenant: "tenant", Project: config.DefaultProjectIDFallback, AuthTime: time.Now().Unix()}, time.Minute)
	require.NoError(t, err)
	for _, token := range []string{legacy, f.token} {
		req := connect.NewRequest(&identitypb.GetNonHumanIdentityAuthorizationRequest{RequestId: id})
		req.Header().Set("Authorization", "Bearer "+token)
		req.Header().Set(middleware.AuthenticatedSessionIDHeader, claims.SID)
		if token == f.token {
			require.NoError(t, f.repo.RevokeSession(context.Background(), claims.SID, time.Now().UnixMilli()))
		}
		_, err = f.client.GetNonHumanIdentityAuthorization(context.Background(), req)
		require.Contains(t, []connect.Code{connect.CodeFailedPrecondition, connect.CodeUnauthenticated}, connect.CodeOf(err))
	}
}

func TestNonHumanIdentityOAuthStrictProtocolForms(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	for i, tc := range []struct {
		method, path, body, content string
		status                      int
	}{
		{"GET", nonHumanIdentityOAuthTokenPath, "", "", 405},
		{"POST", nonHumanIdentityOAuthAuthorizePath, "", "application/x-www-form-urlencoded", 405},
		{"POST", nonHumanIdentityOAuthTokenPath, `{"grant_type":"authorization_code"}`, "application/json", 400},
		{"POST", nonHumanIdentityOAuthTokenPath + "?resource=urn:other", "grant_type=authorization_code", "application/x-www-form-urlencoded", 400},
		{"POST", nonHumanIdentityOAuthTokenPath, "grant_type=authorization_code&client_id=a&client_id=b", "application/x-www-form-urlencoded", 400},
		{"POST", nonHumanIdentityOAuthTokenPath, "grant_type=authorization_code&resource=a&resource=b", "application/x-www-form-urlencoded", 400},
		{"POST", nonHumanIdentityOAuthTokenPath, "grant_type=authorization_code&client_secret=guess", "application/x-www-form-urlencoded", 400},
		{"POST", nonHumanIdentityOAuthTokenPath, "grant_type=authorization_code&code=" + strings.Repeat("a", maxNonHumanIdentityOAuthFormBytes), "application/x-www-form-urlencoded", 400},
		{"POST", nonHumanIdentityOAuthIntrospectPath, "token=anything", "application/x-www-form-urlencoded", 401},
	} {
		t.Run(fmt.Sprintf("%d-%s%s", i, tc.method, tc.path), func(t *testing.T) {
			req, err := http.NewRequest(tc.method, f.server.URL+tc.path, strings.NewReader(tc.body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", tc.content)
			res, err := f.server.Client().Do(req)
			require.NoError(t, err)
			defer func() { _ = res.Body.Close() }()
			require.Equal(t, tc.status, res.StatusCode)
		})
	}
}

func TestNonHumanIdentityOAuthObservedPolicyRefusalNeverRevives(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	id, verifier := f.start(t)
	code := f.approve(t, id, f.consent(t, id).Revision)
	status, tokens := f.post(t, nonHumanIdentityOAuthTokenPath, f.exchangeForm(code, verifier), false)
	require.Equal(t, http.StatusOK, status)
	f.cfg.AgeGateRequireDOB = true
	status, inactive := f.post(t, nonHumanIdentityOAuthIntrospectPath, url.Values{"token": {tokens["access_token"].(string)}}, true)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, false, inactive["active"])
	f.cfg.AgeGateRequireDOB = false
	_, inactive = f.post(t, nonHumanIdentityOAuthIntrospectPath, url.Values{"token": {tokens["access_token"].(string)}}, true)
	require.Equal(t, false, inactive["active"], "restoring policy must not restore previously refused delegation")
	stored, err := f.repo.(service.NonHumanIdentityOAuthRepository).GetNonHumanIdentityAuthorization(context.Background(), id)
	require.NoError(t, err)
	require.NotZero(t, stored.RevokedAtMs)
}

func TestNonHumanIdentityOAuthIntrospectionAuthenticatesResourceBeforeTokenParsing(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	req, err := http.NewRequest(http.MethodPost, f.server.URL+nonHumanIdentityOAuthIntrospectPath, strings.NewReader("token="))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("files-resource", "wrong-offline-test-secret")
	response, err := f.server.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	require.Equal(t, http.StatusUnauthorized, response.StatusCode)
	require.Equal(t, `Basic realm="oauth-resource"`, response.Header.Get("WWW-Authenticate"))
}

func TestNonHumanIdentityOAuthRejectsOpenIDScopeEvenWhenRegistered(t *testing.T) {
	f := newNonHumanIdentityOAuthHTTPFixture(t)
	ctx := context.Background()
	client, err := f.repo.GetOAuthClient(ctx, f.clientID)
	require.NoError(t, err)
	client.Registration.Resources[0].Scopes = append(client.Registration.Resources[0].Scopes, "openid")
	_, err = f.repo.UpdateOAuthClient(ctx, f.clientID, client.Revision, &client.Registration, time.Now().UnixMilli())
	require.NoError(t, err)
	proof := sha256.Sum256([]byte(strings.Repeat("v", 64)))
	query := url.Values{"client_id": {f.clientID}, "response_type": {"code"}, "redirect_uri": {"http://127.0.0.1/callback"}, "scope": {"openid"}, "resource": {testNonHumanIdentityResource}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(proof[:])}, "state": {"request-state"}}
	response, err := f.server.Client().Get(f.server.URL + nonHumanIdentityOAuthAuthorizePath + "?" + query.Encode())
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	require.Equal(t, http.StatusBadRequest, response.StatusCode)
	require.Empty(t, response.Header.Get("Location"))
}
