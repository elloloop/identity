package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/oidcprovider"
)

func TestOidcProvider_GateOffReturns404(t *testing.T) {
	mux := http.NewServeMux()
	h := &oidcProviderHandler{
		cfg:    &config.Config{OIDCProviderEnabled: false, DefaultProjectID: "default", JWTIssuer: "https://id.example.com"},
		repo:   memory.New(),
		signer: jwttest.NewSigner(t, "test-kid"),
		logger: zap.NewNop(),
	}
	h.register(mux)

	for _, path := range []string{middleware.OIDCConfigurationPath, oidcAuthorizePath, oidcTokenPath, oidcUserInfoPath} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("path %s: expected 404 when gate off, got %d", path, rec.Code)
		}
	}
}

func TestOidcProvider_FullAuthCodePKCEAndRefreshFlow(t *testing.T) {
	ctx := context.Background()
	repo := memory.New()
	signer := jwttest.NewSigner(t, "test-kid")

	user := &service.User{
		ID:            "usr_grafana_1",
		Email:         "alice@example.com",
		EmailVerified: true,
		Username:      "alice",
		Name:          "Alice Admin",
		Role:          "admin",
		Status:        service.StatusActive,
	}
	scoped := repo.WithProject("default")
	if _, err := scoped.CreateUser(ctx, user); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	const (
		clientID     = "grafana-prod"
		clientSecret = "super-secret-value"
		redirectURI  = "https://grafana.example.com/login/generic_oauth"
	)
	if err := scoped.(oidcprovider.Store).CreateOidcClient(ctx, &oidcprovider.Client{
		ClientID:         clientID,
		Name:             "Grafana",
		ClientType:       oidcprovider.ClientTypeConfidential,
		ClientSecretHash: oidcprovider.HashToken(clientSecret),
		RedirectURIs:     []string{redirectURI},
		PostLogoutURIs:   []string{"https://grafana.example.com/login"},
		AllowedScopes:    []string{"openid", "profile", "email", "groups", "offline_access"},
		RequirePKCE:      true,
		SkipConsent:      true,
		CreatedAtMs:      time.Now().UnixMilli(),
		UpdatedAtMs:      time.Now().UnixMilli(),
	}); err != nil {
		t.Fatalf("CreateOidcClient: %v", err)
	}

	mux := http.NewServeMux()
	h := &oidcProviderHandler{
		cfg:    &config.Config{OIDCProviderEnabled: true, DefaultProjectID: "default", JWTIssuer: "https://id.example.com"},
		repo:   repo,
		signer: signer,
		logger: zap.NewNop(),
		sessionFn: func(*http.Request) (string, bool) {
			return user.ID, true
		},
	}
	h.register(mux)

	// 1. Discovery
	discRec := httptest.NewRecorder()
	mux.ServeHTTP(discRec, httptest.NewRequest(http.MethodGet, middleware.OIDCConfigurationPath, nil))
	if discRec.Code != http.StatusOK {
		t.Fatalf("discovery status = %d", discRec.Code)
	}
	var disc map[string]any
	if err := json.Unmarshal(discRec.Body.Bytes(), &disc); err != nil {
		t.Fatalf("unmarshal discovery: %v", err)
	}
	if disc["issuer"] != "https://id.example.com" || disc["jwks_uri"] != "https://id.example.com/.well-known/jwks.json" {
		t.Fatalf("unexpected discovery document: %+v", disc)
	}

	// 2. Unregistered redirect_uri must fail with 400 (no open redirect)
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, httptest.NewRequest(http.MethodGet, oidcAuthorizePath+"?client_id="+clientID+"&redirect_uri=https://evil.test/cb&response_type=code&scope=openid", nil))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unregistered redirect_uri, got %d", badRec.Code)
	}

	// 3. Authorize with PKCE S256
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authURL := oidcAuthorizePath + "?client_id=" + clientID +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&response_type=code&scope=" + url.QueryEscape("openid profile email groups offline_access") +
		"&state=state-1&nonce=nonce-1&code_challenge=" + challenge + "&code_challenge_method=S256"

	authRec := httptest.NewRecorder()
	mux.ServeHTTP(authRec, httptest.NewRequest(http.MethodGet, authURL, nil))
	if authRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from /oidc/authorize, got %d (%s)", authRec.Code, authRec.Body.String())
	}
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "state-1" {
		t.Fatalf("unexpected authorize redirect: %s", loc)
	}

	// 4. Token exchange (client_secret_basic)
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, oidcTokenPath, strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth(clientID, clientSecret)
	tokRec := httptest.NewRecorder()
	mux.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)
	idToken, _ := tokResp["id_token"].(string)
	accessToken, _ := tokResp["access_token"].(string)
	refreshToken, _ := tokResp["refresh_token"].(string)
	if idToken == "" || accessToken == "" || refreshToken == "" {
		t.Fatalf("missing tokens in response: %+v", tokResp)
	}

	// Verify ID token signature via Signer/JWKS AND confirm VerifyAccessToken rejects it (purpose isolation!)
	if _, err := jwtpkg.VerifyPurposeToken(idToken, signer, "", clientID, true, oidcPurposeID); err != nil {
		t.Fatalf("VerifyPurposeToken(id_token): %v", err)
	}
	if _, err := jwtpkg.VerifyAccessToken(idToken, signer, "", "", false); err == nil {
		t.Fatal("expected VerifyAccessToken to reject oidc_id token")
	}
	if _, err := jwtpkg.VerifyAccessToken(accessToken, signer, "", "", false); err == nil {
		t.Fatal("expected VerifyAccessToken to reject oidc_access token")
	}

	// 5. UserInfo returns email, preferred_username, role, groups
	uiReq := httptest.NewRequest(http.MethodGet, oidcUserInfoPath, nil)
	uiReq.Header.Set("Authorization", "Bearer "+accessToken)
	uiRec := httptest.NewRecorder()
	mux.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK {
		t.Fatalf("userinfo status = %d (%s)", uiRec.Code, uiRec.Body.String())
	}
	var uiResp map[string]any
	_ = json.Unmarshal(uiRec.Body.Bytes(), &uiResp)
	if uiResp["sub"] != user.ID || uiResp["email"] != "alice@example.com" || uiResp["preferred_username"] != "alice" {
		t.Fatalf("unexpected userinfo response: %+v", uiResp)
	}

	// 6. Code replay must fail AND revoke the refresh token minted from that code
	replayReq := httptest.NewRequest(http.MethodPost, oidcTokenPath, strings.NewReader(form.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayReq.SetBasicAuth(clientID, clientSecret)
	replayRec := httptest.NewRecorder()
	mux.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on code replay, got %d", replayRec.Code)
	}

	// Confirm the refresh token was revoked by the code replay
	rtForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	rtReq := httptest.NewRequest(http.MethodPost, oidcTokenPath, strings.NewReader(rtForm.Encode()))
	rtReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rtReq.SetBasicAuth(clientID, clientSecret)
	rtRec := httptest.NewRecorder()
	mux.ServeHTTP(rtRec, rtReq)
	if rtRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for refresh token revoked after code replay, got %d", rtRec.Code)
	}
}
