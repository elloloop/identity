package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/oidcprovider"
)

const (
	oidcAuthorizePath  = "/oidc/authorize"
	oidcTokenPath      = "/oidc/token" //nolint:gosec // Protocol route, never a credential.
	oidcUserInfoPath   = "/oidc/userinfo"
	oidcEndSessionPath = "/oidc/end-session"

	oidcPurposeID     = "oidc_id"
	oidcPurposeAccess = "oidc_access"
)

// oidcProviderHandler serves the inbound OpenID Connect 1.0 Identity Provider
// endpoints (/.well-known/openid-configuration, /oidc/authorize, /oidc/token,
// /oidc/userinfo, /oidc/end-session). Mounted only when GATEWAY_OIDC_PROVIDER_ENABLED
// is true; disabled deployments register no routes so every path returns 404.
type oidcProviderHandler struct {
	cfg       *config.Config
	repo      service.Repository
	groups    *service.GroupService
	signer    jwtpkg.Signer
	logger    *zap.Logger
	now       func() time.Time
	sessionFn func(r *http.Request) (string, bool)
}

func (h *oidcProviderHandler) register(mux *http.ServeMux) {
	if h.cfg == nil || !h.cfg.OIDCProviderEnabled {
		return
	}
	mux.HandleFunc(middleware.OIDCConfigurationPath, h.handleDiscovery)
	mux.HandleFunc(oidcAuthorizePath, h.handleAuthorize)
	mux.HandleFunc(oidcTokenPath, h.handleToken)
	mux.HandleFunc(oidcUserInfoPath, h.handleUserInfo)
	mux.HandleFunc(oidcEndSessionPath, h.handleEndSession)
}

func (h *oidcProviderHandler) clock() time.Time {
	if h.now != nil {
		return h.now().UTC()
	}
	return time.Now().UTC()
}

func (h *oidcProviderHandler) projectAndIssuer(r *http.Request) (string, string) {
	projectID := h.cfg.DefaultProjectID
	issuer := strings.TrimRight(h.cfg.JWTIssuer, "/")
	if scope := service.ProjectScopeFromContext(r.Context()); scope != nil {
		if scope.ProjectID != "" {
			projectID = scope.ProjectID
		}
		if scope.PrimaryAuthDomain != "" {
			issuer = "https://" + strings.TrimRight(scope.PrimaryAuthDomain, "/")
		}
	}
	if issuer == "" && r.Host != "" {
		scheme := "https"
		if r.TLS == nil && (strings.HasPrefix(r.Host, "localhost") || strings.HasPrefix(r.Host, "127.0.0.1")) {
			scheme = "http"
		}
		issuer = scheme + "://" + r.Host
	}
	return projectID, issuer
}

func (h *oidcProviderHandler) storeFor(projectID string) (oidcprovider.Store, service.Repository, bool) {
	scoped := h.repo.WithProject(projectID)
	store, ok := scoped.(oidcprovider.Store)
	return store, scoped, ok
}

func (h *oidcProviderHandler) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	_, issuer := h.projectAndIssuer(r)
	doc := map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + oidcAuthorizePath,
		"token_endpoint":                        issuer + oidcTokenPath,
		"userinfo_endpoint":                     issuer + oidcUserInfoPath,
		"jwks_uri":                              issuer + "/.well-known/jwks.json",
		"end_session_endpoint":                  issuer + oidcEndSessionPath,
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "groups", "offline_access"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
		"claims_supported":                      []string{"sub", "iss", "aud", "exp", "iat", "nonce", "email", "email_verified", "name", "preferred_username", "groups", "role"},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(doc)
}

func (h *oidcProviderHandler) currentUserID(r *http.Request) (string, bool) {
	if h.sessionFn != nil {
		return h.sessionFn(r)
	}
	if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
		claims, err := jwtpkg.VerifyAccessToken(strings.TrimPrefix(authz, "Bearer "), h.signer, "", h.cfg.JWTAudience, h.cfg.JWTRequireAudience)
		if err == nil && claims.Sub != "" {
			return claims.Sub, true
		}
	}
	if c, err := r.Cookie("identity_access_token"); err == nil && c.Value != "" {
		claims, err := jwtpkg.VerifyAccessToken(c.Value, h.signer, "", h.cfg.JWTAudience, h.cfg.JWTRequireAudience)
		if err == nil && claims.Sub != "" {
			return claims.Sub, true
		}
	}
	return "", false
}

func (h *oidcProviderHandler) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	projectID, issuer := h.projectAndIssuer(r)
	store, _, ok := h.storeFor(projectID)
	if !ok {
		http.Error(w, "oidc provider store unavailable", http.StatusServiceUnavailable)
		return
	}

	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	responseType := q.Get("response_type")
	state := q.Get("state")
	nonce := q.Get("nonce")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")
	scopes := strings.Fields(q.Get("scope"))

	client, err := store.GetOidcClient(r.Context(), clientID)
	if err != nil || client.IsRevoked() {
		http.Error(w, "invalid or revoked client_id", http.StatusBadRequest)
		return
	}
	if !oidcprovider.IsExactRedirectURIAllowed(client.RedirectURIs, redirectURI) {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	if responseType != "code" {
		redirectOAuthError(w, r, redirectURI, state, "unsupported_response_type", "only response_type=code is supported")
		return
	}
	if !slices.Contains(scopes, "openid") {
		redirectOAuthError(w, r, redirectURI, state, "invalid_scope", "scope must include openid")
		return
	}
	for _, sc := range scopes {
		if len(client.AllowedScopes) > 0 && !slices.Contains(client.AllowedScopes, sc) {
			redirectOAuthError(w, r, redirectURI, state, "invalid_scope", "requested scope is not allowed for client")
			return
		}
	}
	if client.RequirePKCE && (codeChallenge == "" || codeChallengeMethod != "S256") {
		redirectOAuthError(w, r, redirectURI, state, "invalid_request", "PKCE S256 is required")
		return
	}

	userID, loggedIn := h.currentUserID(r)
	if !loggedIn {
		returnTo := issuer + r.URL.RequestURI()
		http.Redirect(w, r, issuer+"/auth/?return_to="+url.QueryEscape(returnTo), http.StatusFound)
		return
	}

	if !client.SkipConsent {
		if _, err := store.GetOidcConsent(r.Context(), userID, clientID); err != nil {
			redirectOAuthError(w, r, redirectURI, state, "consent_required", "user consent required")
			return
		}
	}

	rawCode, err := oidcprovider.GenerateOpaqueToken()
	if err != nil {
		redirectOAuthError(w, r, redirectURI, state, "server_error", "code generation failed")
		return
	}
	now := h.clock()
	if err := store.CreateOidcAuthCode(r.Context(), &oidcprovider.AuthCode{
		CodeHash:            oidcprovider.HashToken(rawCode),
		ClientID:            clientID,
		UserID:              userID,
		RedirectURI:         redirectURI,
		Scopes:              scopes,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		Nonce:               nonce,
		ExpiresAtMs:         now.Add(60 * time.Second).UnixMilli(),
		CreatedAtMs:         now.UnixMilli(),
	}); err != nil {
		redirectOAuthError(w, r, redirectURI, state, "server_error", "failed to store authorization code")
		return
	}

	u, _ := url.Parse(redirectURI)
	vals := u.Query()
	vals.Set("code", rawCode)
	if state != "" {
		vals.Set("state", state)
	}
	u.RawQuery = vals.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (h *oidcProviderHandler) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	if err := r.ParseForm(); err != nil {
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	projectID, issuer := h.projectAndIssuer(r)
	store, scopedRepo, ok := h.storeFor(projectID)
	if !ok {
		writeOIDCTokenError(w, http.StatusServiceUnavailable, "server_error", "oidc provider store unavailable")
		return
	}

	clientID, clientSecret, hasBasic := r.BasicAuth()
	if hasBasic {
		if unescaped, err := url.QueryUnescape(clientID); err == nil {
			clientID = unescaped
		}
		if unescaped, err := url.QueryUnescape(clientSecret); err == nil {
			clientSecret = unescaped
		}
	} else {
		clientID = r.FormValue("client_id")
		clientSecret = r.FormValue("client_secret")
	}

	client, err := store.GetOidcClient(r.Context(), clientID)
	if err != nil || client.IsRevoked() {
		writeOIDCTokenError(w, http.StatusUnauthorized, "invalid_client", "unknown or revoked client")
		return
	}
	if client.ClientType == oidcprovider.ClientTypeConfidential {
		if !oidcprovider.VerifySecretHash(clientSecret, client.ClientSecretHash) {
			writeOIDCTokenError(w, http.StatusUnauthorized, "invalid_client", "invalid client secret")
			return
		}
	}

	switch r.FormValue("grant_type") {
	case "authorization_code":
		h.exchangeAuthCode(w, r, projectID, issuer, store, scopedRepo, client)
	case "refresh_token":
		h.exchangeRefreshToken(w, r, projectID, issuer, store, scopedRepo, client)
	default:
		writeOIDCTokenError(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code and refresh_token are supported")
	}
}

func (h *oidcProviderHandler) exchangeAuthCode(
	w http.ResponseWriter, r *http.Request, projectID, issuer string,
	store oidcprovider.Store, scopedRepo service.Repository, client *oidcprovider.Client,
) {
	rawCode := r.FormValue("code")
	redirectURI := r.FormValue("redirect_uri")
	verifier := r.FormValue("code_verifier")
	if rawCode == "" {
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_request", "missing code")
		return
	}

	now := h.clock()
	codeHash := oidcprovider.HashToken(rawCode)
	ac, err := store.ConsumeOidcAuthCode(r.Context(), codeHash, now.UnixMilli())
	if errors.Is(err, oidcprovider.ErrCodeAlreadyUsed) {
		_ = store.RevokeOidcTokensByAuthCode(r.Context(), codeHash, now.UnixMilli())
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_grant", "authorization code already used")
		return
	}
	if err != nil {
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
		return
	}
	if ac.ClientID != client.ClientID || ac.RedirectURI != redirectURI {
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_grant", "code binding mismatch")
		return
	}
	if ac.CodeChallenge != "" && !oidcprovider.VerifyPKCES256(verifier, ac.CodeChallenge) {
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}

	h.issueOIDCTokens(w, r.Context(), projectID, issuer, store, scopedRepo, client.ClientID, ac.UserID, ac.Scopes, ac.Nonce, codeHash)
}

func (h *oidcProviderHandler) exchangeRefreshToken(
	w http.ResponseWriter, r *http.Request, projectID, issuer string,
	store oidcprovider.Store, scopedRepo service.Repository, client *oidcprovider.Client,
) {
	rawRT := r.FormValue("refresh_token")
	if rawRT == "" {
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_request", "missing refresh_token")
		return
	}
	now := h.clock()
	rtHash := oidcprovider.HashToken(rawRT)
	rt, err := store.GetOidcRefreshToken(r.Context(), rtHash)
	if err != nil || rt.IsRevoked() || rt.IsExpired(now) || rt.ClientID != client.ClientID {
		writeOIDCTokenError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired refresh token")
		return
	}
	_ = store.RevokeOidcRefreshToken(r.Context(), rtHash, now.UnixMilli())
	h.issueOIDCTokens(w, r.Context(), projectID, issuer, store, scopedRepo, client.ClientID, rt.UserID, rt.Scopes, "", rt.AuthCode)
}

func (h *oidcProviderHandler) issueOIDCTokens(
	w http.ResponseWriter, ctx context.Context, projectID, issuer string,
	store oidcprovider.Store, scopedRepo service.Repository,
	clientID, userID string, scopes []string, nonce, codeHash string,
) {
	user, err := scopedRepo.GetUser(ctx, userID)
	if err != nil || user == nil {
		writeOIDCTokenError(w, http.StatusInternalServerError, "server_error", "user not found")
		return
	}
	var groupNames []string
	if h.groups != nil && slices.Contains(scopes, "groups") {
		groupNames, _ = h.groups.ListUserGroupNames(ctx, userID)
	}

	now := h.clock()
	idClaims := buildOIDCScopedClaims(user, groupNames, scopes)
	idClaims["iss"] = issuer
	idClaims["sub"] = user.ID
	idClaims["aud"] = clientID
	idClaims["iat"] = now.Unix()
	idClaims["exp"] = now.Add(15 * time.Minute).Unix()
	idClaims["purpose"] = oidcPurposeID
	if nonce != "" {
		idClaims["nonce"] = nonce
	}
	idToken, err := h.signer.SignClaims(ctx, idClaims)
	if err != nil {
		writeOIDCTokenError(w, http.StatusInternalServerError, "server_error", "failed to sign id_token")
		return
	}

	accessClaims := map[string]any{
		"iss":     issuer,
		"sub":     user.ID,
		"aud":     clientID,
		"tenant":  projectID,
		"scope":   strings.Join(scopes, " "),
		"purpose": oidcPurposeAccess,
		"iat":     now.Unix(),
		"exp":     now.Add(15 * time.Minute).Unix(),
	}
	accessToken, err := h.signer.SignClaims(ctx, accessClaims)
	if err != nil {
		writeOIDCTokenError(w, http.StatusInternalServerError, "server_error", "failed to sign access_token")
		return
	}

	resp := map[string]any{
		"access_token": accessToken,
		"id_token":     idToken,
		"token_type":   "Bearer",
		"expires_in":   900,
		"scope":        strings.Join(scopes, " "),
	}
	if slices.Contains(scopes, "offline_access") {
		if rawRT, err := oidcprovider.GenerateOpaqueToken(); err == nil {
			_ = store.CreateOidcRefreshToken(ctx, &oidcprovider.RefreshToken{
				TokenHash:   oidcprovider.HashToken(rawRT),
				ClientID:    clientID,
				UserID:      userID,
				Scopes:      scopes,
				AuthCode:    codeHash,
				ExpiresAtMs: now.Add(30 * 24 * time.Hour).UnixMilli(),
				CreatedAtMs: now.UnixMilli(),
			})
			resp["refresh_token"] = rawRT
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	_ = json.NewEncoder(w).Encode(resp)
}

func (h *oidcProviderHandler) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	authz := r.Header.Get("Authorization")
	if !strings.HasPrefix(authz, "Bearer ") {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "missing bearer token", http.StatusUnauthorized)
		return
	}
	rawToken := strings.TrimPrefix(authz, "Bearer ")
	claims, err := jwtpkg.VerifyPurposeToken(rawToken, h.signer, "", "", false, oidcPurposeAccess)
	if err != nil || claims.Sub == "" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "invalid access token", http.StatusUnauthorized)
		return
	}
	projectID := claims.Tenant
	if projectID == "" {
		projectID, _ = h.projectAndIssuer(r)
	}
	_, scopedRepo, ok := h.storeFor(projectID)
	if !ok {
		http.Error(w, "oidc provider store unavailable", http.StatusServiceUnavailable)
		return
	}
	user, err := scopedRepo.GetUser(r.Context(), claims.Sub)
	if err != nil || user == nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	scopes := extractScopeClaim(rawToken)
	var groupNames []string
	if h.groups != nil && slices.Contains(scopes, "groups") {
		groupNames, _ = h.groups.ListUserGroupNames(r.Context(), user.ID)
	}
	out := buildOIDCScopedClaims(user, groupNames, scopes)
	out["sub"] = user.ID
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

func (h *oidcProviderHandler) handleEndSession(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "identity_access_token",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})
	postLogout := r.URL.Query().Get("post_logout_redirect_uri")
	clientID := r.URL.Query().Get("client_id")
	if postLogout != "" && clientID != "" {
		projectID, _ := h.projectAndIssuer(r)
		if store, _, ok := h.storeFor(projectID); ok {
			if client, err := store.GetOidcClient(r.Context(), clientID); err == nil && !client.IsRevoked() {
				if oidcprovider.IsExactRedirectURIAllowed(client.PostLogoutURIs, postLogout) {
					http.Redirect(w, r, postLogout, http.StatusFound)
					return
				}
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func buildOIDCScopedClaims(user *service.User, groups, scopes []string) map[string]any {
	claims := map[string]any{}
	if slices.Contains(scopes, "email") {
		claims["email"] = user.Email
		claims["email_verified"] = user.EmailVerified
	}
	if slices.Contains(scopes, "profile") {
		username := user.Username
		if username == "" && strings.Contains(user.Email, "@") {
			username = strings.SplitN(user.Email, "@", 2)[0]
		}
		claims["preferred_username"] = username
		claims["name"] = user.Name
		claims["role"] = user.Role
	}
	if slices.Contains(scopes, "groups") {
		if groups == nil {
			groups = []string{}
		}
		claims["groups"] = groups
	}
	return claims
}

func extractScopeClaim(rawJWT string) []string {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return []string{"openid"}
	}
	raw, err := url.PathUnescape(parts[1])
	if err != nil {
		raw = parts[1]
	}
	// Standard base64url decode of JWT payload (signature already verified by VerifyPurposeToken).
	var payload struct {
		Scope string `json:"scope"`
	}
	if decoded, err := decodeRawURLBase64(raw); err == nil {
		_ = json.Unmarshal(decoded, &payload)
	}
	if payload.Scope == "" {
		return []string{"openid"}
	}
	return strings.Fields(payload.Scope)
}

func redirectOAuthError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, desc string) {
	u, _ := url.Parse(redirectURI)
	vals := u.Query()
	vals.Set("error", code)
	vals.Set("error_description", desc)
	if state != "" {
		vals.Set("state", state)
	}
	u.RawQuery = vals.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func writeOIDCTokenError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

func decodeRawURLBase64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}
