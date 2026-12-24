package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	jwtpkg "github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// testSigner builds an in-memory signer for tests.
func testSigner(t *testing.T) *jwttest.Signer {
	t.Helper()
	return jwttest.NewSigner(t, "test-kid")
}

// testToken creates a valid signed access token for testing.
func testToken(t *testing.T, s *jwttest.Signer, sub string, expiry time.Duration) string {
	t.Helper()
	token, err := s.SignAccessToken(context.Background(), jwtpkg.Claims{
		Sub:    sub,
		Email:  "test@example.com",
		Name:   "Test User",
		Role:   "member",
		Tenant: "tenant-1",
	}, expiry)
	require.NoError(t, err)
	return token
}

// echoHandler is a simple handler that records whether it was called and what
// user-id header was set.
func echoHandler(called *bool, userID *string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*called = true
		*userID = r.Header.Get("X-Authenticated-User-Id")
		w.WriteHeader(http.StatusOK)
	})
}

// TestAuthMiddleware_OperatorRPCs_Exempt asserts every control-plane operator
// RPC bypasses JWT enforcement. Operator RPCs authenticate by the X-Admin-Secret
// header (or, for the bootstrap, self-secure), NOT a user JWT — a platform
// operator has no user token, so an omitted exempt entry would make the RPC
// unreachable. This guards against adding an operator RPC without exempting it.
func TestAuthMiddleware_OperatorRPCs_Exempt(t *testing.T) {
	kr := testSigner(t)
	operatorRPCs := []string{
		"AdminCreateProject",
		"AdminCreateProjectCredential",
		"AdminRevokeProjectCredential",
		"AdminAddProjectAuthDomain",
		"AdminClaimNativeProduct",
		"AdminReleaseNativeProduct",
		"AdminListNativeProducts",
		"AdminRotateProjectSAMLKey",
		"AddProjectAuthDomain",
		"VerifyProjectAuthDomain",
		"ListProjectAuthDomains",
		"SetPrimaryAuthDomain",
		"AdminCreateTenant",
		"AdminAddTenantAdmin",
		"AdminAddTenantMember",
		"AdminGetTenant",
		"AdminListTenants",
		"AdminSuspendTenant",
		"AdminRestoreTenant",
		"AdminRecoverTenantOwnership",
		"AdminRegisterTenantDomain",
		"AdminVerifyTenantDomain",
		"AdminListTenantDomains",
		"AdminCreateTenantInvitation",
		"UpsertLoginPolicy",
		"GetLoginPolicy",
		"DeleteLoginPolicy",
		"UpsertProjectConfig",
		"GetProjectConfig",
		"AdminDescribeProjectSettings",
		"AdminGetServerSettings",
		"AdminListProjects",
		"AdminSetProjectOAuthProvider",
		"AdminDeleteProjectOAuthProvider",
		"AdminListProjectOAuthProviders",
		"AdminSetProjectOAuthHostClient",
		"AdminDeleteProjectOAuthHostClient",
		"AdminSetProjectAssurance",
		"AdminGetProjectAssurance",
		"AdminAppointProjectOwner",
		"AdminListProjectMembers",
		"AdminRemoveProjectMember",
		"CreateFirstPlatformAdmin",
		"AdminGrantPlatformAdmin",
		"AdminRevokePlatformAdmin",
		"AdminListPlatformAdmins",
		"AdminRegisterResourceServer",
		"AdminListResourceServers",
		"AdminDeleteResourceServer",
		"AdminRotateResourceServerSecret",
	}
	for _, rpc := range operatorRPCs {
		t.Run(rpc, func(t *testing.T) {
			var called bool
			var userID string
			handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))
			req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/"+rpc, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assert.True(t, called, "operator RPC %s must be JWT-exempt", rpc)
			assert.Equal(t, http.StatusOK, rec.Code)
		})
	}
}

// The SCIM server authenticates with its own bearer token, so its root and
// subtree pass the JWT layer — and only those: a sibling path sharing the
// prefix string is still enforced.
func TestAuthMiddleware_SCIMPaths(t *testing.T) {
	kr := testSigner(t)
	for path, exempt := range map[string]bool{
		"/scim/v2":       true,
		"/scim/v2/":      true,
		"/scim/v2/Users": true,
		"/scim/v2x":      false,
		"/scim":          false,
	} {
		t.Run(path, func(t *testing.T) {
			var called bool
			var userID string
			handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			assert.Equal(t, exempt, called, "reached the handler without a JWT")
			if !exempt {
				assert.Equal(t, http.StatusUnauthorized, rec.Code)
			}
		})
	}
}

// The console page is a document a browser loads before anyone has signed
// in, so its path passes the JWT layer, and only its path: a sibling sharing
// the prefix string is still enforced, and so are the RPCs the page calls,
// which a signed-in console account makes with its own token.
func TestAuthMiddleware_ConsolePaths(t *testing.T) {
	kr := testSigner(t)
	for path, exempt := range map[string]bool{
		"/console":          true,
		"/console/":         true,
		"/console/anything": true,
		"/consolex":         false,
		"/identity.v1.IdentityService/CreateProject":                             false,
		"/identity.v1.IdentityService/ListMyProjects":                            false,
		"/identity.v1.IdentityService/GetProjectSettings":                        false,
		"/identity.v1.IdentityService/UpdateProjectSettings":                     false,
		"/identity.v1.IdentityService/ListProjectUsers":                          false,
		"/identity.v1.IdentityService/GetProjectUser":                            false,
		"/identity.v1.IdentityService/InviteProjectUser":                         false,
		"/identity.v1.IdentityService/DeactivateProjectUser":                     false,
		"/identity.v1.IdentityService/ReactivateProjectUser":                     false,
		"/identity.v1.IdentityService/DeleteProjectUser":                         false,
		"/identity.v1.IdentityService/SendProjectUserPasswordReset":              false,
		"/identity.v1.IdentityService/SetProjectUserRole":                        false,
		"/identity.v1.IdentityService/ListProjectNonHumanIdentities":             false,
		"/identity.v1.IdentityService/GetProjectNonHumanIdentity":                false,
		"/identity.v1.IdentityService/CreateProjectNonHumanIdentity":             false,
		"/identity.v1.IdentityService/UpdateProjectNonHumanIdentity":             false,
		"/identity.v1.IdentityService/DeactivateProjectNonHumanIdentity":         false,
		"/identity.v1.IdentityService/ReactivateProjectNonHumanIdentity":         false,
		"/identity.v1.IdentityService/DeleteProjectNonHumanIdentity":             false,
		"/identity.v1.IdentityService/TransferProjectNonHumanIdentity":           false,
		"/identity.v1.IdentityService/AddProjectNonHumanIdentityKey":             false,
		"/identity.v1.IdentityService/ListProjectNonHumanIdentityKeys":           false,
		"/identity.v1.IdentityService/RevokeProjectNonHumanIdentityKey":          false,
		"/identity.v1.IdentityService/ListProjectNonHumanIdentitySessions":       false,
		"/identity.v1.IdentityService/RevokeProjectNonHumanIdentitySessions":     false,
		"/identity.v1.IdentityService/SetProjectNonHumanIdentityRole":            false,
		"/identity.v1.IdentityService/SetProjectNonHumanIdentityAllowedNetworks": false,
		"/identity.v1.IdentityService/SuspendProjectNonHumanIdentities":          false,
		"/identity.v1.IdentityService/CreateProjectOIDCClient":                   false,
		"/identity.v1.IdentityService/GetProjectOIDCClient":                      false,
		"/identity.v1.IdentityService/ListProjectOIDCClients":                    false,
		"/identity.v1.IdentityService/UpdateProjectOIDCClient":                   false,
		"/identity.v1.IdentityService/RotateProjectOIDCClientSecret":             false,
		"/identity.v1.IdentityService/GetOIDCAuthorization":                      false,
		"/identity.v1.IdentityService/DecideOIDCAuthorization":                   false,
		"/oidc/authorize":                        true,
		"/oidc/token":                            true,
		"/oidc/userinfo":                         true,
		"/oidc/end-session":                      true,
		"/oidc/.well-known/openid-configuration": true,
		"/.well-known/openid-configuration":      false,
		"/oidc/anything":                         false,
	} {
		t.Run(path, func(t *testing.T) {
			var called bool
			var userID string
			handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			assert.Equal(t, exempt, called, "reached the handler without a JWT")
			if !exempt {
				assert.Equal(t, http.StatusUnauthorized, rec.Code)
			}
		})
	}
}

func TestAuthMiddleware_ExemptPath_NoToken_Passes(t *testing.T) {
	kr := testSigner(t)
	var called bool
	var userID string

	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))

	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/GetCurrentUser", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.True(t, called, "handler should have been called")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, userID, "user ID should not be set when no token is provided")
}

func TestAuthMiddleware_BeginOAuthLogin_ExemptNoToken_Passes(t *testing.T) {
	kr := testSigner(t)
	var called bool
	var userID string

	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))

	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/BeginOAuthLogin", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.True(t, called, "handler should have been called")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, userID)
}

func TestAuthMiddleware_NativeOAuthLogin_ExemptNoToken_Passes(t *testing.T) {
	kr := testSigner(t)
	var called bool
	var userID string

	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))

	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/NativeOAuthLogin", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.True(t, called, "handler should have been called without a Bearer token")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, userID)
}

func TestAuthMiddleware_ExemptPath_WithToken_InjectsUserID(t *testing.T) {
	kr := testSigner(t)
	token := testToken(t, kr, "user-42", 15*time.Minute)
	var called bool
	var userID string

	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))

	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/GetCurrentUser", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.True(t, called)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "user-42", userID)
}

func TestAuthMiddleware_ExemptPath_InvalidToken_StillPasses(t *testing.T) {
	kr := testSigner(t)
	var called bool
	var userID string

	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))

	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/RefreshToken", nil)
	req.Header.Set("Authorization", "Bearer invalid-token-here")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.True(t, called, "exempt path should pass even with invalid token")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, userID, "user ID should not be set for invalid token")
}

func TestAuthMiddleware_RequiredPath_NoToken_Returns401(t *testing.T) {
	kr := testSigner(t)
	var called bool
	var userID string

	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))

	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/UpdateProfile", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.False(t, called, "handler should NOT have been called")
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Body.String(), "Missing Authorization header")
}

func TestAuthMiddleware_RequiredPath_InvalidToken_Returns401(t *testing.T) {
	kr := testSigner(t)
	var called bool
	var userID string

	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))

	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/UpdateProfile", nil)
	req.Header.Set("Authorization", "Bearer not-a-real-token")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.False(t, called)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Body.String(), "Invalid or expired access token")
}

func TestAuthMiddleware_RequiredPath_ValidToken_InjectsUserID(t *testing.T) {
	kr := testSigner(t)
	token := testToken(t, kr, "user-99", 15*time.Minute)
	var called bool
	var userID string

	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))

	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/UpdateProfile", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.True(t, called)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "user-99", userID)
}

// A token carrying a project claim surfaces it as X-Authenticated-Project
// so the project-scope guard can cross-check it.
func TestAuthMiddleware_ValidToken_InjectsProject(t *testing.T) {
	kr := testSigner(t)
	token, err := kr.SignAccessToken(context.Background(), jwtpkg.Claims{
		Sub: "user-99", Email: "test@example.com", Role: "member",
		Tenant: "tenant-1", Project: "proj-xyz",
	}, 15*time.Minute)
	require.NoError(t, err)

	var gotProject string
	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProject = r.Header.Get(AuthenticatedProjectHeader)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/UpdateProfile", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	// An inbound spoofed header must be cleared before the verified one is set.
	req.Header.Set(AuthenticatedProjectHeader, "spoofed")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "proj-xyz", gotProject, "verified project claim must be surfaced")
}

func TestAuthMiddleware_RequiredPath_ExpiredToken_Returns401(t *testing.T) {
	kr := testSigner(t)
	// Create a token that has already expired (negative duration effectively means
	// expiry = now - 1s, which is in the past).
	token := testToken(t, kr, "user-expired", -1*time.Second)
	var called bool
	var userID string

	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))

	req := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/UpdateProfile", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.False(t, called)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Body.String(), "Invalid or expired access token")
}

func TestExtractBearerToken_Valid(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer my-token-123")

	got := extractBearerToken(req)
	assert.Equal(t, "my-token-123", got)
}

func TestExtractBearerToken_NoBearer(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{"empty", ""},
		{"basic auth", "Basic dXNlcjpwYXNz"},
		{"bearer lowercase", "bearer my-token"},
		{"no space", "BearerNoSpace"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			got := extractBearerToken(req)
			assert.Empty(t, got)
		})
	}
}

func TestAuthMiddleware_HealthPath_ExemptNoToken(t *testing.T) {
	kr := testSigner(t)
	var called bool
	var userID string

	handler := AuthMiddleware(kr, TokenTenants{}, "", false)(echoHandler(&called, &userID))

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	assert.True(t, called)
	assert.Equal(t, http.StatusOK, rec.Code)
}
