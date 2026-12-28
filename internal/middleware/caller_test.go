package middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

// callerHeaders are this server's own word on who calls.
var callerHeaders = []string{
	AuthenticatedUserIDHeader, AuthenticatedTenantHeader, AuthenticatedProjectHeader, AuthenticatedAuthTimeHeader,
	AuthenticatedSessionIDHeader, AuthenticatedAMRHeader, AuthenticatedRecoveryEmailIDHeader,
}

func callerTokens(t *testing.T, keys jwtpkg.KeyProvider, sessions *SessionCache) Tokens {
	t.Helper()
	return Tokens{
		Keys: keys, Audience: refusalAudience, RequireAudience: true, Sessions: sessions,
		Tenants: TokenTenants{Default: ttDefault, Selectable: newTenantLookup(), Logger: zap.NewNop()},
	}
}

// callerAsked sends one request through the middleware and returns it as the next handler got it.
func callerAsked(t *testing.T, tokens Tokens, bearer string, sent map[string]string) *http.Request {
	t.Helper()
	var got []*http.Request
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = append(got, r) })

	r := httptest.NewRequest(http.MethodPost, "/identity.v1.IdentityService/AnyCall", nil)
	r = r.WithContext(service.WithProjectScope(r.Context(), &service.ProjectScope{ProjectID: ttProject}))
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	for header, value := range sent {
		r.Header.Set(header, value)
	}
	answer := httptest.NewRecorder()
	CallerMiddleware(tokens)(next).ServeHTTP(answer, r)

	require.Len(t, got, 1, "the next handler runs once, whatever the token is")
	assert.Equal(t, http.StatusOK, answer.Code)
	return got[0]
}

// TestSetAuthHeaders: what a verified token says reaches the handlers, and what it does not say is no header.
func TestSetAuthHeaders(t *testing.T) {
	t.Parallel()
	reach := func(claims jwtpkg.Claims) (values []string) {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		setAuthHeaders(r, &claims)
		assert.LessOrEqual(t, len(r.Header), len(callerHeaders), "every header it writes is a known one")
		for _, header := range callerHeaders {
			values = append(values, r.Header.Get(header))
		}
		return values
	}
	assert.Equal(t, []string{"alice", "acme", "notes", "1767225600", "phone", "pwd otp", "spare-address"}, reach(jwtpkg.Claims{
		Sub: "alice", Tenant: "acme", Project: "notes", AuthTime: 1767225600, SID: "phone",
		AMR: []string{"pwd", "otp"}, RecoveryEmailID: "spare-address",
	}))
	assert.Equal(t, []string{"alice", "", "", "", "", "", ""}, reach(jwtpkg.Claims{Sub: "alice"}))
}

func TestCallerPassesEveryRequestOn(t *testing.T) {
	t.Parallel()
	signer := testSigner(t)
	live := NewSessionCache(verifiedSessions(), 0, time.Now, nil)
	unreadable := newStubLookup()
	unreadable.project(ttProject).err = errors.New("database down")

	for name, c := range map[string]struct {
		change   func(*jwtpkg.Claims)
		lifetime time.Duration
		none     bool
		bearer   string // In place of a token that is signed for the case.
		sessions *SessionCache

		refused refusal.Reason
		err     bool
		called  bool // Whether the handlers are told who calls.
	}{
		"no token":                {none: true, sessions: live},
		"a good token":            {sessions: live, called: true},
		"a token that ran out":    {lifetime: -time.Minute, sessions: live, refused: refusal.TokenExpired},
		"of a session that ended": {change: func(c *jwtpkg.Claims) { c.SID = "sid-ended" }, sessions: live, refused: refusal.SessionRevoked},
		"of another project":      {change: func(c *jwtpkg.Claims) { c.Project = "proj-beta" }, sessions: live, refused: refusal.TokenTenantRejected},
		"of an app":               {bearer: "oidca_c2VjcmV0", sessions: live, refused: refusal.TokenOfAProgram},
		"a session nobody can read": {
			sessions: NewSessionCache(unreadable, 0, time.Now, nil), err: true,
		},
		"a token to pick a company with": {change: func(c *jwtpkg.Claims) {
			c.Tenant, c.TenantRole, c.Opens, c.Purpose = ttDefault, "", "", jwtpkg.PurposePickTenant
		}, sessions: live},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			bearer := c.bearer
			if bearer == "" && !c.none {
				lifetime := c.lifetime
				if lifetime == 0 {
					lifetime = time.Hour
				}
				bearer = signRefusalToken(t, signer, verifiedClaims(c.change), lifetime)
			}

			r := callerAsked(t, callerTokens(t, signer, c.sessions), bearer, nil)

			found := VerifiedOf(r.Context())
			assert.Equal(t, c.refused, found.Refused)
			assert.Equal(t, c.err, found.Err != nil, "%v", found.Err)
			assert.Equal(t, !c.none && !c.err && c.refused == "", found.Claims != nil)
			if !c.called {
				for _, header := range callerHeaders {
					assert.Empty(t, r.Header.Get(header), header)
				}
				return
			}
			assert.Equal(t, "user-1", r.Header.Get(AuthenticatedUserIDHeader))
			assert.Equal(t, "sid-1", r.Header.Get(AuthenticatedSessionIDHeader))
			assert.Equal(t, ttProject, r.Header.Get(AuthenticatedProjectHeader))
			assert.Equal(t, "t-claimed", r.Header.Get(AuthenticatedTenantHeader))
		})
	}
}

func TestCallerLooksInTheProjectOfTheRequest(t *testing.T) {
	t.Parallel()
	signer := testSigner(t)
	bearer := signRefusalToken(t, signer, verifiedClaims(nil), time.Hour)
	tokens := callerTokens(t, signer, nil)

	r := httptest.NewRequest(http.MethodPost, callsAt+"AnyCall", nil)
	r.Header.Set("Authorization", "Bearer "+bearer)
	r = r.WithContext(service.WithProjectScope(r.Context(), &service.ProjectScope{ProjectID: "proj-beta"}))
	var found Verified
	CallerMiddleware(tokens)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		found = VerifiedOf(r.Context())
	})).ServeHTTP(httptest.NewRecorder(), r)
	assert.Equal(t, refusal.TokenProjectMismatch, found.Refused)
}

// A directory, an app and a program come with tokens of their own, and whoever answers them looks at those.
func TestCallerLooksOnlyAtCalls(t *testing.T) {
	t.Parallel()
	signer := testSigner(t)
	core, logs := observer.New(zapcore.DebugLevel)
	tokens := callerTokens(t, signer, nil)
	tokens.Tenants.Logger = zap.New(core)
	good := signRefusalToken(t, signer, verifiedClaims(nil), time.Hour)

	for _, path := range []string{SCIMPathPrefix + "tenants/t-claimed/Users", "/oidc/userinfo", "/oauth/revoke"} {
		for _, bearer := range []string{"the-token-of-a-directory", "oidca_c2VjcmV0", good} {
			r := httptest.NewRequest(http.MethodPost, path, nil)
			r.Header.Set("Authorization", "Bearer "+bearer)
			r.Header.Set(AuthenticatedUserIDHeader, "somebody else")
			var got *http.Request
			CallerMiddleware(tokens)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r })).
				ServeHTTP(httptest.NewRecorder(), r)
			require.NotNil(t, got, path)
			assert.Equal(t, Verified{}, VerifiedOf(got.Context()), path)
			assert.Equal(t, "Bearer "+bearer, got.Header.Get("Authorization"), path)
			assert.Empty(t, got.Header.Get(AuthenticatedUserIDHeader), path)
		}
	}
	assert.Zero(t, logs.Len(), "nobody was refused, so no line says so")
}

func TestCallerTakesNoHeaderOfTheClient(t *testing.T) {
	t.Parallel()
	signer := testSigner(t)
	tokens := callerTokens(t, signer, nil)
	sent := map[string]string{}
	for _, header := range callerHeaders {
		sent[header] = "somebody else"
	}

	for name, bearer := range map[string]string{
		"with no token":              "",
		"with a token that is none":  "not-a-token",
		"with one that ran out":      signRefusalToken(t, signer, verifiedClaims(nil), -time.Minute),
		"with a good one of oneself": signRefusalToken(t, signer, verifiedClaims(nil), time.Hour),
	} {
		r := callerAsked(t, tokens, bearer, sent)
		for _, header := range callerHeaders {
			assert.NotContains(t, r.Header.Values(header), "somebody else", "%s: %s", name, header)
		}
	}
}
