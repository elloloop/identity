package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

const refusalAudience = "https://identity.example.test"

// onlyRefusal returns the one refusal line logs holds, failing if there is not
// exactly one, with the fields it carries.
func onlyRefusal(t *testing.T, logs *observer.ObservedLogs, msg string) map[string]any {
	t.Helper()
	entries := logs.FilterMessage(msg).All()
	require.Len(t, entries, 1, "refusal lines: %v", logs.All())
	assert.Equal(t, zap.WarnLevel, entries[0].Level)
	return entries[0].ContextMap()
}

func requireNoSecrets(t *testing.T, fields map[string]any, secrets ...string) {
	t.Helper()
	for key, v := range fields {
		for _, secret := range secrets {
			if secret == "" {
				continue
			}
			assert.NotContains(t, fmt.Sprint(v), secret, "field %s must not carry a token", key)
		}
	}
}

func signRefusalToken(t *testing.T, s *jwttest.Signer, claims jwtpkg.Claims, lifetime time.Duration) string {
	t.Helper()
	token, err := s.SignAccessToken(context.Background(), claims, lifetime)
	require.NoError(t, err)
	return token
}

// Every way the auth middleware refuses a request logs one auth_refused line
// with a stable reason, whichever middleware judges it, naming the path and,
// when the token verified, whose it was, and never the token.
func TestAuthMiddleware_RefusalsAreLoggedWithTheirReason(t *testing.T) {
	signer := testSigner(t)
	lookup := newTenantLookup()
	failing := &fakeTenantLookup{err: errors.New("database down")}
	good := jwtpkg.Claims{Sub: "user-1", Project: ttProject, Tenant: "t-claimed", Audience: []string{refusalAudience}}
	other := good
	other.Audience = []string{"https://other.example.test"}
	ticket := good
	ticket.Purpose = "dob_completion"
	suspended := good
	suspended.Tenant = "t-suspended"
	selected := good
	selected.Tenant = "t-claimed"

	for name, c := range map[string]struct {
		token   string
		tenants *fakeTenantLookup
		reason  refusal.Reason
		status  int
		user    string
	}{
		"no token":              {"", lookup, refusal.MissingBearer, http.StatusUnauthorized, ""},
		"not a token":           {"not-a-token", lookup, refusal.TokenInvalid, http.StatusUnauthorized, ""},
		"expired":               {signRefusalToken(t, signer, good, -time.Second), lookup, refusal.TokenExpired, http.StatusUnauthorized, ""},
		"foreign audience":      {signRefusalToken(t, signer, other, time.Hour), lookup, refusal.TokenAudience, http.StatusUnauthorized, ""},
		"single-purpose ticket": {signRefusalToken(t, signer, ticket, time.Hour), lookup, refusal.TokenPurpose, http.StatusUnauthorized, ""},
		"suspended tenant":      {signRefusalToken(t, signer, suspended, time.Hour), lookup, refusal.TokenTenantRejected, http.StatusUnauthorized, "user-1"},
		"tenant not readable":   {signRefusalToken(t, signer, selected, time.Hour), failing, refusal.TokenTenantUnavailable, http.StatusServiceUnavailable, "user-1"},
	} {
		for kind, build := range map[string]func(TokenTenants) func(http.Handler) http.Handler{
			"plain": func(tt TokenTenants) func(http.Handler) http.Handler {
				return AuthMiddleware(signer, tt, refusalAudience, true)
			},
			"session": func(tt TokenTenants) func(http.Handler) http.Handler {
				return SessionAuthMiddleware(signer, tt, refusalAudience, true, NewSessionCache(newStubLookup(), 0, nil))
			},
		} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				core, logs := observer.New(zap.WarnLevel)
				mw := build(TokenTenants{Default: ttDefault, Selectable: c.tenants, Logger: zap.New(core)})
				called := &tenantCapture{}

				rec := serveWithToken(mw(called.handler()), ttPath, c.token)

				require.Equal(t, c.status, rec.Code)
				assert.False(t, called.called)
				fields := onlyRefusal(t, logs, refusal.MsgAuth)
				assert.Equal(t, string(c.reason), fields["reason"])
				assert.Equal(t, ttPath, fields["path"])
				if c.user != "" {
					assert.Equal(t, c.user, fields["user_id"])
					assert.Equal(t, ttProject, fields["project_id"])
				}
				requireNoSecrets(t, fields, c.token)
			})
		}
	}
}

// A session that has ended, or that cannot be read, is refused and logged
// with the session's owner.
func TestSessionAuthMiddleware_RefusalsNameTheSession(t *testing.T) {
	signer := testSigner(t)
	token := signRefusalToken(t, signer, jwtpkg.Claims{Sub: "user-1", SID: "sid-1", Project: ttProject, Tenant: ttDefault}, time.Hour)

	for name, c := range map[string]struct {
		setup  func(*stubLookup)
		reason refusal.Reason
		status int
	}{
		"session ended": {func(l *stubLookup) {
			l.put(&service.SessionRecord{SID: "sid-1", UserID: "user-1"})
			l.revoke("sid-1", 1)
		}, refusal.SessionRevoked, http.StatusUnauthorized},
		"session unknown": {func(*stubLookup) {}, refusal.SessionRevoked, http.StatusUnauthorized},
		"session unreadable": {func(l *stubLookup) {
			l.err = errors.New("database down")
		}, refusal.SessionUnavailable, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			core, logs := observer.New(zap.WarnLevel)
			lookup := newStubLookup()
			c.setup(lookup)
			mw := SessionAuthMiddleware(signer, TokenTenants{Default: ttDefault, Logger: zap.New(core)}, "", false, NewSessionCache(lookup, 0, nil))

			rec := serveWithToken(mw((&tenantCapture{}).handler()), ttPath, token)

			require.Equal(t, c.status, rec.Code)
			fields := onlyRefusal(t, logs, refusal.MsgAuth)
			assert.Equal(t, string(c.reason), fields["reason"])
			assert.Equal(t, "user-1", fields["user_id"])
			assert.Equal(t, "sid-1", fields["session_id"])
			requireNoSecrets(t, fields, token)
		})
	}
}

// On a path that needs no token, a token that does not verify is not a
// refusal: the request goes on signed out, and nothing is logged.
func TestAuthMiddleware_ExemptPathLogsNoRefusal(t *testing.T) {
	signer := testSigner(t)
	core, logs := observer.New(zap.WarnLevel)
	mw := AuthMiddleware(signer, TokenTenants{Default: ttDefault, Logger: zap.New(core)}, "", false)

	rec := serveWithToken(mw((&tenantCapture{}).handler()), identityv1connect.IdentityServicePasswordLoginProcedure, "not-a-token")

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, logs.All())
}

func TestProjectScopeGuard_MismatchIsLoggedWithBothProjects(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	h := NewProjectScopeGuard(zap.New(core))(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	req := httptest.NewRequest(http.MethodPost, ttPath, nil)
	req.Header.Set(AuthenticatedProjectHeader, "proj-b")
	req.Header.Set(AuthenticatedUserIDHeader, "user-1")
	req.Header.Set(AuthenticatedTenantHeader, "t-1")
	req = req.WithContext(service.WithProjectScope(req.Context(), &service.ProjectScope{ProjectID: "proj-a"}))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code)
	fields := onlyRefusal(t, logs, refusal.MsgAuth)
	assert.Equal(t, string(refusal.TokenProjectMismatch), fields["reason"])
	assert.Equal(t, "proj-a", fields["project_id"])
	assert.Equal(t, "proj-b", fields["token_project_id"])
	assert.Equal(t, "user-1", fields["user_id"])
	assert.Equal(t, "t-1", fields["tenant_id"])
}

// The caller gate logs a refused call by its reason: a non-human identity on a
// call it may not make, and a call that needed a verified caller and had none.
func TestNonHumanIdentityGate_RefusalsAreLogged(t *testing.T) {
	t.Run("call not allowed", func(t *testing.T) {
		core, logs := observer.New(zap.WarnLevel)
		keyRing, _ := newTestKeyRing(t)
		token := signRefusalToken(t, keyRing, jwtpkg.Claims{Sub: "id-1", Tenant: "tenant-1", Project: ttProject, Role: service.RoleMember, Kind: service.UserKindNonHuman}, time.Hour)
		handler := AuthMiddleware(keyRing, TokenTenants{Default: "tenant-1"}, "", false)(
			NonHumanIdentityGate(&recordedRefusals{}, zap.New(core))(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))

		rec := serveWithToken(handler, identityv1connect.IdentityServiceChangePasswordProcedure, token)

		require.Equal(t, http.StatusForbidden, rec.Code)
		fields := onlyRefusal(t, logs, refusal.MsgAuth)
		assert.Equal(t, string(refusal.CallNotAllowed), fields["reason"])
		assert.Equal(t, identityv1connect.IdentityServiceChangePasswordProcedure, fields["path"])
		assert.Equal(t, "id-1", fields["user_id"])
		requireNoSecrets(t, fields, token)
	})
	t.Run("caller unverified", func(t *testing.T) {
		core, logs := observer.New(zap.WarnLevel)
		handler := NonHumanIdentityGate(nil, zap.New(core))(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, identityv1connect.IdentityServiceChangePasswordProcedure, nil))

		require.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, string(refusal.CallerUnverified), onlyRefusal(t, logs, refusal.MsgAuth)["reason"])
	})
}
