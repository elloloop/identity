package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// A non-human identity's token reaches its own calls and, by role, the
// calls a human of that role could make; every other call refuses it, and a
// human's token is never refused here.
func TestNonHumanIdentityGate_DefaultDeny(t *testing.T) {
	agent := func(role string) *jwtpkg.Claims {
		return &jwtpkg.Claims{Sub: "nhi-1", Kind: service.UserKindAgent, Role: role}
	}
	human := &jwtpkg.Claims{Sub: "u-1", Kind: service.UserKindPerson, Role: service.RoleMember}
	for _, c := range []struct {
		name      string
		procedure string
		claims    *jwtpkg.Claims
		refused   bool
	}{
		{"own sessions", identityv1connect.IdentityServiceListMySessionsProcedure, agent(service.RoleMember), false},
		{"logout", identityv1connect.IdentityServiceLogoutProcedure, agent(service.RoleMember), false},
		{"renewal with a token beside it", identityv1connect.IdentityServiceRenewNonHumanIdentitySessionProcedure, agent(service.RoleMember), false},
		{"tenant admin call, judged again by the service", identityv1connect.IdentityServiceSuspendTenantMemberProcedure, agent(service.RoleMember), false},
		{"password change", identityv1connect.IdentityServiceChangePasswordProcedure, agent(service.RoleMember), true},
		{"passkey registration", identityv1connect.IdentityServiceBeginPasskeyRegistrationProcedure, agent(service.RoleAdmin), true},
		{"merge", identityv1connect.IdentityServiceMergeAccountsProcedure, agent(service.RoleAdmin), true},
		{"a control over identities", identityv1connect.IdentityServiceAddNonHumanIdentityKeyProcedure, agent(service.RoleAdmin), true},
		{"ownership transfer", identityv1connect.IdentityServiceTransferTenantOwnershipProcedure, agent(service.RoleAdmin), true},
		{"an unknown or later call", "/identity.v1.IdentityService/SomethingAddedLater", agent(service.RoleAdmin), true},
		{"admin call as a member", identityv1connect.IdentityServiceListUsersProcedure, agent(service.RoleMember), true},
		{"admin call as an admin", identityv1connect.IdentityServiceListUsersProcedure, agent(service.RoleAdmin), false},
		{"a human's password change", identityv1connect.IdentityServiceChangePasswordProcedure, human, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			refused := refuseNonHumanIdentityCall(rec, c.procedure, c.claims, nil)
			if refused != c.refused {
				t.Fatalf("refused = %v, want %v", refused, c.refused)
			}
			if refused && rec.Code != http.StatusForbidden {
				t.Fatalf("status %d, want 403", rec.Code)
			}
		})
	}
}

func mintTokenWithKind(tb testing.TB, kr *jwttest.Signer, _ string, kind string) string {
	tb.Helper()
	tok, err := kr.SignAccessToken(context.Background(), jwtpkg.Claims{Sub: "nhi-1", Tenant: "tenant-1", Role: service.RoleMember, Kind: kind}, 5*time.Minute)
	if err != nil {
		tb.Fatalf("SignAccessToken: %v", err)
	}
	return tok
}

// The gate runs in the middleware, before the handler and before any input
// is read: an empty request on a refused call never reaches next.
func TestNonHumanIdentityGate_RunsBeforeTheHandler(t *testing.T) {
	keyRing, kid := newTestKeyRing(t)
	token := mintTokenWithKind(t, keyRing, kid, service.UserKindAgent)
	reached := false
	mw := AuthMiddleware(keyRing, TokenTenants{Default: "tenant-1"}, "", false)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	for _, procedure := range []string{identityv1connect.IdentityServiceChangePasswordProcedure, identityv1connect.IdentityServicePasswordLoginProcedure} {
		req := httptest.NewRequest(http.MethodPost, procedure, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || reached {
			t.Fatalf("%s: status %d, reached handler %v", procedure, rec.Code, reached)
		}
	}
}
