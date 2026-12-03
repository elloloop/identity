package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/service"
)

// The gate takes a caller's kind and role from what the auth middleware
// verified and put in the request's context, never from a request header:
// a header is the client's to write. Whatever identity headers a request
// carries, the gate decides as it would without them.
func TestNonHumanIdentityGate_IgnoresIdentityHeaders(t *testing.T) {
	spoofs := map[string]map[string]string{
		"claims_a_human_admin":        {"X-Authenticated-Kind": service.UserKindHuman, "X-Authenticated-Role": service.RoleAdmin},
		"claims_a_non_human_identity": {"X-Authenticated-Kind": service.UserKindNonHuman, "X-Authenticated-Role": service.RoleMember},
		"claims_an_unknown_kind":      {"X-Authenticated-Kind": "robot"},
	}
	human := &VerifiedCaller{Kind: service.UserKindHuman, Role: service.RoleMember}
	identity := &VerifiedCaller{Kind: service.UserKindNonHuman, Role: service.RoleMember}
	for _, tc := range []struct {
		name   string
		path   string
		caller *VerifiedCaller
	}{
		{"guarded_no_caller", identityv1connect.IdentityServiceListUsersProcedure, nil},
		{"guarded_human", identityv1connect.IdentityServiceUpdateProfileProcedure, human},
		{"guarded_identity", identityv1connect.IdentityServiceListUsersProcedure, identity},
		{"identity_own_call", identityv1connect.IdentityServiceGetCurrentUserProcedure, identity},
		{"exempt_no_caller", identityv1connect.IdentityServiceSignInNonHumanIdentityProcedure, nil},
	} {
		want := gateLetsThrough(t, tc.path, tc.caller, nil)
		for name, headers := range spoofs {
			if got := gateLetsThrough(t, tc.path, tc.caller, headers); got != want {
				t.Errorf("%s with headers that %s: let through = %v, without them %v", tc.name, name, got, want)
			}
		}
	}
}

// gateLetsThrough runs one request through the gate alone and reports
// whether it reached the handler.
func gateLetsThrough(t *testing.T, path string, caller *VerifiedCaller, headers map[string]string) bool {
	t.Helper()
	reached := false
	gate := NonHumanIdentityGate(nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, path, nil)
	if caller != nil {
		req = req.WithContext(WithVerifiedCaller(context.Background(), *caller))
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	gate.ServeHTTP(httptest.NewRecorder(), req)
	return reached
}
