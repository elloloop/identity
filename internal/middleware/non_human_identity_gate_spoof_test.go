package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

// The gate takes a caller's kind and role from what the auth middleware
// verified and put in the request's context, never from a request header:
// a header is the client's to write, and any layer that forgot to clear it
// would hand the client the gate's decision. Whatever headers a request
// with no verified caller claims, the gate decides it exactly as it would
// without them: a guarded call is refused (the auth middleware did not run),
// an exempt call goes on.
func TestNonHumanIdentityGate_IgnoresIdentityHeaders(t *testing.T) {
	serve := func(procedure string, headers map[string]string) (int, bool) {
		reached := false
		gate := NonHumanIdentityGate(nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reached = true
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodPost, procedure, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		gate.ServeHTTP(rec, req)
		return rec.Code, reached
	}
	for name, headers := range map[string]map[string]string{
		"claims_a_human":              {"X-Authenticated-Kind": "person", "X-Authenticated-Role": "admin", AuthenticatedUserIDHeader: "nhi-1"},
		"claims_a_non_human_identity": {"X-Authenticated-Kind": "agent", "X-Authenticated-Role": "member", AuthenticatedUserIDHeader: "nhi-1"},
		"claims_a_non_human_admin":    {"X-Authenticated-Kind": "agent", "X-Authenticated-Role": "admin"},
		"claims_an_unknown_kind":      {"X-Authenticated-Kind": "robot"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, procedure := range []string{identityv1connect.IdentityServiceListUsersProcedure, identityv1connect.IdentityServicePasswordLoginProcedure} {
				wantCode, wantReached := serve(procedure, nil)
				if code, reached := serve(procedure, headers); code != wantCode || reached != wantReached {
					t.Fatalf("%s: the headers changed the gate's decision: %d/%v, without them %d/%v", procedure, code, reached, wantCode, wantReached)
				}
			}
		})
	}
}
