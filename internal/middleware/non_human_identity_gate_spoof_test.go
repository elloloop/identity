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
// would hand the client the gate's decision. A request whose context holds
// no verified caller passes the gate, whatever its headers claim; the auth
// middleware, not the gate, decides whether such a request may go on.
func TestNonHumanIdentityGate_IgnoresIdentityHeaders(t *testing.T) {
	for name, headers := range map[string]map[string]string{
		"claims_a_non_human_identity": {"X-Authenticated-Kind": "agent", "X-Authenticated-Role": "member", AuthenticatedUserIDHeader: "nhi-1"},
		"claims_a_non_human_admin":    {"X-Authenticated-Kind": "agent", "X-Authenticated-Role": "admin"},
		"claims_an_unknown_kind":      {"X-Authenticated-Kind": "robot"},
	} {
		t.Run(name, func(t *testing.T) {
			reached := false
			gate := NonHumanIdentityGate(nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodPost, identityv1connect.IdentityServiceListUsersProcedure, nil)
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			gate.ServeHTTP(rec, req)
			if !reached {
				t.Fatalf("the gate decided on client headers alone: %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}
