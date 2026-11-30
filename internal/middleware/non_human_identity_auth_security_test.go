package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// nonHumanIdentityUnauthenticatedRPCs are the only calls of a non-human
// identity's that carry no access token (ADR-0025 §5, §6, §7): each presents
// a signed assertion instead, verified in its handler. Every other call of
// the feature acts on authority, so it needs a Bearer token.
var nonHumanIdentityUnauthenticatedRPCs = map[string]bool{
	"SignInNonHumanIdentity":       true,
	"RenewNonHumanIdentitySession": true,
	"RotateNonHumanIdentityKey":    true,
}

// identityServiceNonHumanIdentityPaths is the Connect path of every
// IdentityService call of the feature, read from the descriptor, so a call
// added later is held to the rule without anyone listing it here.
func identityServiceNonHumanIdentityPaths(t *testing.T) map[string]string {
	t.Helper()
	service := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService")
	if service == nil {
		t.Fatal("IdentityService is not in the descriptor")
	}
	paths := map[string]string{}
	methods := service.Methods()
	for i := range methods.Len() {
		name := string(methods.Get(i).Name())
		if strings.Contains(name, "NonHumanIdentit") {
			paths[name] = "/identity.v1.IdentityService/" + name
		}
	}
	if len(paths) == 0 {
		t.Fatal("no non-human identity calls in IdentityService")
	}
	return paths
}

func TestNonHumanIdentityRPCs_OnlySignInRenewAndRotateSkipTheBearer(t *testing.T) {
	paths := identityServiceNonHumanIdentityPaths(t)
	for name := range nonHumanIdentityUnauthenticatedRPCs {
		if _, ok := paths[name]; !ok {
			t.Errorf("%s is not an IdentityService call", name)
		}
	}
	for name, path := range paths {
		if got, want := isAuthExempt(path), nonHumanIdentityUnauthenticatedRPCs[name]; got != want {
			t.Errorf("%s: auth exempt = %v, want %v", name, got, want)
		}
	}
}

// Over the wire: a request with no Authorization header reaches the handler
// of the three assertion calls and is refused by the middleware for every
// other call, before any handler runs.
func TestNonHumanIdentityRPCs_RefuseAMissingBearerBeforeTheHandler(t *testing.T) {
	for name, path := range identityServiceNonHumanIdentityPaths(t) {
		t.Run(name, func(t *testing.T) {
			reached := false
			handler := AuthMiddleware(nil, TokenTenants{}, "", false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusOK)
			}))
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			handler.ServeHTTP(rec, req)
			if nonHumanIdentityUnauthenticatedRPCs[name] {
				if !reached {
					t.Fatalf("an assertion call was refused before its handler: %d %s", rec.Code, rec.Body.String())
				}
				return
			}
			if reached || rec.Code != http.StatusUnauthorized {
				t.Fatalf("reached the handler without a Bearer token: reached=%v status=%d", reached, rec.Code)
			}
		})
	}
}
