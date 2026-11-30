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
)

type recordedRefusals struct{ procedures []string }

func (r *recordedRefusals) RecordRefusedNonHumanIdentityCall(_ context.Context, _ string, procedure, _, _ string) {
	r.procedures = append(r.procedures, procedure)
}

// gateRequest runs a request whose verified claims are kind and role through
// AuthMiddleware and the gate, and reports the status and whether the
// handler ran.
func gateRequest(t *testing.T, procedure, kind, role string, refusals NonHumanIdentityRefusals) (int, bool) {
	t.Helper()
	keyRing, _ := newTestKeyRing(t)
	token, err := keyRing.SignAccessToken(context.Background(), jwtpkg.Claims{Sub: "id-1", Tenant: "tenant-1", Role: role, Kind: kind}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	handler := AuthMiddleware(keyRing, TokenTenants{Default: "tenant-1"}, "", false)(
		NonHumanIdentityGate(refusals)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })))
	req := httptest.NewRequest(http.MethodPost, procedure, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code, reached
}

// A non-human identity's token reaches its own calls and, by role, the
// calls a human of that role could make; every other call, exempt or not,
// refuses it before the handler runs, and is recorded. A human's token is
// never refused here.
func TestNonHumanIdentityGate_DefaultDeny(t *testing.T) {
	for _, c := range []struct {
		name, procedure, kind, role string
		refused                     bool
	}{
		{"own sessions", identityv1connect.IdentityServiceListMySessionsProcedure, service.UserKindAgent, service.RoleMember, false},
		{"logout, an exempt call", identityv1connect.IdentityServiceLogoutProcedure, service.UserKindAgent, service.RoleMember, false},
		{"renewal with a token beside it", identityv1connect.IdentityServiceRenewNonHumanIdentitySessionProcedure, service.UserKindAgent, service.RoleMember, false},
		{"tenant admin call, judged again by the service", identityv1connect.IdentityServiceSuspendTenantMemberProcedure, service.UserKindAgent, service.RoleMember, false},
		{"password change", identityv1connect.IdentityServiceChangePasswordProcedure, service.UserKindAgent, service.RoleMember, true},
		{"password login, an exempt call", identityv1connect.IdentityServicePasswordLoginProcedure, service.UserKindAgent, service.RoleMember, true},
		{"passkey registration", identityv1connect.IdentityServiceBeginPasskeyRegistrationProcedure, service.UserKindAgent, service.RoleAdmin, true},
		{"merge", identityv1connect.IdentityServiceMergeAccountsProcedure, service.UserKindAgent, service.RoleAdmin, true},
		{"a control over identities", identityv1connect.IdentityServiceAddNonHumanIdentityKeyProcedure, service.UserKindAgent, service.RoleAdmin, true},
		{"ownership transfer", identityv1connect.IdentityServiceTransferTenantOwnershipProcedure, service.UserKindAgent, service.RoleAdmin, true},
		{"a call added later", "/identity.v1.IdentityService/SomethingAddedLater", service.UserKindAgent, service.RoleAdmin, true},
		{"admin call as a member", identityv1connect.IdentityServiceListUsersProcedure, service.UserKindAgent, service.RoleMember, true},
		{"admin call as an admin", identityv1connect.IdentityServiceListUsersProcedure, service.UserKindAgent, service.RoleAdmin, false},
		{"a human's password change", identityv1connect.IdentityServiceChangePasswordProcedure, service.UserKindPerson, service.RoleMember, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			refusals := &recordedRefusals{}
			code, reached := gateRequest(t, c.procedure, c.kind, c.role, refusals)
			if c.refused {
				if code != http.StatusForbidden || reached || len(refusals.procedures) != 1 || refusals.procedures[0] != c.procedure {
					t.Fatalf("status %d, reached %v, recorded %v; want 403, unreached, recorded once", code, reached, refusals.procedures)
				}
				return
			}
			if !reached || len(refusals.procedures) != 0 {
				t.Fatalf("status %d, reached %v, recorded %v; want the handler and no record", code, reached, refusals.procedures)
			}
		})
	}
}

// A client cannot claim a kind or a role: the auth middleware deletes the
// headers it arrives with, so a human's token never reads as another kind.
func TestNonHumanIdentityGate_IgnoresClientSentHeaders(t *testing.T) {
	keyRing, _ := newTestKeyRing(t)
	reached := false
	handler := AuthMiddleware(keyRing, TokenTenants{Default: "tenant-1"}, "", false)(
		NonHumanIdentityGate(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = r.Header.Get(AuthenticatedKindHeader) == ""
		})))
	req := httptest.NewRequest(http.MethodPost, identityv1connect.IdentityServicePasswordLoginProcedure, nil)
	req.Header.Set(AuthenticatedKindHeader, service.UserKindAgent)
	req.Header.Set(AuthenticatedRoleHeader, service.RoleAdmin)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if !reached {
		t.Fatal("a client-sent kind reached the gate or the handler")
	}
}
