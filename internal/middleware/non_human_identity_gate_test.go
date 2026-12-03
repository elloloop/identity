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
		NonHumanIdentityGate(refusals, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })))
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
		{"own sessions", identityv1connect.IdentityServiceListMySessionsProcedure, service.UserKindNonHuman, service.RoleMember, false},
		{"logout, an exempt call", identityv1connect.IdentityServiceLogoutProcedure, service.UserKindNonHuman, service.RoleMember, false},
		{"renewal with a token beside it", identityv1connect.IdentityServiceRenewNonHumanIdentitySessionProcedure, service.UserKindNonHuman, service.RoleMember, false},
		{"tenant admin call, judged again by the service", identityv1connect.IdentityServiceSuspendTenantMemberProcedure, service.UserKindNonHuman, service.RoleMember, false},
		{"password change", identityv1connect.IdentityServiceChangePasswordProcedure, service.UserKindNonHuman, service.RoleMember, true},
		{"password login, an exempt call", identityv1connect.IdentityServicePasswordLoginProcedure, service.UserKindNonHuman, service.RoleMember, true},
		{"passkey registration", identityv1connect.IdentityServiceBeginPasskeyRegistrationProcedure, service.UserKindNonHuman, service.RoleAdmin, true},
		{"merge", identityv1connect.IdentityServiceMergeAccountsProcedure, service.UserKindNonHuman, service.RoleAdmin, true},
		{"a merge of two accounts by an admin", identityv1connect.IdentityServiceMergeUsersProcedure, service.UserKindNonHuman, service.RoleAdmin, true},
		{"a control over identities", identityv1connect.IdentityServiceAddNonHumanIdentityKeyProcedure, service.UserKindNonHuman, service.RoleAdmin, true},
		{"ownership transfer", identityv1connect.IdentityServiceTransferTenantOwnershipProcedure, service.UserKindNonHuman, service.RoleAdmin, true},
		{"a call added later", "/identity.v1.IdentityService/SomethingAddedLater", service.UserKindNonHuman, service.RoleAdmin, true},
		{"admin call as a member", identityv1connect.IdentityServiceListUsersProcedure, service.UserKindNonHuman, service.RoleMember, true},
		{"admin call as an admin", identityv1connect.IdentityServiceListUsersProcedure, service.UserKindNonHuman, service.RoleAdmin, false},
		{"a password reset for another account, even as admin", identityv1connect.IdentityServiceResetUserPasswordProcedure, service.UserKindNonHuman, service.RoleAdmin, true},
		{"an invitation, even as admin", identityv1connect.IdentityServiceInviteUserProcedure, service.UserKindNonHuman, service.RoleAdmin, true},
		{"a human's password change", identityv1connect.IdentityServiceChangePasswordProcedure, service.UserKindHuman, service.RoleMember, false},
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

// Nothing a client sends decides the caller's kind: the gate reads it only
// from the context the auth middleware sets. A non-human identity's token
// with headers claiming a human is refused, on exempt and guarded calls.
func TestNonHumanIdentityGate_ForgedHeadersHaveNoEffect(t *testing.T) {
	for _, procedure := range []string{identityv1connect.IdentityServiceChangePasswordProcedure, identityv1connect.IdentityServicePasswordLoginProcedure} {
		keyRing, _ := newTestKeyRing(t)
		token, err := keyRing.SignAccessToken(context.Background(), jwtpkg.Claims{Sub: "id-1", Tenant: "tenant-1", Role: service.RoleMember, Kind: service.UserKindNonHuman}, 5*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		reached := false
		handler := AuthMiddleware(keyRing, TokenTenants{Default: "tenant-1"}, "", false)(
			NonHumanIdentityGate(nil, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })))
		req := httptest.NewRequest(http.MethodPost, procedure, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Authenticated-Kind", service.UserKindHuman)
		req.Header.Set("X-Authenticated-Role", service.RoleAdmin)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || reached {
			t.Fatalf("%s: status %d, reached %v; want 403", procedure, rec.Code, reached)
		}
	}
}

// A kind the server does not know is refused, and a guarded call that
// reaches the gate with no verified caller fails closed.
func TestNonHumanIdentityGate_UnknownKindAndMissingCallerAreRefused(t *testing.T) {
	refusals := &recordedRefusals{}
	if code, reached := gateRequest(t, identityv1connect.IdentityServiceListMySessionsProcedure, "robot", service.RoleMember, refusals); code != http.StatusForbidden || reached {
		t.Fatalf("unknown kind: status %d, reached %v", code, reached)
	}
	if code, reached := gateRequest(t, identityv1connect.IdentityServiceListMySessionsProcedure, "", service.RoleMember, nil); code == http.StatusForbidden || !reached {
		t.Fatalf("a human token minted before kinds: status %d, reached %v", code, reached)
	}
	reached := false
	handler := NonHumanIdentityGate(nil, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, identityv1connect.IdentityServiceChangePasswordProcedure, nil))
	if rec.Code != http.StatusForbidden || reached {
		t.Fatalf("guarded call without a verified caller: status %d, reached %v", rec.Code, reached)
	}
}
