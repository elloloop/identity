package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/service"
)

// A non-human identity's access token reaches only the calls listed here;
// every other call, and any call added later, refuses it before its handler
// runs (ADR-0025). The list is the identity's own calls, and the calls a
// human of the same role could make, whose services judge that role again:
// an admin's only while the token's role is admin (which it is only while the
// project's allow_admin_roles is on), and a tenant admin's, which the
// membership service holds to what a non-human identity may do in a tenant.

// nonHumanIdentityOwnProcedures are a non-human identity's own calls.
var nonHumanIdentityOwnProcedures = []string{
	identityv1connect.IdentityServiceGetCurrentUserProcedure,
	identityv1connect.IdentityServiceListMySessionsProcedure,
	identityv1connect.IdentityServiceLogoutProcedure,
	identityv1connect.IdentityServiceRevokeSessionProcedure,
	identityv1connect.IdentityServiceRevokeAllSessionsProcedure,
	identityv1connect.IdentityServiceListMyTenantsProcedure,
	// An assertion alone authenticates these; a token beside it is ignored.
	identityv1connect.IdentityServiceSignInNonHumanIdentityProcedure,
	identityv1connect.IdentityServiceRenewNonHumanIdentitySessionProcedure,
	identityv1connect.IdentityServiceRotateNonHumanIdentityKeyProcedure,
}

// nonHumanIdentityAdminProcedures are a project admin's calls, open to a
// non-human identity whose token's role is admin.
var nonHumanIdentityAdminProcedures = []string{
	identityv1connect.IdentityServiceInviteUserProcedure,
	identityv1connect.IdentityServiceCreateUserProcedure,
	identityv1connect.IdentityServiceListUsersProcedure,
	identityv1connect.IdentityServiceGetUserProcedure,
	identityv1connect.IdentityServiceUpdateUserProcedure,
	identityv1connect.IdentityServiceDeactivateUserProcedure,
	identityv1connect.IdentityServiceReactivateUserProcedure,
	identityv1connect.IdentityServiceDeleteUserProcedure,
	identityv1connect.IdentityServiceSetUserQuotaProcedure,
	identityv1connect.IdentityServiceResetUserPasswordProcedure,
	identityv1connect.IdentityServiceCreateGroupProcedure,
	identityv1connect.IdentityServiceUpdateGroupProcedure,
	identityv1connect.IdentityServiceDeleteGroupProcedure,
	identityv1connect.IdentityServiceListGroupsProcedure,
	identityv1connect.IdentityServiceAddGroupMemberProcedure,
	identityv1connect.IdentityServiceRemoveGroupMemberProcedure,
	identityv1connect.IdentityServiceListGroupMembersProcedure,
}

// nonHumanIdentityTenantAdminProcedures are a tenant owner's or admin's
// calls on members and invitations. The membership service admits a
// non-human identity to them only as a tenant admin, never over another
// non-human identity, and never to move the tenant's ownership.
var nonHumanIdentityTenantAdminProcedures = []string{
	identityv1connect.IdentityServiceListTenantMembersProcedure,
	identityv1connect.IdentityServiceRemoveTenantMemberProcedure,
	identityv1connect.IdentityServiceSuspendTenantMemberProcedure,
	identityv1connect.IdentityServiceRestoreTenantMemberProcedure,
	identityv1connect.IdentityServiceSetTenantMemberRoleProcedure,
	identityv1connect.IdentityServiceCreateTenantInvitationProcedure,
	identityv1connect.IdentityServiceListTenantInvitationsProcedure,
	identityv1connect.IdentityServiceRevokeTenantInvitationProcedure,
}

var (
	nonHumanIdentityAnyRole  = procedureSet(nonHumanIdentityOwnProcedures, nonHumanIdentityTenantAdminProcedures)
	nonHumanIdentityAdminSet = procedureSet(nonHumanIdentityAdminProcedures)
)

func procedureSet(lists ...[]string) map[string]bool {
	set := make(map[string]bool)
	for _, list := range lists {
		for _, p := range list {
			set[p] = true
		}
	}
	return set
}

// NonHumanIdentityMayCall reports whether a non-human identity whose role is
// role may make the call procedure names. Every transport asks it: the HTTP
// middleware from the verified token, the native gRPC bridge from the
// account.
func NonHumanIdentityMayCall(procedure, role string) bool {
	if nonHumanIdentityAnyRole[procedure] {
		return true
	}
	return nonHumanIdentityAdminSet[procedure] && strings.EqualFold(role, service.RoleAdmin)
}

// NonHumanIdentityRefusals records a non-human identity's token refused on
// a call it may not make. service.AuthService is one.
type NonHumanIdentityRefusals interface {
	RecordRefusedNonHumanIdentityCall(ctx context.Context, identityID, procedure, ip, userAgent string)
}

// NonHumanIdentityGate refuses, with 403 and an audit record, a request
// whose verified token is a non-human identity's on a call it may not make
// (NonHumanIdentityMayCall), before the handler reads anything of it. It runs
// inside the auth middleware, which sets the verified kind and role; a
// request with no verified token, or a human's, passes.
func NonHumanIdentityGate(refusals NonHumanIdentityRefusals) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(AuthenticatedKindHeader) == service.UserKindAgent &&
				!NonHumanIdentityMayCall(r.URL.Path, r.Header.Get(AuthenticatedRoleHeader)) {
				if refusals != nil {
					refusals.RecordRefusedNonHumanIdentityCall(r.Context(), r.Header.Get(AuthenticatedUserIDHeader), r.URL.Path, r.Header.Get(ClientIPHeader), r.UserAgent())
				}
				w.Header().Set("Content-Type", "application/json")
				http.Error(w, `{"code":"permission_denied","message":"A non-human identity may not make this call"}`, http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
