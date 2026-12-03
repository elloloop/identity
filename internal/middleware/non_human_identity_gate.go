package middleware

import (
	"context"
	"net/http"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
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
// non-human identity whose token's role is admin. None issues or returns a
// credential, a link or a token for another account (an invitation, a
// temporary password, a reset): those stay a human's.
var nonHumanIdentityAdminProcedures = []string{
	identityv1connect.IdentityServiceListUsersProcedure,
	identityv1connect.IdentityServiceGetUserProcedure,
	identityv1connect.IdentityServiceUpdateUserProcedure,
	identityv1connect.IdentityServiceDeactivateUserProcedure,
	identityv1connect.IdentityServiceReactivateUserProcedure,
	identityv1connect.IdentityServiceDeleteUserProcedure,
	identityv1connect.IdentityServiceSetUserQuotaProcedure,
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

// CallerMayCall reports whether a caller of kind and role may make the call
// procedure names. It decides by kind, default-deny: a human's kind, or
// none (a human's token minted before tokens carried a kind), passes; a
// non-human identity's is held to NonHumanIdentityMayCall; any other kind,
// one this server does not know, is refused.
func CallerMayCall(kind, role, procedure string) bool {
	switch kind {
	case service.UserKindHuman, "":
		return true
	case service.UserKindNonHuman:
		return NonHumanIdentityMayCall(procedure, role)
	}
	return false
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

// verifiedCallerKey is the context key of the caller a verified token names.
// Unexported, so nothing but this package sets it: unlike a header, no
// client can send it.
type verifiedCallerKey struct{}

// VerifiedCaller is the kind and role a verified access token says its
// subject has.
type VerifiedCaller struct {
	Kind string
	Role string
}

// WithVerifiedCaller returns ctx carrying the caller a verified credential
// named. The auth middleware sets it from the token; the native gRPC bridge,
// whose host verifies the token, sets it from the account.
func WithVerifiedCaller(ctx context.Context, caller VerifiedCaller) context.Context {
	return context.WithValue(ctx, verifiedCallerKey{}, caller)
}

// VerifiedCallerFrom returns the caller a verified credential named, and
// whether the request carries one.
func VerifiedCallerFrom(ctx context.Context) (VerifiedCaller, bool) {
	caller, ok := ctx.Value(verifiedCallerKey{}).(VerifiedCaller)
	return caller, ok
}

// withVerifiedCaller is r with claims' caller in its context.
func withVerifiedCaller(r *http.Request, claims *jwtpkg.Claims) *http.Request {
	return r.WithContext(WithVerifiedCaller(r.Context(), VerifiedCaller{Kind: claims.Kind, Role: claims.Role}))
}

// NonHumanIdentityGate refuses, with 403, a request
// whose verified token is a non-human identity's on a call it may not make
// (NonHumanIdentityMayCall), before the handler reads anything of it. It
// reads the caller only from the context the auth middleware sets, never
// from a header. A call that needs a token and reaches the gate without a
// verified caller is refused: the auth middleware did not run before it.
// Each refusal is logged (refusal.MsgAuth), and one of a non-human identity's
// is also audited through refusals.
func NonHumanIdentityGate(refusals NonHumanIdentityRefusals, logger *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller, verified := VerifiedCallerFrom(r.Context())
			switch {
			case !verified && !isAuthExempt(r.URL.Path):
				logRefused(r, logger, refusal.CallerUnverified, nil)
				refuseCall(w)
				return
			case verified && !CallerMayCall(caller.Kind, caller.Role, r.URL.Path):
				refusal.Log(r.Context(), logger, refusal.MsgAuth, refusal.CallNotAllowed,
					refusal.Path(r.URL.Path), requestProjectField(r, nil), refusal.UserID(r.Header.Get(AuthenticatedUserIDHeader)),
					refusal.TenantID(r.Header.Get(AuthenticatedTenantHeader)), refusal.SessionID(r.Header.Get(AuthenticatedSessionIDHeader)))
				if refusals != nil {
					refusals.RecordRefusedNonHumanIdentityCall(r.Context(), r.Header.Get(AuthenticatedUserIDHeader), r.URL.Path, r.Header.Get(ClientIPHeader), r.UserAgent())
				}
				refuseCall(w)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func refuseCall(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	http.Error(w, `{"code":"permission_denied","message":"This caller may not make this call"}`, http.StatusForbidden)
}
