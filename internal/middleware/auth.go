package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

// SCIMPathPrefix is where the directories of companies call. Each comes with a token of its own, which is no JWT and
// which the directory looks at itself.
const SCIMPathPrefix = "/scim/v2/"

// ConsolePathPrefix is where the project console page is served, and
// consoleMountPath its bare root, which the mux redirects into it. The page
// is a static document a browser loads before anyone has signed in, so it
// carries no JWT; the RPCs it then calls are authenticated like any other.
const (
	ConsolePathPrefix = service.ConsolePagePath
)

// TenantLookup reads the status of a tenant of a project; "" when there is
// none. service.TenantStore satisfies it.
type TenantLookup interface {
	GetTenantStatus(ctx context.Context, projectID, tenantID string) (string, error)
}

// TokenTenants is the rule a verified token's "tenant" claim must meet.
//
// A token carries Default unless RefreshToken selected a tenant for it, in
// which case it carries that tenant's id. Such a token is accepted only while
// the tenant is a claimed tenant of the token's project, so suspending a
// tenant ends its tokens at their next request; ending a membership ends
// them at their next refresh, within one access-token lifetime.
type TokenTenants struct {
	// Default is the deployment's storage tenant (DefaultTenantID). Empty
	// disables the check: every tenant claim is accepted.
	Default string
	// Selectable resolves a selected tenant. nil accepts only Default.
	Selectable TenantLookup
	// Logger records the requests the auth middleware refuses
	// (refusal.MsgAuth) and a failed read of a selected tenant, which answers
	// the request 503; nil records nothing. The token itself is never logged.
	Logger *zap.Logger
}

var (
	// errTokenTenantRejected is a token whose tenant claim the rule refuses.
	errTokenTenantRejected = errors.New("token tenant not accepted")
	// errTokenTenantLookup is a failed read of a selected tenant: the token
	// may be good, so the request is answered as unavailable, not refused.
	errTokenTenantLookup = errors.New("token tenant lookup failed")
)

// accept applies the rule to verified claims.
func (t TokenTenants) accept(ctx context.Context, claims *jwtpkg.Claims) error {
	if t.Default == "" || claims.Tenant == t.Default {
		return nil
	}
	if t.Selectable == nil || claims.Tenant == "" || claims.Project == "" {
		return errTokenTenantRejected
	}
	status, err := t.Selectable.GetTenantStatus(ctx, claims.Project, claims.Tenant)
	if err != nil {
		if t.Logger != nil {
			t.Logger.Warn("token_tenant_lookup_failed",
				zap.String("project_id", claims.Project),
				zap.String("tenant_id", claims.Tenant),
				zap.Error(err),
			)
		}
		return fmt.Errorf("%w: %w", errTokenTenantLookup, err)
	}
	if status != service.TenantStatusClaimed {
		return errTokenTenantRejected
	}
	return nil
}

// AuthenticatedUserIDHeader carries the verified `sub` claim from the
// auth middleware to the Connect handler layer.
const AuthenticatedUserIDHeader = "X-Authenticated-User-Id"

// AuthenticatedTenantHeader carries the verified `tenant` claim from
// the auth middleware to the tenant-resolution middleware in
// mode=multi. The handler layer never reads it directly; it exists so
// resolution can cross-check the JWT-asserted tenant against the
// host-derived tenant without re-verifying the token.
const AuthenticatedTenantHeader = "X-Authenticated-Tenant"

// AuthenticatedProjectHeader carries the verified `project` claim from the
// auth middleware to the project-scope guard. The handler layer never
// reads it directly; it exists so the guard can cross-check the
// JWT-asserted project against the resolved project without re-verifying
// the token.
const AuthenticatedProjectHeader = "X-Authenticated-Project"

// AuthenticatedAuthTimeHeader carries the verified `auth_time` claim (epoch
// seconds of the sign-in that opened the session) to the handlers that need
// a recent sign-in. Absent when the token has none.
const AuthenticatedAuthTimeHeader = "X-Authenticated-Auth-Time"

const AuthenticatedSessionIDHeader = "X-Authenticated-Session-Id"

// AuthenticatedAMRHeader carries the verified `amr` claim, its values
// separated by spaces, to the handlers whose rules depend on how the
// session was opened. Absent when the token has none.
const AuthenticatedAMRHeader = "X-Authenticated-Amr"

// AuthenticatedRecoveryEmailIDHeader carries the verified
// `recovery_email_id` claim, the recovery email that opened the session, to
// the handlers that refuse such a session once its address is gone. Absent
// when the token has none.
const AuthenticatedRecoveryEmailIDHeader = "X-Authenticated-Recovery-Email-Id"

// setAuthHeaders writes the verified identity headers from claims. Only
// called after VerifyAccessToken succeeds, so the values are trusted.
func setAuthHeaders(r *http.Request, claims *jwtpkg.Claims) {
	r.Header.Set(AuthenticatedUserIDHeader, claims.Sub)
	if claims.SID != "" {
		r.Header.Set(AuthenticatedSessionIDHeader, claims.SID)
	}
	if claims.Tenant != "" {
		r.Header.Set(AuthenticatedTenantHeader, claims.Tenant)
	}
	if claims.Project != "" {
		r.Header.Set(AuthenticatedProjectHeader, claims.Project)
	}
	if claims.AuthTime > 0 {
		r.Header.Set(AuthenticatedAuthTimeHeader, strconv.FormatInt(claims.AuthTime, 10))
	}
	if len(claims.AMR) > 0 {
		r.Header.Set(AuthenticatedAMRHeader, strings.Join(claims.AMR, " "))
	}
	if claims.RecoveryEmailID != "" {
		r.Header.Set(AuthenticatedRecoveryEmailIDHeader, claims.RecoveryEmailID)
	}
}

// clearAuthHeaders removes any inbound copies of the identity headers so
// an external client cannot inject them to impersonate a user, tenant, or
// project.
func clearAuthHeaders(r *http.Request) {
	r.Header.Del(AuthenticatedUserIDHeader)
	r.Header.Del(AuthenticatedTenantHeader)
	r.Header.Del(AuthenticatedProjectHeader)
	r.Header.Del(AuthenticatedAuthTimeHeader)
	r.Header.Del(AuthenticatedSessionIDHeader)
	r.Header.Del(AuthenticatedAMRHeader)
	r.Header.Del(AuthenticatedRecoveryEmailIDHeader)
}

// extractBearerToken returns the token portion of an "Authorization: Bearer <token>"
// header, or an empty string if no such header is present.
func extractBearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return auth[7:]
	}
	return ""
}
