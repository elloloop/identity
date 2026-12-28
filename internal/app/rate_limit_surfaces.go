package app

import (
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// rateLimitSurfaces is the customer-facing surface each limit's tag belongs
// to: the per-address limit a project may tighten for its own callers
// (rate_limits.<surface>_per_ip). Each surface's operator ceiling is the limit
// its tags are built with in buildRateLimits (GATEWAY_RATE_LIMIT_<SURFACE>_PER_IP).
// A tag not listed here is budgeted by the operator alone: bootstrap, SCIM,
// the OpenID Connect token endpoint, non-human identities, the directory and
// the other surfaces customers never see.
var rateLimitSurfaces = map[string]service.RateLimitSurface{
	"guardian":                   service.RateLimitSurfaceLogin,
	"guardian_manage":            service.RateLimitSurfaceLogin,
	"login":                      service.RateLimitSurfaceLogin,
	"dob_completion":             service.RateLimitSurfaceLogin,
	"password_change_completion": service.RateLimitSurfaceLogin,
	"passkey_register":           service.RateLimitSurfaceLogin,
	"consent_grant":              service.RateLimitSurfaceLogin,
	"oauth_begin":                service.RateLimitSurfaceLogin,
	"native_oauth":               service.RateLimitSurfaceLogin,
	"passkey_begin":              service.RateLimitSurfaceLogin,
	"qr_initiate":                service.RateLimitSurfaceLogin,
	"ways_find":                  service.RateLimitSurfaceLogin,
	"proof_begin":                service.RateLimitSurfaceLogin,
	"oauth_finish":               service.RateLimitSurfaceLogin,
	"passkey_finish":             service.RateLimitSurfaceLogin,

	"signup":                    service.RateLimitSurfaceSignup,
	"passkey_signup":            service.RateLimitSurfaceSignup,
	"anonymous_signin":          service.RateLimitSurfaceSignup,
	"anonymous_upgrade":         service.RateLimitSurfaceSignup,
	"managed_child_create":      service.RateLimitSurfaceSignup,
	"non_human_identity_create": service.RateLimitSurfaceSignup,
	"tenant_create":             service.RateLimitSurfaceSignup,
	"project_create":            service.RateLimitSurfaceSignup,
	"passkey_signup_finish":     service.RateLimitSurfaceSignup,
	"program_token_create":      service.RateLimitSurfaceSignup,

	"reset":              service.RateLimitSurfaceReset,
	"project_user_reset": service.RateLimitSurfaceReset,

	"verify":                 service.RateLimitSurfaceVerify,
	"project_email_delivery": service.RateLimitSurfaceVerify,
	"tenant_invitation_read": service.RateLimitSurfaceVerify,

	"program_ask":           service.RateLimitSurfacePasswordless,
	"recovery_email":        service.RateLimitSurfacePasswordless,
	"recovery_email_verify": service.RateLimitSurfacePasswordless,
	"admin_help":            service.RateLimitSurfacePasswordless,

	"phone_verify": service.RateLimitSurfacePhone,

	"assurance_challenge": service.RateLimitSurfaceAssurance,
	"assurance_issue":     service.RateLimitSurfaceAssurance,
	"assurance_refresh":   service.RateLimitSurfaceAssurance,

	"idv_begin": service.RateLimitSurfaceIDV,

	"tenant_invitation":     service.RateLimitSurfaceInvitation,
	"managed_address_check": service.RateLimitSurfaceInvitation,
	"project_user_invite":   service.RateLimitSurfaceInvitation,
}

// finishRateLimits gives each limit what is not part of its own definition: the
// surface its tag belongs to, so its project may tighten it, and the host-wide
// per-address ceiling that holds one address to a multiple of the limit's quota
// across all projects together.
func finishRateLimits(cfg *config.Config, limits []middleware.PathLimit) []middleware.PathLimit {
	hostWide := map[middleware.RateLimiter]middleware.RateLimiter{}
	for i := range limits {
		limits[i].Surface = rateLimitSurfaces[limits[i].Tag]
		limits[i].HostWide = hostWideLimiter(cfg, hostWide, limits[i].Limiter)
	}
	return limits
}

// hostWideLimiter is the host-wide counterpart of limiter, one per distinct
// limiter so limits that share a budget keep sharing it, or nil where the
// limiter is off. Its window is the limiter's.
func hostWideLimiter(cfg *config.Config, built map[middleware.RateLimiter]middleware.RateLimiter, limiter middleware.RateLimiter) middleware.RateLimiter {
	fixed, ok := limiter.(*middleware.FixedWindowLimiter)
	if !ok || fixed.Limit() <= 0 {
		return nil
	}
	if existing, found := built[limiter]; found {
		return existing
	}
	wide := middleware.NewFixedWindowLimiter(fixed.Window(), cfg.HostWideRateLimit(fixed.Limit()), 0)
	built[limiter] = wide
	return wide
}
