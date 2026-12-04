package service

import (
	"net/url"
	"strings"

	"github.com/elloloop/identity/internal/config"
)

// projectProtocolOrigin is the origin a project serves a protocol on (OpenID
// Connect, SAML): https:// and its primary auth domain, or, for the default
// project with none, GATEWAY_JWT_ISSUER. It is never derived from the request,
// so a forged Host header changes nothing, and a project with no origin of
// its own never borrows another's: ok is false for it.
func projectProtocolOrigin(scope *ProjectScope, projectID string, cfg *config.Config) (origin string, ok bool) {
	if scope != nil && scope.PrimaryAuthDomain != "" {
		u := &url.URL{Scheme: "https", Host: scope.PrimaryAuthDomain}
		if strings.ContainsAny(scope.PrimaryAuthDomain, "/?#@\\ ") || u.Hostname() == "" {
			return "", false
		}
		return u.String(), true
	}
	if cfg.IsDefaultProject(projectID) && cfg.JWTIssuer != "" {
		return cfg.JWTIssuer, true
	}
	return "", false
}
