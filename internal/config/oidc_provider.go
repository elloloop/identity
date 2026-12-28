package config

import (
	"errors"
	"net/url"
	"strings"
)

const (
	DefaultOIDCProviderPerIP      = 60
	DefaultOIDCProviderTokenPerIP = 30
	// OIDCClientIDPrefix begins every OpenID Connect client id, so no client
	// id can be the service's own audience.
	OIDCClientIDPrefix = "oidc_"
	// maxIssuerBytes is the longest issuer a feature that builds addresses on it takes.
	maxIssuerBytes = 2048
)

// ValidateOIDCProvider holds GATEWAY_OIDC_PROVIDER_ENABLED to what the
// provider needs, failing closed (ADR-0026). Session revocation, because
// every authorization is bound to the human's session and every access
// token dies with it. An HTTPS issuer origin, because it is the default
// project's origin, and its having no path is what keeps every provider
// issuer, an origin and /oidc, from ever equalling the access tokens'. A required
// audience on the service's own access tokens that no client id can equal,
// because an ID token is signed by the same key and names its client in
// aud: a verifier that checks the audience can then never take one for an
// access token, whatever else it checks. Rate limits that cannot be turned
// off, because the token endpoint authenticates secrets and codes. A zero
// budget selects the default.
func (c *Config) ValidateOIDCProvider() error {
	if !c.OIDCProviderEnabled {
		return nil
	}
	if c.OIDCProviderPerIP == 0 {
		c.OIDCProviderPerIP = DefaultOIDCProviderPerIP
	}
	if c.OIDCProviderTokenPerIP == 0 {
		c.OIDCProviderTokenPerIP = DefaultOIDCProviderTokenPerIP
	}
	if c.OIDCProviderPerIP < 0 || c.OIDCProviderTokenPerIP < 0 {
		return errors.New("config: OpenID Connect rate limits cannot be disabled: " + EnvOidcProviderPerIp + " and " + EnvOidcProviderTokenPerIp + " must not be negative")
	}
	if c.RevocationMode != RevocationModeSession {
		return errors.New("config: " + EnvOidcProviderEnabled + " requires " + EnvRevocationMode + "=" + string(RevocationModeSession))
	}
	if strings.TrimSpace(c.JWTAudience) == "" || !c.JWTRequireAudience {
		return errors.New("config: " + EnvOidcProviderEnabled + " requires " + EnvJwtAudience + " and " + EnvJwtRequireAud + "=true, so that an ID token, whose audience is its client, is never taken for an access token")
	}
	if strings.HasPrefix(c.JWTAudience, OIDCClientIDPrefix) {
		return errors.New("config: " + EnvJwtAudience + " must not begin with " + OIDCClientIDPrefix + ", which begins every OpenID Connect client id")
	}
	return c.requireHTTPSIssuerOrigin(EnvOidcProviderEnabled)
}

// requireHTTPSIssuerOrigin refuses, for the feature that needs it, an issuer
// that is not an HTTPS origin: a relying party or resource compares the iss
// it is handed with this string exactly, and builds discovery and endpoint
// URLs on it.
func (c *Config) requireHTTPSIssuerOrigin(feature string) error {
	issuer, err := url.Parse(c.JWTIssuer)
	if err != nil || len(c.JWTIssuer) > maxIssuerBytes || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil || issuer.Path != "" || issuer.RawPath != "" || issuer.Opaque != "" || issuer.RawQuery != "" || issuer.ForceQuery || strings.Contains(c.JWTIssuer, "#") {
		return errors.New("config: " + feature + " requires " + EnvJwtIssuer + " to be an HTTPS origin without path, query, fragment or trailing slash")
	}
	return nil
}
