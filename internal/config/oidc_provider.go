package config

import (
	"errors"
	"fmt"
	"strings"
)

const (
	DefaultOIDCProviderPerIP      = 60
	DefaultOIDCProviderTokenPerIP = 30
	// OIDCClientIDPrefix begins every OpenID Connect client id, so no client
	// id can be the service's own audience.
	OIDCClientIDPrefix = "oidc_"
)

// ValidateOIDCProvider holds GATEWAY_OIDC_PROVIDER_ENABLED to what the
// provider needs, failing closed (ADR-0026). The postgres driver, because
// only it stores clients: on any other the provider would serve discovery
// and refuse every client. Session revocation, because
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
	if c.RepoDriver != "" && c.RepoDriver != "postgres" {
		return fmt.Errorf("config: %s needs %s=postgres, the only driver that stores OpenID Connect clients (got %q)", EnvOidcProviderEnabled, EnvRepoDriver, c.RepoDriver)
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
