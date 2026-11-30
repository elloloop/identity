package config

import "errors"

const (
	DefaultOIDCProviderPerIP      = 60
	DefaultOIDCProviderTokenPerIP = 30
)

// ValidateOIDCProvider holds GATEWAY_OIDC_PROVIDER_ENABLED to what the
// provider needs, failing closed (ADR-0026). Session revocation, because
// every authorization is bound to the human's session and every access
// token dies with it. An HTTPS issuer origin, because it is the default
// project's issuer, which relying parties compare exactly. Rate limits that
// cannot be turned off, because the token endpoint authenticates secrets
// and codes. A zero budget selects the default.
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
	return c.requireHTTPSIssuerOrigin(EnvOidcProviderEnabled)
}
