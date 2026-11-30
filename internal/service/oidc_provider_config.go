package service

import (
	"fmt"
	"time"
)

const (
	defaultOIDCSignInMaxAgeSeconds = 300
	minOIDCSignInMaxAgeSeconds     = 60
	maxOIDCSignInMaxAgeSeconds     = 3600
)

// ProjectOIDCProviderConfig is a project's oidc_provider section: whether
// the project is an OpenID Connect provider for its registered relying
// parties, how recent a human's sign-in must be for one to be signed in to,
// and the longest access token a client may be given. The server's
// GATEWAY_OIDC_PROVIDER_ENABLED must be on as well. The env-configured
// default project has no config_json; the server switch turns it on.
type ProjectOIDCProviderConfig struct {
	Enabled               bool `json:"enabled,omitempty"`
	SignInMaxAgeSeconds   int  `json:"sign_in_max_age_seconds,omitempty"`
	MaxAccessTokenSeconds int  `json:"max_access_token_seconds,omitempty"`
}

func oidcOutOfRange(field string, low, high, value int) error {
	return fmt.Errorf("%w: oidc_provider.%s must be between %d and %d, not %d", ErrInvalidArgument, field, low, high, value)
}

func (c ProjectOIDCProviderConfig) validate() error {
	if v := c.SignInMaxAgeSeconds; v != 0 && (v < minOIDCSignInMaxAgeSeconds || v > maxOIDCSignInMaxAgeSeconds) {
		return oidcOutOfRange("sign_in_max_age_seconds", minOIDCSignInMaxAgeSeconds, maxOIDCSignInMaxAgeSeconds, v)
	}
	if v := c.MaxAccessTokenSeconds; v != 0 && (v < MinOIDCAccessTokenSeconds || v > MaxOIDCAccessTokenSeconds) {
		return oidcOutOfRange("max_access_token_seconds", MinOIDCAccessTokenSeconds, MaxOIDCAccessTokenSeconds, v)
	}
	return nil
}

func (c ProjectOIDCProviderConfig) signInMaxAge() time.Duration {
	return time.Duration(positiveOr(c.SignInMaxAgeSeconds, defaultOIDCSignInMaxAgeSeconds)) * time.Second
}

func (c ProjectOIDCProviderConfig) maxAccessTokenSeconds() int64 {
	return int64(positiveOr(c.MaxAccessTokenSeconds, DefaultOIDCAccessTokenSeconds))
}

// oidcProviderConfig is the request's project's section; the zero value,
// off, when the request carries no project scope.
func oidcProviderConfig(scope *ProjectScope) ProjectOIDCProviderConfig {
	if scope == nil {
		return ProjectOIDCProviderConfig{}
	}
	return scope.OIDCProvider
}
