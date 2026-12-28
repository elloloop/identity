package service

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	defaultOIDCSignInMaxAgeSeconds = 300
	minOIDCSignInMaxAgeSeconds     = 60
	maxOIDCSignInMaxAgeSeconds     = 3600

	// MinOIDCAccessTokenSeconds and MaxOIDCAccessTokenSeconds bound how long
	// an app's access token lasts, and DefaultOIDCAccessTokenSeconds is the
	// longest a project allows where it says nothing.
	MinOIDCAccessTokenSeconds     = 60
	MaxOIDCAccessTokenSeconds     = 86400
	DefaultOIDCAccessTokenSeconds = 3600

	// maxOIDCSignInPageLen bounds the address of a project's own sign-in page.
	maxOIDCSignInPageLen = 2048
	// oidcRequestParam is the parameter that names an app's request to the
	// page that asks a person about it.
	oidcRequestParam = "request_id"
)

// ProjectOIDCProviderConfig is a project's oidc_provider section: whether
// the project is an OpenID Connect provider for its registered relying
// parties, how recent a human's sign-in must be for one to be signed in to,
// the longest access token a client may be given, and the page of the
// project's own, if any, that asks a person about an app. The server's
// GATEWAY_OIDC_PROVIDER_ENABLED must be on as well. Every project opts in
// with its own section, the default project included.
type ProjectOIDCProviderConfig struct {
	Enabled               bool `json:"enabled,omitempty"`
	SignInMaxAgeSeconds   int  `json:"sign_in_max_age_seconds,omitempty"`
	MaxAccessTokenSeconds int  `json:"max_access_token_seconds,omitempty"`
	// SignInPage is the project's own page for an app's request, or empty
	// where this service's page asks.
	SignInPage string `json:"sign_in_page,omitempty"`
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
	if err := validateOIDCSignInPage(c.SignInPage); err != nil {
		return fmt.Errorf("%w: oidc_provider.sign_in_page %w", ErrInvalidArgument, err)
	}
	return nil
}

// validateOIDCSignInPage holds the address of a project's own sign-in page to
// one a person can be sent to with an app's request added. A refusal does not
// repeat the address.
func validateOIDCSignInPage(address string) error {
	if address == "" {
		return nil
	}
	if len(address) > maxOIDCSignInPageLen {
		return fmt.Errorf("must be at most %d bytes", maxOIDCSignInPageLen)
	}
	page, err := url.Parse(address)
	if err != nil {
		return errors.New("must be an https URL")
	}
	if page.Scheme != "https" || page.Hostname() == "" {
		return errors.New("must be an https URL with a host")
	}
	if page.User != nil || strings.Contains(address, "#") {
		return errors.New("must carry no userinfo and no fragment")
	}
	query, err := url.ParseQuery(page.RawQuery)
	if err != nil {
		return errors.New("has a query that cannot be read")
	}
	if query.Has(oidcRequestParam) {
		return fmt.Errorf("must have no %s in its query: that names the app's request", oidcRequestParam)
	}
	return nil
}

// SignInMaxAge returns how old a person's sign-in may be when it opens an app.
func (c ProjectOIDCProviderConfig) SignInMaxAge() time.Duration {
	return time.Duration(positiveOr(c.SignInMaxAgeSeconds, defaultOIDCSignInMaxAgeSeconds)) * time.Second
}

// MaxAccessToken returns the longest an app's access token may last, in
// seconds.
func (c ProjectOIDCProviderConfig) MaxAccessToken() int64 {
	return int64(positiveOr(c.MaxAccessTokenSeconds, DefaultOIDCAccessTokenSeconds))
}
