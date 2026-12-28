package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Identity is who signed in, as an Exchanger returns it after a successful
// code exchange. ProviderUserID is always authoritative. Email is so only
// where EmailVerified says it is.
type Identity struct {
	// ProviderUserID is the stable per-provider user identifier.
	// For OIDC providers this is the "sub" claim. For GitHub this is
	// the numeric user id (rendered as a string).
	ProviderUserID string

	// Email is the user's primary email address. Always lowercased. It is
	// empty where the provider gives none, which only a caller that set
	// ExchangeParams.AllowUnverifiedEmail gets to see.
	Email string

	// EmailVerified is true if the provider asserts the email is
	// verified. It is false only for a caller that set
	// ExchangeParams.AllowUnverifiedEmail; anybody else gets an error in
	// place of an Identity.
	EmailVerified bool

	// Name is the user's display name. May be empty.
	Name string

	// AvatarURL is a URL to the user's profile picture. May be empty.
	AvatarURL string

	// Provider is the provider key — "google", "microsoft", "github",
	// "apple", "x", or the key a generic OIDC provider is registered under.
	Provider string

	// OrganisationDomain is the domain, in lower case, of the organisation
	// that runs this account, where the provider vouches that the domain is
	// theirs. Empty for a private account, and where the provider says
	// nothing of it.
	OrganisationDomain string
}

// ExchangeParams contains the arguments for the OAuth token exchange.
type ExchangeParams struct {
	Code             string
	RedirectURI      string
	CodeVerifier     string // Optional PKCE code_verifier
	AppleUserPayload string // Optional form-post payload for Apple first-time login

	// AllowUnverifiedEmail returns an account also where the provider gives
	// no address for it, or one it does not vouch for. The caller then goes
	// by EmailVerified. Without it such a sign-in is an error.
	AllowUnverifiedEmail bool
}

// Exchanger swaps an OAuth authorization code for a verified user
// identity. Implementations are responsible for:
//
//  1. POSTing to the provider's token endpoint with client_id /
//     client_secret / code / redirect_uri.
//  2. Verifying the resulting ID token (OIDC providers) OR fetching
//     userinfo (non-OIDC providers like GitHub).
//  3. Returning a canonical Identity, with EmailVerified true unless the
//     caller set ExchangeParams.AllowUnverifiedEmail.
//
// Errors returned to callers are intentionally generic — they do not
// leak provider response bodies. Callers that need provider-specific
// debugging should inspect logs.
type Exchanger interface {
	Exchange(ctx context.Context, params ExchangeParams) (*Identity, error)
}

// Authorizer builds the provider authorization URL for the first half
// of the OAuth authorization-code flow.
type Authorizer interface {
	AuthorizationURL(ctx context.Context, redirectURI, state, codeChallenge string) (string, error)
}

// Common error sentinels. Callers (e.g. the service layer) can
// errors.Is against these to map to RPC error codes.
var (
	// ErrCodeExchangeFailed indicates the provider rejected our
	// token-endpoint POST or returned an unparseable response.
	ErrCodeExchangeFailed = errors.New("oauth: code exchange failed")

	// ErrIdentityVerification indicates the ID token signature, issuer,
	// audience, or expiry could not be validated.
	ErrIdentityVerification = errors.New("oauth: identity verification failed")

	// ErrEmailNotVerified indicates the provider returned an unverified
	// email; we refuse to log such users in.
	ErrEmailNotVerified = errors.New("oauth: provider reported email is not verified")

	// ErrStateValidation indicates the OAuth callback state could not be
	// validated against the server-minted state token.
	ErrStateValidation = errors.New("oauth: state validation failed")
)

// refuseUnvouched is the error for an account whose address the provider does not vouch for, or that has none, unless the
// caller allowed that. It does not name the address, as errors are logged.
func refuseUnvouched(allowed bool, email string, vouched bool) error {
	switch {
	case allowed:
		return nil
	case email == "":
		return fmt.Errorf("%w: missing email", ErrIdentityVerification)
	case !vouched:
		return fmt.Errorf("%w: the provider does not vouch for the address", ErrEmailNotVerified)
	}
	return nil
}

// normalEmail is an address as an Identity holds it.
func normalEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// defaultHTTPClient returns an http.Client suitable for talking to
// provider token / JWKS / userinfo endpoints. Conservative timeouts
// ensure a flaky provider can't stall a request indefinitely.
func defaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
	}
}
