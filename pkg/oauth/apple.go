package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

const (
	appleAuthorizationURL = "https://appleid.apple.com/auth/authorize"
	appleTokenURL         = "https://appleid.apple.com/auth/token" //nolint:gosec // this is a public URL, not a credential
	appleJWKSURL          = "https://appleid.apple.com/auth/keys"
	appleIssuer           = "https://appleid.apple.com"
)

// AppleConfig configures an Apple Exchanger. ClientID, TeamID,
// KeyID, and PrivateKey are required.
type AppleConfig struct {
	ClientID   string
	TeamID     string
	KeyID      string
	PrivateKey string

	AuthorizationURL string
	TokenURL         string
	JWKSURL          string
	Issuer           string

	HTTPClient   *http.Client
	JWKSCacheTTL time.Duration
	Now          func() time.Time
}

type appleExchanger struct {
	cfg    AppleConfig
	client *http.Client
	jwks   *jwksCache

	mu          sync.Mutex
	parsedKey   jwk.Key
	cachedToken string
	tokenExp    time.Time
}

// NewApple returns an Exchanger that implements Sign-In with Apple.
func NewApple(cfg AppleConfig) Exchanger {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = defaultHTTPClient()
	}
	if cfg.JWKSCacheTTL == 0 {
		cfg.JWKSCacheTTL = time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.AuthorizationURL == "" {
		cfg.AuthorizationURL = appleAuthorizationURL
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = appleTokenURL
	}
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = appleJWKSURL
	}
	if cfg.Issuer == "" {
		cfg.Issuer = appleIssuer
	}
	return &appleExchanger{
		cfg:    cfg,
		client: cfg.HTTPClient,
		jwks:   newJWKSCache(cfg.JWKSURL, cfg.JWKSCacheTTL, cfg.HTTPClient),
	}
}

func (a *appleExchanger) clientSecret() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.cfg.Now()
	if a.cachedToken != "" && now.Before(a.tokenExp) {
		return a.cachedToken, nil
	}

	if a.parsedKey == nil {
		pkBytes := []byte(strings.TrimSpace(a.cfg.PrivateKey))
		if !strings.HasPrefix(string(pkBytes), "-----BEGIN") {
			// Try base64 decoding if it doesn't look like PEM
			dec, err := base64.StdEncoding.DecodeString(string(pkBytes))
			if err == nil {
				pkBytes = dec
			}
		}

		key, err := jwk.ParseKey(pkBytes, jwk.WithPEM(true))
		if err != nil {
			return "", fmt.Errorf("parse private key: %w", err)
		}
		if err := key.Set(jwk.KeyIDKey, a.cfg.KeyID); err != nil {
			return "", err
		}
		a.parsedKey = key
	}

	exp := now.Add(5 * time.Minute)
	tok, err := jwt.NewBuilder().
		Issuer(a.cfg.TeamID).
		IssuedAt(now).
		Expiration(exp).
		Audience([]string{a.cfg.Issuer}).
		Subject(a.cfg.ClientID).
		Build()
	if err != nil {
		return "", fmt.Errorf("build client secret: %w", err)
	}

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, a.parsedKey))
	if err != nil {
		return "", fmt.Errorf("sign client secret: %w", err)
	}

	a.cachedToken = string(signed)
	a.tokenExp = exp.Add(-30 * time.Second) // 30s buffer
	return a.cachedToken, nil
}

func (a *appleExchanger) AuthorizationURL(ctx context.Context, redirectURI, state, codeChallenge string) (string, error) {
	if a.cfg.ClientID == "" {
		return "", errNoClient
	}

	params := url.Values{}
	params.Set("client_id", a.cfg.ClientID)
	params.Set("redirect_uri", redirectURI)
	params.Set("response_type", "code")
	params.Set("response_mode", "form_post")
	params.Set("scope", "name email")
	if err := addPKCEParams(params, state, codeChallenge); err != nil {
		return "", err
	}
	params.Set("nonce", codeChallenge)
	return buildAuthorizationURL(a.cfg.AuthorizationURL, params)
}

func (a *appleExchanger) Exchange(ctx context.Context, params ExchangeParams) (*Identity, error) {
	if a.cfg.ClientID == "" || a.cfg.PrivateKey == "" {
		return nil, errNoClient
	}

	// Apple's client_secret is a short-lived ES256 JWT the exchanger mints
	// itself; the rest of the exchange is the shared OIDC authorization-code
	// grant.
	secret, err := a.clientSecret()
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", ErrCodeExchangeFailed, ErrClientRefused, err)
	}

	tr, err := oidcTokenExchange(ctx, a.client, a.cfg.TokenURL, codeExchangeForm(a.cfg.ClientID, secret, params))
	if err != nil {
		return nil, err
	}

	claims, err := a.verifyIDToken(ctx, tr.IDToken)
	if err != nil {
		return nil, err
	}
	if !claims.holdsNonce(params.CodeVerifier) {
		return nil, errOtherSignIn
	}

	id := claims.identity()
	if err := refuseUnvouched(params.AllowUnverifiedEmail, id.Email, id.EmailVerified); err != nil {
		return nil, err
	}

	if params.AppleUserPayload != "" {
		var appleUser struct {
			Name struct {
				FirstName string `json:"firstName"`
				LastName  string `json:"lastName"`
			} `json:"name"`
		}
		if err := json.Unmarshal([]byte(params.AppleUserPayload), &appleUser); err == nil {
			first := strings.TrimSpace(appleUser.Name.FirstName)
			last := strings.TrimSpace(appleUser.Name.LastName)
			if first != "" || last != "" {
				id.Name = strings.TrimSpace(first + " " + last)
			}
		}
	}
	return id, nil
}

type appleIDClaims struct {
	Sub           string      `json:"sub"`
	Email         string      `json:"email"`
	EmailVerified interface{} `json:"email_verified"`
	Name          string      `json:"name"`
	Nonce         string      `json:"nonce"`

	// NonceSupported says that a nonce that was asked for is in the token.
	NonceSupported interface{} `json:"nonce_supported"`
}

// holdsNonce is holdsNonce for Apple, which says where it had to leave out a nonce it was asked for. Where it did not,
// the token was asked for without one, and so not by AuthorizationURL.
// https://developer.apple.com/documentation/signinwithapplejs/authorizationi/id_token
func (c *appleIDClaims) holdsNonce(verifier string) bool {
	if c.Nonce == "" && verifier != "" {
		return !claimIsTrue(c.NonceSupported)
	}
	return holdsNonce(c.Nonce, verifier)
}

// identity is who the claims are about, the same for the page and for the kit. Apple leaves the address out for some
// accounts after their first sign-in. One it hides the person's own behind is verified like any other.
func (c *appleIDClaims) identity() *Identity {
	email := normalEmail(c.Email)
	return &Identity{
		ProviderUserID: c.Sub,
		Email:          email,
		EmailVerified:  email != "" && claimIsTrue(c.EmailVerified),
		Name:           c.Name,
		Provider:       "apple",
	}
}

func (a *appleExchanger) verifyIDToken(ctx context.Context, raw string) (*appleIDClaims, error) {
	payload, tok, err := parseVerifiedIDToken(ctx, a.jwks, raw, jwa.RS256)
	if err != nil {
		return nil, err
	}

	if iss := tok.Issuer(); iss != a.cfg.Issuer {
		return nil, fmt.Errorf("%w: bad iss: %s", ErrIdentityVerification, iss)
	}
	if err := checkAudience(tok, a.cfg.ClientID); err != nil {
		return nil, err
	}
	if err := checkTokenTimes(tok, a.cfg.Now()); err != nil {
		return nil, err
	}

	var claims appleIDClaims
	if err := decodeClaims(payload, &claims); err != nil {
		return nil, err
	}
	if claims.Sub == "" {
		return nil, fmt.Errorf("%w: missing sub", ErrIdentityVerification)
	}
	return &claims, nil
}
