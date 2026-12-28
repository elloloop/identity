package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
)

// Default GitHub OAuth endpoints.
const (
	githubAuthorizationURL = "https://github.com/login/oauth/authorize"
	githubTokenURL         = "https://github.com/login/oauth/access_token" // #nosec G101 -- OAuth token endpoint, not a credential.
	githubUserURL          = "https://api.github.com/user"
	githubUserMailURL      = "https://api.github.com/user/emails"
)

// GitHubConfig configures a GitHub Exchanger.
type GitHubConfig struct {
	ClientID     string
	ClientSecret string

	HTTPClient *http.Client

	AuthorizationURL string
	TokenURL         string
	UserURL          string
	UserMailURL      string
}

type githubExchanger struct {
	cfg    GitHubConfig
	client *http.Client
}

// NewGitHub returns an Exchanger for GitHub. Note that GitHub does
// not implement OIDC; this exchanger calls the user/userEmails APIs
// directly using the access token returned by the token endpoint.
func NewGitHub(cfg GitHubConfig) Exchanger {
	if cfg.TokenURL == "" {
		cfg.TokenURL = githubTokenURL
	}
	if cfg.UserURL == "" {
		cfg.UserURL = githubUserURL
	}
	if cfg.UserMailURL == "" {
		cfg.UserMailURL = githubUserMailURL
	}
	client := cfg.HTTPClient
	if client == nil {
		client = defaultHTTPClient()
	}
	return &githubExchanger{cfg: cfg, client: client}
}

func (g *githubExchanger) AuthorizationURL(_ context.Context, redirectURI, state, codeChallenge string) (string, error) {
	if g.cfg.ClientID == "" {
		return "", errNoClient
	}
	authURL := g.cfg.AuthorizationURL
	if authURL == "" {
		authURL = githubAuthorizationURL
	}

	params := url.Values{}
	params.Set("client_id", g.cfg.ClientID)
	params.Set("redirect_uri", redirectURI)
	params.Set("scope", "read:user user:email")
	if err := addPKCEParams(params, state, codeChallenge); err != nil {
		return "", err
	}
	return buildAuthorizationURL(authURL, params)
}

type githubTokenResponse struct {
	AccessToken string `json:"access_token"`
	Error       string `json:"error"`
}

// githubTokenErrors are the error codes GitHub documents for a code it is asked to redeem. Only these are put into an
// error, for the reason tokenErrorCodes gives.
var githubTokenErrors = []string{
	githubClientRefused, "redirect_uri_mismatch", "bad_verification_code", "unverified_user_email",
}

const githubClientRefused = "incorrect_client_credentials"

// errGitHubWithholds is GitHub not letting the token read what was asked for.
var errGitHubWithholds = fmt.Errorf("%w: GitHub does not hand it out", ErrIdentityVerification)

type githubUser struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	AvatarURL string `json:"avatar_url"`
}

type githubEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

func (g *githubExchanger) Exchange(ctx context.Context, params ExchangeParams) (*Identity, error) {
	if params.Code == "" {
		return nil, fmt.Errorf("%w: missing authorization code", ErrCodeExchangeFailed)
	}
	if g.cfg.ClientID == "" || g.cfg.ClientSecret == "" {
		return nil, errNoClient
	}

	form := url.Values{}
	form.Set("client_id", g.cfg.ClientID)
	form.Set("client_secret", g.cfg.ClientSecret)
	form.Set("code", params.Code)
	if params.RedirectURI != "" {
		form.Set("redirect_uri", params.RedirectURI)
	}
	if params.CodeVerifier != "" {
		form.Set("code_verifier", params.CodeVerifier)
	}

	accessToken, err := g.redeem(ctx, form)
	if err != nil {
		return nil, err
	}

	user, err := g.fetchUser(ctx, accessToken)
	if err != nil {
		return nil, err
	}

	email, err := g.fetchVerifiedEmail(ctx, accessToken)
	without := errors.Is(err, ErrEmailNotVerified) || errors.Is(err, errGitHubWithholds)
	if err != nil && (!without || !params.AllowUnverifiedEmail) {
		return nil, err
	}

	return &Identity{
		ProviderUserID: strconv.FormatInt(user.ID, 10),
		Email:          normalEmail(email),
		EmailVerified:  email != "",
		Name:           displayNameForGitHub(user),
		AvatarURL:      user.AvatarURL,
		Provider:       "github",
	}, nil
}

// redeem swaps the code in form for an access token. GitHub answers 200 also where it refuses, with the reason in the
// body.
func (g *githubExchanger) redeem(ctx context.Context, form url.Values) (string, error) {
	status, body, err := postTokenForm(ctx, g.client, g.cfg.TokenURL, form)
	if err != nil {
		return "", err
	}
	var tr githubTokenResponse
	notJSON := json.Unmarshal(body, &tr)
	switch {
	case tr.Error == githubClientRefused:
		return "", fmt.Errorf("%w: %w: %s", ErrCodeExchangeFailed, ErrClientRefused, tr.Error)
	case providerInTrouble(status):
		return "", fmt.Errorf("%w: %w: provider HTTP %d", ErrCodeExchangeFailed, ErrUnreachable, status)
	case slices.Contains(githubTokenErrors, tr.Error):
		return "", fmt.Errorf("%w: provider HTTP %d: %s", ErrCodeExchangeFailed, status, tr.Error)
	case tr.Error != "" || status != http.StatusOK:
		return "", fmt.Errorf("%w: provider HTTP %d", ErrCodeExchangeFailed, status)
	case notJSON != nil:
		return "", fmt.Errorf("%w: %w: the answer is not the JSON it should be", ErrCodeExchangeFailed, ErrUnreachable)
	case tr.AccessToken == "":
		return "", fmt.Errorf("%w: provider returned no access_token", ErrCodeExchangeFailed)
	}
	return tr.AccessToken, nil
}

func displayNameForGitHub(u *githubUser) string {
	if u.Name != "" {
		return u.Name
	}
	return u.Login
}

func (g *githubExchanger) fetchUser(ctx context.Context, accessToken string) (*githubUser, error) {
	var u githubUser
	if err := g.get(ctx, "user", g.cfg.UserURL, accessToken, &u); err != nil {
		return nil, err
	}
	if u.ID == 0 {
		return nil, fmt.Errorf("%w: user missing id", ErrIdentityVerification)
	}
	return &u, nil
}

// fetchVerifiedEmail returns the user's verified primary address, else
// their first verified address. The profile's public email is never used:
// GitHub lets a user set it to any address without proving it. Without a
// verified address it is ErrEmailNotVerified.
func (g *githubExchanger) fetchVerifiedEmail(ctx context.Context, accessToken string) (string, error) {
	var emails []githubEmail
	if err := g.get(ctx, "emails", g.cfg.UserMailURL, accessToken, &emails); err != nil {
		return "", err
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			return e.Email, nil
		}
	}
	for _, e := range emails {
		if e.Verified {
			return e.Email, nil
		}
	}
	return "", fmt.Errorf("%w: no verified address", ErrEmailNotVerified)
}

// get reads what GitHub says at an address about the person an access token is for. Every failure is
// ErrIdentityVerification; beside it, GitHub in trouble is ErrUnreachable, and an answer the token may not read is
// errGitHubWithholds.
func (g *githubExchanger) get(ctx context.Context, what, address, accessToken string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return fmt.Errorf("%w: build %s request: %w", ErrIdentityVerification, what, err)
	}
	req.Header.Set("Authorization", "token "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := g.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w: %w", ErrIdentityVerification, ErrUnreachable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: %w: read %s: %w", ErrIdentityVerification, ErrUnreachable, what, err)
	}

	forbidden := resp.StatusCode == http.StatusForbidden
	// GitHub answers 403 as well where an app has asked too often, and says so in this header.
	tooOften := forbidden && resp.Header.Get("X-RateLimit-Remaining") == "0"
	switch {
	case providerInTrouble(resp.StatusCode), tooOften:
		return fmt.Errorf("%w: %w: %s HTTP %d", ErrIdentityVerification, ErrUnreachable, what, resp.StatusCode)
	case forbidden, resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w: %s HTTP %d", errGitHubWithholds, what, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("%w: %s HTTP %d", ErrIdentityVerification, what, resp.StatusCode)
	}
	if err := json.Unmarshal(body, into); err != nil {
		return fmt.Errorf("%w: parse %s: %w", ErrIdentityVerification, what, err)
	}
	return nil
}
