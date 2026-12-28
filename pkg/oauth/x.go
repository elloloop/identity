package oauth

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Default X OAuth 2.0 endpoints. X has no OpenID Connect: who signed in is read from its API with the token.
const (
	xAuthorizationURL = "https://x.com/i/oauth2/authorize"
	xTokenURL         = "https://api.x.com/2/oauth2/token" // #nosec G101 -- OAuth token endpoint, not a credential.
	xUserURL          = "https://api.x.com/2/users/me"
)

// XConfig configures an X Exchanger. AskAddress asks X for the address a person confirmed there. X shows it only to an
// app it has granted that to, and refuses the whole sign-in of one it has not, so it is a choice of the project's.
type XConfig struct {
	ClientID     string
	ClientSecret string
	AskAddress   bool

	HTTPClient *http.Client

	AuthorizationURL string
	TokenURL         string
	UserURL          string
}

type xExchanger struct {
	cfg    XConfig
	client *http.Client
}

// Compile-time assertion that the X exchanger builds its authorization URL too.
var _ Authorizer = (*xExchanger)(nil)

// NewX returns an Exchanger for X. Its Identity has an address only where X says that the person confirmed it. Many
// people at X have shown none, so a caller who wants them sets ExchangeParams.AllowUnverifiedEmail, and gets no address
// and EmailVerified false.
func NewX(cfg XConfig) Exchanger {
	if cfg.AuthorizationURL == "" {
		cfg.AuthorizationURL = xAuthorizationURL
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = xTokenURL
	}
	if cfg.UserURL == "" {
		cfg.UserURL = xUserURL
	}
	client := cfg.HTTPClient
	if client == nil {
		client = defaultHTTPClient()
	}
	return &xExchanger{cfg: cfg, client: client}
}

// AuthorizationURL returns the page of X's that asks the person.
func (x *xExchanger) AuthorizationURL(_ context.Context, redirectURI, state, codeChallenge string) (string, error) {
	if x.cfg.ClientID == "" {
		return "", errNoClient
	}
	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", x.cfg.ClientID)
	params.Set("redirect_uri", redirectURI)
	params.Set("scope", xScopes(x.cfg.AskAddress))
	if err := addPKCEParams(params, state, codeChallenge); err != nil {
		return "", err
	}
	return buildAuthorizationURL(x.cfg.AuthorizationURL, params)
}

// xScopes are what is asked of the person: to read who they are, and no more. X answers who somebody is only with both
// of the first two. offline.access is never among them, so X gives no token that outlives the sign-in.
func xScopes(askAddress bool) string {
	const who = "users.read tweet.read"
	if askAddress {
		return who + " users.email"
	}
	return who
}

// Exchange turns the code X sent back into who signed in.
func (x *xExchanger) Exchange(ctx context.Context, params ExchangeParams) (*Identity, error) {
	switch {
	case params.Code == "":
		return nil, fmt.Errorf("%w: missing authorization code", ErrCodeExchangeFailed)
	case params.CodeVerifier == "":
		return nil, fmt.Errorf("%w: missing code verifier", ErrCodeExchangeFailed)
	case x.cfg.ClientID == "" || x.cfg.ClientSecret == "":
		return nil, errNoClient
	}
	accessToken, err := x.token(ctx, params)
	if err != nil {
		return nil, err
	}
	user, err := x.user(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	id := xIdentity(user)
	if err := refuseUnvouched(params.AllowUnverifiedEmail, id.Email, id.EmailVerified); err != nil {
		return nil, err
	}
	return id, nil
}

// token exchanges the code for an access token.
func (x *xExchanger) token(ctx context.Context, params ExchangeParams) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", params.Code)
	form.Set("redirect_uri", params.RedirectURI)
	form.Set("code_verifier", params.CodeVerifier)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%w: build token request: %w", ErrCodeExchangeFailed, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// RFC 6749, 2.3.1: both parts are escaped as in a form first, as either may have a colon in it.
	req.SetBasicAuth(url.QueryEscape(x.cfg.ClientID), url.QueryEscape(x.cfg.ClientSecret))

	var given struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := x.ask(req, &given); err != nil {
		return "", err
	}
	switch {
	case given.AccessToken == "":
		return "", fmt.Errorf("%w: provider returned no access_token", ErrCodeExchangeFailed)
	case !strings.EqualFold(given.TokenType, "bearer"):
		return "", fmt.Errorf("%w: provider returned a token of another type than bearer", ErrCodeExchangeFailed)
	}
	return given.AccessToken, nil
}

// xUser is what X says of somebody. ConfirmedEmail is there only where the person confirmed one and the app may see it.
type xUser struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Username        string `json:"username"`
	ProfileImageURL string `json:"profile_image_url"`
	ConfirmedEmail  string `json:"confirmed_email"`
}

// user asks X whose token it is.
func (x *xExchanger) user(ctx context.Context, accessToken string) (xUser, error) {
	address, err := url.Parse(x.cfg.UserURL)
	if err != nil {
		return xUser{}, fmt.Errorf("%w: parse user URL: %w", ErrCodeExchangeFailed, err)
	}
	fields := "profile_image_url"
	if x.cfg.AskAddress {
		fields += ",confirmed_email"
	}
	query := address.Query()
	query.Set("user.fields", fields)
	address.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), http.NoBody)
	if err != nil {
		return xUser{}, fmt.Errorf("%w: build user request: %w", ErrCodeExchangeFailed, err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	// X may name errors beside the person, for a field it left out. They sign in without that field.
	var said struct {
		Data xUser `json:"data"`
	}
	if err := x.ask(req, &said); err != nil {
		return xUser{}, err
	}
	if said.Data.ID == "" || strings.Trim(said.Data.ID, "0123456789") != "" {
		return xUser{}, fmt.Errorf("%w: the answer has no id of a person", ErrIdentityVerification)
	}
	return said.Data, nil
}

// ask sends a request to X and reads the JSON of its answer.
func (x *xExchanger) ask(req *http.Request, into any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := x.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w: %w", ErrCodeExchangeFailed, ErrUnreachable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: %w: read body: %w", ErrCodeExchangeFailed, ErrUnreachable, err)
	}
	if resp.StatusCode != http.StatusOK {
		return xFailure(resp.StatusCode, body)
	}
	if json.Unmarshal(body, into) != nil {
		// Why is left out, as it may repeat what X wrote.
		return fmt.Errorf("%w: %w: the answer is not the JSON it should be", ErrCodeExchangeFailed, ErrUnreachable)
	}
	return nil
}

// xIdentity is somebody at X in the form every provider gives. X never gives an id to another person. A username changes
// hands, so nobody is known by it: it is only what a person without a name is called, and no address is made up from it.
func xIdentity(u xUser) *Identity {
	email := normalEmail(u.ConfirmedEmail)
	return &Identity{
		ProviderUserID: u.ID,
		Email:          email,
		EmailVerified:  email != "",
		Name:           cmp.Or(u.Name, u.Username),
		AvatarURL:      xPicture(u.ProfileImageURL),
		Provider:       "x",
	}
}

// xPicture is the address of a picture as the person put it up. X gives that of a small one, which has "_normal" before
// its ending.
func xPicture(address string) string {
	ending := path.Ext(address)
	return strings.TrimSuffix(strings.TrimSuffix(address, ending), "_normal") + ending
}

// xNotEnrolled is the last part of the problem X names where an app may not use its API at all.
const xNotEnrolled = "/problems/client-forbidden"

// xFailure is what an answer of X's other than 200 comes to. X may write anything into the body, so of that only an
// error code of RFC 6749 is in the text.
func xFailure(status int, body []byte) error {
	var said struct {
		Error string `json:"error"`
		Type  string `json:"type"`
	}
	_ = json.Unmarshal(body, &said) // A body that is no JSON leaves the status to go by.
	what := "provider HTTP " + strconv.Itoa(status)
	if slices.Contains(tokenErrorCodes, said.Error) {
		what += ": " + said.Error
	}
	switch {
	case said.Error == "invalid_client", said.Error == "unauthorized_client",
		status == http.StatusUnauthorized,
		status == http.StatusPaymentRequired, // The app's credits at X are used up.
		status == http.StatusForbidden && strings.HasSuffix(said.Type, xNotEnrolled):
		return fmt.Errorf("%w: %w: %s", ErrCodeExchangeFailed, ErrClientRefused, what)
	case providerInTrouble(status):
		return fmt.Errorf("%w: %w: %s", ErrCodeExchangeFailed, ErrUnreachable, what)
	}
	return fmt.Errorf("%w: %s", ErrCodeExchangeFailed, what)
}
