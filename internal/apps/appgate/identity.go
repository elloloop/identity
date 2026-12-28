package appgate

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

const (
	// describedLasts is how long what the issuer says of itself is used, its keys too.
	describedLasts = time.Hour
	// clocksDiffer is how far the clocks of the gate and of the service may be apart.
	clocksDiffer = 5 * time.Second
	// maxAnswerBytes is the longest answer that is read. Those of the service are far under it.
	maxAnswerBytes = 64 << 10
)

// The refusals of the protocol that a gate has words of its own for.
const (
	codeDenied = "access_denied"
	codeSpent  = "invalid_grant"
)

// errAway says that the service did not answer, which says nothing about whoever asked.
var errAway = errors.New("the identity service does not answer")

// refusedError is a refusal of the service in the words of the protocol.
type refusedError struct{ code string }

func (e *refusedError) Error() string { return "the identity service refused: " + e.code }

// Identity is the identity service as a gate needs it.
type Identity interface {
	// SignInURL returns where a browser signs in for a tool.
	SignInURL(ctx context.Context, tool Tool, state, nonce, challenge string) (string, error)
	// Redeem trades a code, and returns the id of the app session and the id token it was named in.
	Redeem(ctx context.Context, tool Tool, code, verifier, nonce string) (sessionID, idToken string, err error)
	// Check asks whether an app session is open.
	Check(ctx context.Context, tool Tool, sessionID, network string) (answer, error)
	// SignOutURL returns where a browser signs out of a tool.
	SignOutURL(ctx context.Context, tool Tool, idToken string) (string, error)
}

// Remote is the identity service reached over HTTP.
type Remote struct {
	issuer string
	http   *http.Client
	calls  identityv1connect.IdentityServiceClient
	now    func() int64

	// mu guards what the issuer says of itself, which is read when it is first needed: a gate starts while the
	// service is away, and lets in whoever is inside.
	mu    sync.Mutex
	about *described
	// missed says that the service did not answer the last call.
	missed bool
}

// described is what the issuer says of itself.
type described struct {
	Authorize, Token, EndSession, Keys string
	ReadAtMs                           int64
	// signers checks a signature by the keys at Keys. It reads them when it first needs them, and again when a token
	// names one it does not have.
	signers oidc.KeySet
}

var _ Identity = (*Remote)(nil)

// NewRemote returns the service at an issuer and the address of its calls, by the time of now. It makes no call. The
// service sends nobody on, so a redirect is not followed: it would take a tool's secret elsewhere.
func NewRemote(issuer, api string, client *http.Client, now func() int64) *Remote {
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Remote{
		issuer: issuer, http: &direct, now: now,
		calls: identityv1connect.NewIdentityServiceClient(&direct, api, connect.WithReadMaxBytes(maxAnswerBytes)),
	}
}

// described returns the issuer's addresses, read once an hour. A read that fails keeps the old ones. Two calls in a row
// that the service did not answer are an error: nobody is to be sent to a service that is away, and what it said of
// itself before would do that.
func (r *Remote) described(ctx context.Context) (described, error) {
	r.mu.Lock()
	about, missed := r.about, r.missed
	r.mu.Unlock()
	if about != nil && !missed && r.now() < about.ReadAtMs+describedLasts.Milliseconds() {
		return *about, nil
	}
	read, err := r.describe(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.missed = err != nil
	if err != nil {
		if about != nil && !missed {
			return *about, nil //nolint:nilerr // The old ones are good. Where the next read fails too, it is told.
		}
		return described{}, err
	}
	r.about = &read
	return read, nil
}

// describe reads what the issuer says of itself.
func (r *Remote) describe(ctx context.Context) (described, error) {
	says, err := client.Discover(ctx, r.issuer, r.http)
	if err != nil {
		return described{}, fmt.Errorf("reading what the issuer says of itself: %w", err)
	}
	if says.AuthorizationEndpoint == "" || says.TokenEndpoint == "" || says.EndSessionEndpoint == "" || says.JwksURI == "" {
		return described{}, errors.New("reading what the issuer says of itself: an address is missing")
	}
	return described{
		Authorize: says.AuthorizationEndpoint, Token: says.TokenEndpoint, EndSession: says.EndSessionEndpoint, Keys: says.JwksURI,
		ReadAtMs: r.now(), signers: rp.NewRemoteKeySet(r.http, says.JwksURI),
	}, nil
}

// heard keeps whether the service answered a call.
func (r *Remote) heard(answered bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.missed = !answered
}

// SignInURL returns where a browser signs in for a tool.
func (r *Remote) SignInURL(ctx context.Context, tool Tool, state, nonce, challenge string) (string, error) {
	about, err := r.described(ctx)
	if err != nil {
		return "", err
	}
	return withQuery(about.Authorize, map[string]string{
		"response_type":         "code",
		"client_id":             tool.ClientID,
		"redirect_uri":          comesBackTo(tool),
		"scope":                 "openid profile email",
		"state":                 state,
		"nonce":                 nonce,
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	})
}

// Redeem trades a code. What it believes of the person it asks by Check: the id token gives only the session's id.
func (r *Remote) Redeem(ctx context.Context, tool Tool, code, verifier, nonce string) (sessionID, idToken string, err error) {
	about, err := r.described(ctx)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", errAway, err)
	}
	idToken, err = r.trade(ctx, about, tool, code, verifier)
	if err != nil {
		return "", "", fmt.Errorf("trading a code: %w", err)
	}
	sessionID, err = r.sessionOf(ctx, about, tool, idToken, nonce)
	if err != nil {
		return "", "", fmt.Errorf("checking an id token: %w", err)
	}
	return sessionID, idToken, nil
}

// trade gives a code to the token endpoint and returns the id token it gets. The access token beside it is dropped: a
// gate reads no profile.
func (r *Remote) trade(ctx context.Context, about described, tool Tool, code, verifier string) (string, error) {
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {comesBackTo(tool)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, about.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("making the request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", credential(tool))
	res, err := r.http.Do(req)
	if err != nil {
		r.heard(false)
		return "", fmt.Errorf("%w: %w", errAway, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswerBytes))
	if err != nil {
		r.heard(false)
		return "", fmt.Errorf("%w: %w", errAway, err)
	}
	if res.StatusCode >= http.StatusInternalServerError || res.StatusCode == http.StatusTooManyRequests {
		r.heard(false)
		return "", fmt.Errorf("%w: status %d", errAway, res.StatusCode)
	}
	r.heard(true)
	var says struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	// The answer may hold tokens, so no error repeats what could not be read.
	readable := json.Unmarshal(body, &says) == nil
	switch {
	case readable && res.StatusCode == http.StatusOK && says.IDToken != "":
		return says.IDToken, nil
	case readable && says.Error != "":
		return "", &refusedError{code: protocolCode(says.Error)}
	default:
		return "", errors.New("no id token in the answer, whose status is " + strconv.Itoa(res.StatusCode))
	}
}

// sessionOf checks an id token as the standard says and returns the app session it names.
func (r *Remote) sessionOf(ctx context.Context, about described, tool Tool, idToken, nonce string) (string, error) {
	// The library reads the wall clock and takes how far that is off.
	off := time.Until(time.UnixMilli(r.now()))
	claims, err := rp.VerifyIDToken[*oidc.IDTokenClaims](ctx, idToken,
		rp.NewIDTokenVerifier(r.issuer, tool.ClientID, about.signers, rp.WithNonce(nil), rp.WithIssuedAtOffset(off+clocksDiffer)))
	if err != nil {
		return "", err
	}
	// Compared here, as the library would write both nonces into its error.
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 {
		return "", oidc.ErrNonceInvalid
	}
	if claims.SessionID == "" {
		return "", errors.New("it names no app session")
	}
	return claims.SessionID, nil
}

// Check asks whether an app session is open.
func (r *Remote) Check(ctx context.Context, tool Tool, sessionID, network string) (answer, error) {
	req := connect.NewRequest(&identitypb.CheckAppAccessRequest{AppSessionId: sessionID, ClientAddress: network})
	req.Header().Set("Authorization", credential(tool))
	res, err := r.calls.CheckAppAccess(ctx, req)
	r.heard(err == nil || !mayGoOn(err))
	if err != nil {
		return answer{}, fmt.Errorf("asking about an app session: %w", err)
	}
	says := res.Msg
	return answer{
		SessionID: sessionID, Open: says.GetOpen(), UserID: says.GetUserId(), Name: says.GetName(), Address: says.GetAddress(),
		Role: says.GetAppRole(), ExpiresAtMs: says.GetExpiresAtMs(),
		AskAgainMs: r.now() + (time.Duration(says.GetAskAgainSeconds()) * time.Second).Milliseconds(),
	}, nil
}

// SignOutURL returns where a browser signs out of a tool.
func (r *Remote) SignOutURL(ctx context.Context, tool Tool, idToken string) (string, error) {
	about, err := r.described(ctx)
	if err != nil {
		return "", err
	}
	return withQuery(about.EndSession, map[string]string{
		"id_token_hint":            idToken,
		"client_id":                tool.ClientID,
		"post_logout_redirect_uri": tool.Origin,
	})
}

// comesBackTo returns where the identity service sends a browser back to. The tool's app is registered with it.
func comesBackTo(tool Tool) string {
	return tool.Origin + ownPath + tool.Name + backWord
}

// credential returns the Authorization header by which a tool's app is known. The standard writes both halves as a form
// does, so that a colon in one of them cannot move the line between the two.
func credential(tool Tool) string {
	pair := url.QueryEscape(tool.ClientID) + ":" + url.QueryEscape(tool.secret)
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(pair))
}

// withQuery adds to the query of an address, which keeps what it has.
func withQuery(address string, add map[string]string) (string, error) {
	u, err := url.Parse(address)
	if err != nil {
		return "", fmt.Errorf("reading an address of the issuer: %w", err)
	}
	query := u.Query()
	for name, value := range add {
		query.Set(name, value)
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}

// protocolCode returns a refusal's code as it may stand in a log: the protocol's are small letters and underscores.
func protocolCode(raw string) string {
	odd := func(r rune) bool { return r != '_' && (r < 'a' || r > 'z') }
	if raw == "" || len(raw) > 64 || strings.ContainsFunc(raw, odd) {
		return "not a code of the protocol"
	}
	return raw
}
