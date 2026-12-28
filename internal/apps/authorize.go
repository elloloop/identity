package apps

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const (
	maxStateBytes = 1024
	maxNonceBytes = 512
	// maxMaxAgeSeconds is a year.
	maxMaxAgeSeconds = 365 * 24 * 60 * 60
	// requestLastsMs is how long somebody has to sign in and decide.
	requestLastsMs = 10 * 60 * 1000
)

// The refusals of the protocol that more than one rule gives.
const (
	invalidRequest = "invalid_request"
	invalidScope   = "invalid_scope"
)

// passedOverScope is what an app asks for that renews without the person. It is given its token without asking.
const passedOverScope = "offline_access"

// The values of prompt.
const (
	promptNone    = "none"
	promptLogin   = "login"
	promptConsent = "consent"
	promptSelect  = "select_account"
)

// ProtocolError is a refusal in the words of the protocol, for an app to read. It never repeats what was sent.
type ProtocolError struct {
	Code        string
	Description string
}

func (e *ProtocolError) Error() string { return e.Code + ": " + e.Description }

// AuthorizeRequest is what a browser brought from an app.
type AuthorizeRequest struct {
	ResponseType        string
	ResponseMode        string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Prompt              string
	MaxAge              string
	// RequestObject says that it came with a request or request_uri, which are not taken.
	RequestObject bool
	// Framed says that a page shows the request in a frame. The browser is at the app already then.
	Framed bool
	// Network is where the browser asks from, as the edge worked it out.
	Network string
}

// ClientFor finds the app an authorization request names, and says whether the browser may be sent back to where the
// request asks. Until both are known to be right, a refusal is shown to the person and never sent anywhere.
func (s *Service) ClientFor(ctx context.Context, clientID, redirectURI string) (*Registered, error) {
	if _, err := s.serving(ctx); err != nil {
		return nil, err
	}
	if !goodClientID(clientID) {
		return nil, noSuchApp()
	}
	app, err := s.registered(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("reading the app that a request names: %w", err)
	}
	if app == nil || app.Client.Disabled || app.App.Kind == KindSAML || !slices.Contains(app.Client.RedirectURIs, redirectURI) {
		return nil, noSuchApp()
	}
	return app, nil
}

// noSuchApp is the one answer to a request whose app or return address is not right, so that nobody learns which of the
// two it was.
func noSuchApp() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AppUnknown,
		"this request does not come from an app of this project")
}

// Start keeps an app's request and returns where the browser goes next: the page that asks the person, or back to the
// app with a refusal.
func (s *Service) Start(ctx context.Context, app *Registered, req AuthorizeRequest, redirectURI string) (string, error) {
	// A bad state is refused here and not at the app: the answer would have to carry it back.
	if !comesBack(req.State, maxStateBytes) {
		return "", badState("state is too long, or is not text")
	}
	if req.Network == "" {
		return "", noNetwork()
	}
	provider, err := s.serving(ctx)
	if err != nil {
		return "", err
	}
	if req.Prompt == promptNone && !goesUnasked(app, req) {
		req.Prompt = "" // Nobody comes back to a company's app before they are known, so they are asked.
	}
	row, refused := parseAuthorize(app.Client, req)
	if refused != nil {
		return s.sentBack(ctx, app, redirectURI, req, refused)
	}
	now := s.now()
	row.ProjectID, row.ID, row.RedirectURI = identity.ProjectOf(ctx).ID, identity.NewID(), redirectURI
	row.CreatedAtMs, row.ExpiresAtMs, row.RetainUntilMs = now, now+requestLastsMs, now+requestLastsMs
	row.RequesterDigest = requester(app.Client.ID, req.Network)
	kept, err := s.d.Requests.InsertWithin(ctx, *row, s.d.Limits.Requests)
	if err != nil {
		return "", fmt.Errorf("keeping the request of an app: %w", err)
	}
	if !kept {
		return s.sentBack(ctx, app, redirectURI, req, &ProtocolError{
			Code: "temporarily_unavailable", Description: "too many requests are awaiting a decision",
		})
	}
	return s.askPage(ctx, provider, row.ID)
}

// comesBack says whether what an app sent can be kept and sent back to it: it is not too long, and it is text, in which
// there is no zero.
func comesBack(sent string, most int) bool {
	return len(sent) <= most && utf8.ValidString(sent) && !strings.ContainsRune(sent, 0)
}

// badState refuses a request whose state, or RelayState, cannot be sent back.
func badState(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AppStateInvalid, say)
}

// noNetwork refuses a request that comes from nowhere. All of those would count as one requester, and together they
// would keep all others out.
func noNetwork() error {
	return identity.Refuse(connect.CodeUnavailable, refusal.AppNetworkUnknown, "the request's address is unknown")
}

// goesUnasked says whether a browser may be sent to an app before anybody knows who sits at it: to one that the project's
// own staff added, and from a frame, which stands in a page of the app already.
//
// Anybody can found a company and add an app to it. A link on this service's address would otherwise lead whoever follows
// it to a page of theirs (RFC 9700, 4.11.2).
func goesUnasked(app *Registered, req AuthorizeRequest) bool {
	return app.App.TenantID == "" || req.Framed
}

// sentBack notes that a request of an app was refused before anybody was asked, and returns the way back to the app, or
// the refusal for a page of this service where the browser may not go there yet. It is in no audit list: nobody is known,
// and anybody could fill one.
func (s *Service) sentBack(ctx context.Context, app *Registered, redirectURI string, req AuthorizeRequest, refused *ProtocolError) (string, error) {
	issuer, err := s.Issuer(ctx)
	if err != nil {
		return "", fmt.Errorf("reading what this project's apps know it by: %w", err)
	}
	s.requestRefused(ctx, app.Client.ID, refused.Code)
	if !goesUnasked(app, req) {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.AppRequestInvalid,
			"the app sent a request that this service does not take: "+refused.Error())
	}
	return Answer(redirectURI, issuer, req.State, "", refused)
}

// requestRefused writes the one line about a request of an app that is not right, and counts it. code is the protocol's
// word for what is wrong with it.
func (s *Service) requestRefused(ctx context.Context, clientID, code string) {
	refusal.Log(ctx, observability.LoggerFor(ctx, s.d.Log), refusal.MsgRPC, refusal.AppRequestInvalid,
		refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.String("client_id", clientID), zap.String("why", code))
	s.d.Meters.Refused(ctx, clientID, code)
}

// parseAuthorize reads an app's request by the rules of the protocol and of its registration.
func parseAuthorize(client store.OIDCClient, req AuthorizeRequest) (*store.OIDCRequest, *ProtocolError) {
	switch {
	case req.RequestObject:
		return nil, &ProtocolError{Code: "request_not_supported", Description: "request objects are not supported"}
	case req.ResponseType != "code":
		return nil, &ProtocolError{Code: "unsupported_response_type", Description: "only response_type=code is supported"}
	case req.ResponseMode != "" && req.ResponseMode != "query":
		return nil, &ProtocolError{Code: invalidRequest, Description: "only response_mode=query is supported"}
	case !comesBack(req.Nonce, maxNonceBytes):
		return nil, &ProtocolError{Code: invalidRequest, Description: "nonce is too long, or is not text"}
	}
	scopes, refused := scopesAsked(client.Scopes, req.Scope)
	if refused != nil {
		return nil, refused
	}
	if refused := checkChallenge(client.RequirePKCE, req.CodeChallenge, req.CodeChallengeMethod); refused != nil {
		return nil, refused
	}
	prompts, refused := promptsAsked(req.Prompt)
	if refused != nil {
		return nil, refused
	}
	maxAge, refused := maxAgeAsked(req.MaxAge)
	if refused != nil {
		return nil, refused
	}
	if slices.Contains(prompts, promptLogin) || slices.Contains(prompts, promptSelect) {
		maxAge = 0
	}
	return &store.OIDCRequest{
		ClientID: client.ID, ClientRevision: client.Revision, State: req.State, Nonce: req.Nonce, Challenge: req.CodeChallenge,
		Scopes: scopes, MaxAgeSec: maxAge, ForceConsent: slices.Contains(prompts, promptConsent), AMR: []string{},
		Status: store.RequestPending, Revision: 1,
	}, nil
}

// scopesAsked returns the scopes an app asks for, each once.
func scopesAsked(registered []string, asked string) ([]string, *ProtocolError) {
	var scopes []string
	for _, scope := range spaced(asked) {
		if scope == passedOverScope || slices.Contains(scopes, scope) {
			continue
		}
		if !slices.Contains(registered, scope) {
			return nil, &ProtocolError{Code: invalidScope, Description: "a requested scope is not registered for the client"}
		}
		scopes = append(scopes, scope)
	}
	if !slices.Contains(scopes, ScopeOpenID) {
		return nil, &ProtocolError{Code: invalidScope, Description: "scope must include openid"}
	}
	return scopes, nil
}

// checkChallenge refuses a challenge that is not the SHA-256 of a verifier, and one that is missing where the app must
// have one.
func checkChallenge(required bool, challenge, method string) *ProtocolError {
	switch {
	case challenge == "" && method != "":
		return &ProtocolError{Code: invalidRequest, Description: "code_challenge_method without code_challenge"}
	case challenge == "" && required:
		return &ProtocolError{Code: invalidRequest, Description: "the client requires PKCE with S256"}
	case challenge != "" && (method != "S256" || !isS256(challenge)):
		return &ProtocolError{Code: invalidRequest, Description: "code_challenge must be an S256 challenge"}
	}
	return nil
}

// isS256 says whether a challenge has the form of one: 32 bytes in base64url, without padding.
func isS256(challenge string) bool {
	if len(challenge) != base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	// The decoder passes over line ends, so a shorter one could else hide behind them.
	sum, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil && len(sum) == 32
}

// promptsAsked returns what an app asks to be shown. That nobody is asked is always refused: no session is kept at this
// address that a page could use unseen.
func promptsAsked(asked string) ([]string, *ProtocolError) {
	prompts := spaced(asked)
	for _, prompt := range prompts {
		switch prompt {
		case promptNone, promptLogin, promptConsent, promptSelect:
		default:
			return nil, &ProtocolError{Code: invalidRequest, Description: "invalid prompt"}
		}
	}
	switch {
	case !slices.Contains(prompts, promptNone):
		return prompts, nil
	case len(prompts) > 1:
		return nil, &ProtocolError{Code: invalidRequest, Description: "invalid prompt"}
	default:
		return nil, &ProtocolError{Code: "login_required", Description: "the human must sign in"}
	}
}

// maxAgeAsked returns how old a sign-in may be for the app, or -1 where it does not say.
func maxAgeAsked(asked string) (int64, *ProtocolError) {
	if asked == "" {
		return -1, nil
	}
	seconds, err := strconv.ParseInt(asked, 10, 64)
	if err != nil || strings.ContainsAny(asked, "+-") || seconds > maxMaxAgeSeconds {
		return 0, &ProtocolError{
			Code: invalidRequest, Description: "max_age must be a whole number of seconds, at most one year",
		}
	}
	return seconds, nil
}

// spaced splits a list of the protocol, whose words stand between spaces and nothing else.
func spaced(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ' ' })
}

// Answer returns where a browser goes back to an app: its address with a code, or with a refusal, and always with iss,
// so that an app that uses several providers knows which one answered.
func Answer(redirectURI, issuer, state, code string, refused *ProtocolError) (string, error) {
	more := url.Values{"iss": {issuer}}
	if refused != nil {
		more.Set("error", refused.Code)
		more.Set("error_description", refused.Description)
	} else {
		more.Set("code", code)
	}
	if state != "" {
		more.Set("state", state)
	}
	address, err := withQuery(redirectURI, more)
	if err != nil {
		return "", fmt.Errorf("reading the return address of an app: %w", err)
	}
	return address, nil
}

// withQuery returns an address with more in its query. What the query has already stays, and what more names replaces it.
func withQuery(address string, more url.Values) (string, error) {
	parsed, err := url.Parse(address)
	if err != nil {
		return "", err
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return "", err
	}
	maps.Copy(query, more)
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

// askPage returns the address of the page that asks a person about a request: the project's own, or this service's.
func (s *Service) askPage(ctx context.Context, provider Provider, requestID string) (string, error) {
	page := provider.SignInPage
	if page == "" {
		ours, err := s.onOrigin(ctx, SignInPath)
		if err != nil {
			return "", err
		}
		page = ours
	}
	address, err := withQuery(page, url.Values{"request_id": {requestID}})
	if err != nil {
		return "", fmt.Errorf("reading the address of the page that asks: %w", err)
	}
	return address, nil
}

// requester returns what is kept of where a request came from: enough to count by, and not the address itself.
func requester(clientID, network string) string {
	from := network
	if address, err := netip.ParseAddr(network); err == nil {
		address = address.Unmap().WithZone("")
		from = address.String()
		if address.Is6() {
			from = netip.PrefixFrom(address, 64).Masked().String()
		}
	}
	return digest(clientID + "|" + from)
}
