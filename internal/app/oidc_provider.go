package app

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// maxOIDCRequestBytes bounds an OpenID Connect request's query and body,
// before anything parses them.
const maxOIDCRequestBytes = 65536

// oidcProviderPaths are every route the provider serves.
var oidcProviderPaths = []string{
	service.OIDCDiscoveryPath, service.OIDCAuthorizePath, service.OIDCTokenPath,
	service.OIDCUserInfoPath, service.OIDCEndSessionPath,
}

type (
	// oidcProviderProtocol is the OpenID Connect provider's wire layer: the
	// pinned zitadel/oidc op.Server parses and answers the protocol, and
	// every decision is the service's.
	oidcProviderProtocol struct {
		op.UnimplementedServer
		service *service.OIDCProviderService
	}
	// oidcRelyingParty is a registered client as the protocol engine sees
	// it. authorization is where VerifyAuthRequest decided to send the
	// browser: the hosted page, or the client's redirect_uri with an error.
	oidcRelyingParty struct {
		client        *service.OIDCClient
		authorization string
	}
)

func (c oidcRelyingParty) GetID() string                    { return c.client.ID }
func (c oidcRelyingParty) RedirectURIs() []string           { return c.client.RedirectURIs }
func (c oidcRelyingParty) PostLogoutRedirectURIs() []string { return c.client.PostLogoutRedirectURIs }

// ApplicationType lets the engine's own redirect check accept every
// redirect the registry does: HTTPS, or HTTP on a literal loopback address,
// which the engine allows a web client only when it is confidential. The
// service has already required an exact match before the engine looks.
func (c oidcRelyingParty) ApplicationType() op.ApplicationType {
	if c.client.Confidential() {
		return op.ApplicationTypeWeb
	}
	return op.ApplicationTypeNative
}

func (c oidcRelyingParty) AuthMethod() oidc.AuthMethod {
	if c.client.Confidential() {
		return oidc.AuthMethodBasic
	}
	return oidc.AuthMethodNone
}

func (oidcRelyingParty) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}

func (oidcRelyingParty) GrantTypes() []oidc.GrantType {
	return []oidc.GrantType{oidc.GrantTypeCode}
}

func (oidcRelyingParty) LoginURL(string) string              { return service.OIDCSignInPagePath }
func (oidcRelyingParty) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeBearer }
func (c oidcRelyingParty) IDTokenLifetime() time.Duration {
	return time.Duration(c.client.IDTokenSeconds) * time.Second
}
func (oidcRelyingParty) DevMode() bool { return false }

//nolint:revive // The external op.Client interface fixes this spelling.
func (oidcRelyingParty) RestrictAdditionalIdTokenScopes() func([]string) []string { return nil }

func (oidcRelyingParty) RestrictAdditionalAccessTokenScopes() func([]string) []string { return nil }
func (c oidcRelyingParty) IsScopeAllowed(scope string) bool {
	for _, allowed := range c.client.Scopes {
		if allowed == scope {
			return true
		}
	}
	return false
}
func (oidcRelyingParty) IDTokenUserinfoClaimsAssertion() bool { return false }
func (oidcRelyingParty) ClockSkew() time.Duration             { return 0 }

// discovery serves the provider metadata at the issuer's own
// /.well-known/openid-configuration. The issuer has a path, /oidc, which the
// engine's discovery route, fixed at the root, does not follow.
func (p *oidcProviderProtocol) discovery(w http.ResponseWriter, r *http.Request) {
	doc, err := p.service.Discovery(r.Context())
	if err != nil {
		writeEndSessionError(w, err)
		return
	}
	body, err := json.Marshal(doc)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// VerifyAuthRequest makes the whole authorization decision. The client and
// its exact redirect_uri come first, and a refusal before both are known is
// shown to the browser, never redirected. Once they are, the service decides
// where the browser goes, and every refusal after that is a redirect the
// service built, carrying state and iss (RFC 9207). The request handed back
// to the engine is reduced to one its own later checks accept, since there
// is nothing left for them to decide and their refusals would leave out iss.
func (p *oidcProviderProtocol) VerifyAuthRequest(ctx context.Context, r *op.Request[oidc.AuthRequest]) (*op.ClientRequest[oidc.AuthRequest], error) {
	form := r.Form
	client, err := p.service.AuthorizationClient(ctx, form.Get("client_id"), form.Get("redirect_uri"))
	if err != nil {
		return nil, oidcError(err)
	}
	redirect, err := p.service.StartAuthorization(ctx, client, service.OIDCAuthorizationRequest{
		ResponseType: form.Get("response_type"), ResponseMode: form.Get("response_mode"), Scope: form.Get("scope"),
		State: form.Get("state"), Nonce: form.Get("nonce"),
		CodeChallenge: form.Get("code_challenge"), CodeChallengeMethod: form.Get("code_challenge_method"),
		Prompt: form.Get("prompt"), MaxAge: form.Get("max_age"),
		RequestObject: form.Has("request") || form.Has("request_uri"),
		ClientIP:      middleware.ClientIPFromContext(ctx),
	}, form.Get("redirect_uri"))
	if err != nil {
		return nil, oidcError(err)
	}
	r.Data.ResponseType = oidc.ResponseTypeCode
	r.Data.Scopes = oidc.SpaceDelimitedArray{oidc.ScopeOpenID}
	r.Data.Prompt = nil
	r.Data.MaxAge = nil
	return &op.ClientRequest[oidc.AuthRequest]{Request: r, Client: oidcRelyingParty{client: client, authorization: redirect}}, nil
}

func (p *oidcProviderProtocol) Authorize(_ context.Context, r *op.ClientRequest[oidc.AuthRequest]) (*op.Redirect, error) {
	party, ok := r.Client.(oidcRelyingParty)
	if !ok || party.authorization == "" {
		return nil, oidc.ErrServerError()
	}
	return op.NewRedirect(party.authorization), nil
}

// VerifyClient authenticates the token endpoint's caller. A client assertion
// is not a supported method; anything else that fails is the one
// invalid_client, answered 401.
func (p *oidcProviderProtocol) VerifyClient(ctx context.Context, r *op.Request[op.ClientCredentials]) (op.Client, error) {
	if r.Data.ClientAssertion != "" || r.Data.ClientAssertionType != "" {
		return nil, op.NewStatusError(oidc.ErrInvalidClient(), http.StatusUnauthorized)
	}
	client, err := p.service.AuthenticateClient(ctx, r.Data.ClientID, r.Data.ClientSecret)
	if errors.Is(err, service.ErrUnauthenticated) {
		return nil, op.NewStatusError(oidc.ErrInvalidClient(), http.StatusUnauthorized)
	}
	if err != nil {
		return nil, oidcError(err)
	}
	return oidcRelyingParty{client: client}, nil
}

func (p *oidcProviderProtocol) CodeExchange(ctx context.Context, r *op.ClientRequest[oidc.AccessTokenRequest]) (*op.Response, error) {
	party, ok := r.Client.(oidcRelyingParty)
	if !ok {
		return nil, oidc.ErrServerError()
	}
	tokens, err := p.service.RedeemCode(ctx, party.client, r.Data.Code, r.Data.RedirectURI, r.Data.CodeVerifier)
	if err != nil {
		return nil, oidcError(err)
	}
	return op.NewResponse(&oidc.AccessTokenResponse{
		AccessToken: tokens.AccessToken, TokenType: oidc.BearerToken, ExpiresIn: tokens.ExpiresIn,
		IDToken: tokens.IDToken, Scope: oidc.SpaceDelimitedArray(strings.Fields(tokens.Scope)),
	}), nil
}

func (p *oidcProviderProtocol) UserInfo(ctx context.Context, r *op.Request[oidc.UserInfoRequest]) (*op.Response, error) {
	claims, err := p.service.UserInfo(ctx, r.Data.AccessToken)
	if errors.Is(err, service.ErrOIDCGrant) {
		return nil, op.NewStatusError(&oidc.Error{ErrorType: "invalid_token", Description: "the access token is not valid"}, http.StatusUnauthorized)
	}
	if err != nil {
		return nil, oidcError(err)
	}
	return op.NewResponse(claims), nil
}

// oidcLogoutBrowserCookie holds the secret that binds a sign-out
// confirmation to the browser shown its page. The __Host- prefix makes the
// browser refuse it unless it is Secure, host-only and on path /, so no
// sibling subdomain can set or overwrite it.
const oidcLogoutBrowserCookie = "__Host-oidc-logout"

// endSession serves RP-Initiated Logout itself, not through the engine,
// since it may answer with a page the human confirms on. A POST that carries
// confirm_ticket is that confirmation: it must say it came from this origin,
// it must carry the browser cookie the page set, and the ticket must be one
// this service minted for the session and that browser.
func (p *oidcProviderProtocol) endSession(w http.ResponseWriter, r *http.Request) {
	form := r.Form
	if r.Method == http.MethodPost && form.Has("confirm_ticket") {
		p.confirmEndSession(w, r)
		return
	}
	result, err := p.service.EndSession(r.Context(), service.OIDCEndSession{
		IDTokenHint: form.Get("id_token_hint"), ClientID: form.Get("client_id"),
		PostLogoutRedirectURI: form.Get("post_logout_redirect_uri"), State: form.Get("state"),
	})
	if err != nil {
		writeEndSessionError(w, err)
		return
	}
	if result.Confirm != nil {
		http.SetCookie(w, oidcLogoutCookie(result.Confirm.Browser, int(service.OIDCEndSessionConfirmationLifetime.Seconds())))
		ui.WriteOIDCSignOutConfirmation(w, service.OIDCEndSessionPath, *result.Confirm)
		return
	}
	http.Redirect(w, r, result.Redirect, http.StatusFound)
}

func (p *oidcProviderProtocol) confirmEndSession(w http.ResponseWriter, r *http.Request) {
	if !p.postedFromOwnOrigin(r) {
		http.Error(w, "invalid_request", http.StatusForbidden)
		return
	}
	browser := ""
	if cookie, err := r.Cookie(oidcLogoutBrowserCookie); err == nil {
		browser = cookie.Value
	}
	form := r.Form
	target, err := p.service.ConfirmEndSession(r.Context(), service.OIDCEndSessionConfirm{
		Ticket: form.Get("confirm_ticket"), Browser: browser, ClientID: form.Get("client_id"),
		PostLogoutRedirectURI: form.Get("post_logout_redirect_uri"), State: form.Get("state"),
	})
	if err != nil {
		writeEndSessionError(w, err)
		return
	}
	http.SetCookie(w, oidcLogoutCookie("", -1))
	// #nosec G710 -- ConfirmEndSession selects the local signed-out page or an exact client-registered redirect.
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// oidcLogoutCookie is the sign-out confirmation's browser cookie holding
// value for maxAge seconds; a negative maxAge deletes it. SameSite=Strict
// keeps every other site's request from carrying it, and HttpOnly keeps it
// from any script.
func oidcLogoutCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: oidcLogoutBrowserCookie, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
}

// postedFromOwnOrigin reports whether the browser says a POST came from the
// provider's own origin: its Origin header when it sent one, and otherwise
// its Referer. A POST that says neither is refused, as is Origin "null",
// which a browser sends when it will not say.
func (p *oidcProviderProtocol) postedFromOwnOrigin(r *http.Request) bool {
	own, err := p.service.Origin(r.Context())
	if err != nil {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		return origin == own
	}
	referer, err := url.Parse(r.Header.Get("Referer"))
	return err == nil && referer.Scheme != "" && referer.Scheme+"://"+referer.Host == own
}

func writeEndSessionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, service.ErrOIDCProviderDisabled):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, service.ErrInvalidArgument):
		http.Error(w, "invalid_request", http.StatusBadRequest)
	default:
		http.Error(w, "server_error", http.StatusInternalServerError)
	}
}

// oidcError is the protocol error a service error is answered with. An
// unexpected error is a server_error whose cause stays in the server's log.
func oidcError(err error) error {
	switch {
	case errors.Is(err, service.ErrOIDCProviderDisabled):
		return op.NewStatusError(oidc.ErrInvalidRequest().WithDescription("not found"), http.StatusNotFound)
	case errors.Is(err, service.ErrOIDCGrant):
		return oidc.ErrInvalidGrant()
	case errors.Is(err, service.ErrInvalidArgument):
		return oidc.ErrInvalidRequest().WithDescription("the request is not valid for this provider or client")
	case errors.Is(err, service.ErrUnavailable), errors.Is(err, service.ErrServiceUnavailable):
		return op.NewStatusError(&oidc.Error{ErrorType: "temporarily_unavailable"}, http.StatusServiceUnavailable)
	default:
		return oidc.ErrServerError()
	}
}

func (p *oidcProviderProtocol) handler() http.Handler {
	endpoints := op.Endpoints{
		Authorization: op.NewEndpoint(service.OIDCAuthorizePath),
		Token:         op.NewEndpoint(service.OIDCTokenPath),
		Userinfo:      op.NewEndpoint(service.OIDCUserInfoPath),
	}
	engine := op.RegisterServer(p, endpoints, op.WithServerCORSOptions(nil))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !p.service.Enabled(r.Context()) {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case service.OIDCTokenPath:
			w = challengeWriter{ResponseWriter: w, challenge: `Basic realm="oidc"`}
			if refused := refuseUnsupportedTokenRequest(w, r); refused {
				return
			}
		case service.OIDCUserInfoPath:
			challenge := "Bearer"
			if r.Header.Get("Authorization") != "" {
				challenge = `Bearer error="invalid_token"`
			}
			w = challengeWriter{ResponseWriter: w, challenge: challenge}
		case service.OIDCEndSessionPath:
			p.endSession(w, r)
			return
		case service.OIDCDiscoveryPath:
			p.discovery(w, r)
			return
		}
		engine.ServeHTTP(w, r)
	})
}

func (p *oidcProviderProtocol) register(mux *http.ServeMux) {
	handler := p.handler()
	for _, path := range oidcProviderPaths {
		mux.Handle(path, handler)
	}
}

// refuseUnsupportedTokenRequest answers, itself, the token requests the
// provider does not support: a grant other than authorization_code, and
// client authentication by assertion. The engine's own answers to them name
// the grant type or assertion type the request sent, and no error this
// provider gives repeats text from the request.
func refuseUnsupportedTokenRequest(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case r.Form.Get("grant_type") == "":
		writeOIDCJSONError(w, http.StatusBadRequest, oidc.ErrInvalidRequest().WithDescription("grant_type is required"))
	case r.Form.Get("grant_type") != string(oidc.GrantTypeCode):
		writeOIDCJSONError(w, http.StatusBadRequest, oidc.ErrUnsupportedGrantType().WithDescription("only authorization_code is supported"))
	case r.Form.Has("client_assertion") || r.Form.Has("client_assertion_type"):
		writeOIDCJSONError(w, http.StatusUnauthorized, oidc.ErrInvalidClient())
	default:
		return false
	}
	return true
}

func writeOIDCJSONError(w http.ResponseWriter, status int, e *oidc.Error) {
	body, err := json.Marshal(e)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// challengeWriter adds the WWW-Authenticate challenge a 401 must carry
// (RFC 6749 §5.2, RFC 6750 §3), which the engine does not write.
type challengeWriter struct {
	http.ResponseWriter
	challenge string
}

func (w challengeWriter) WriteHeader(status int) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", w.challenge)
	}
	w.ResponseWriter.WriteHeader(status)
}

// oidcProviderRequestBounds holds OpenID Connect requests to their shape
// before anything parses them: a bounded query and body, each parameter at
// most once (RFC 6749 §3.1), a form body on POST, the token endpoint by
// POST alone with nothing in the query, no access token in a URL (RFC 6750
// §2.3), and at most one Authorization header. Every answer on these routes
// is uncacheable and unframeable.
func oidcProviderRequestBounds(cfg *config.Config, next http.Handler) http.Handler {
	if !cfg.OIDCProviderEnabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isOIDCProviderPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if status, ok := oidcRequestShape(r); !ok {
			http.Error(w, "invalid_request", status)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxOIDCRequestBytes)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid_request", http.StatusBadRequest)
			return
		}
		for _, values := range r.Form {
			if len(values) != 1 {
				http.Error(w, "invalid_request", http.StatusBadRequest)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func isOIDCProviderPath(path string) bool {
	for _, p := range oidcProviderPaths {
		if path == p {
			return true
		}
	}
	return false
}

// oidcRequestShape is the method, media type and parameter placement a
// route accepts, and the status a request outside it is refused with.
func oidcRequestShape(r *http.Request) (int, bool) {
	if len(r.URL.RawQuery) > maxOIDCRequestBytes || len(r.Header.Values("Authorization")) > 1 {
		return http.StatusBadRequest, false
	}
	if r.URL.Path == service.OIDCDiscoveryPath {
		return http.StatusMethodNotAllowed, r.Method == http.MethodGet
	}
	switch r.Method {
	case http.MethodGet:
		if r.URL.Path == service.OIDCTokenPath {
			return http.StatusMethodNotAllowed, false
		}
	case http.MethodPost:
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if r.ContentLength != 0 && (err != nil || media != "application/x-www-form-urlencoded") {
			return http.StatusUnsupportedMediaType, false
		}
		if r.URL.Path == service.OIDCTokenPath && r.URL.RawQuery != "" {
			return http.StatusBadRequest, false
		}
	default:
		return http.StatusMethodNotAllowed, false
	}
	if r.URL.Path == service.OIDCUserInfoPath && r.URL.Query().Has("access_token") {
		return http.StatusBadRequest, false
	}
	return 0, true
}
