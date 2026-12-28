package app

import (
	"crypto/rand"
	"errors"
	"net/http"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
)

// Where a browser is sent through to sign in with a provider, before the provider's name.
const (
	hostedStartPath    = "/oauth/start/"
	hostedCallbackPath = "/oauth/callback/"
)

// hostedPages are the addresses of a hosted sign-in:
//
//	GET /oauth/start/{provider}?return_to=<the app's address>[&code_challenge=<S256>&code_challenge_method=S256]
//	GET or POST /oauth/callback/{provider}, the one address a provider is told to come back to
//	GET /auth/code, which shows a code to a person whose app has no page of its own
type hostedPages struct {
	flow hosted
	// browser keeps the cookie that binds a sign-in to the browser it was begun in, and reads this server's address off a
	// request.
	browser *hostedOAuthHandler
}

func newHostedPages(h *host, a *areas) hostedPages {
	return hostedPages{flow: hosted{h, a}, browser: &hostedOAuthHandler{}}
}

func (p hostedPages) mount(mux *http.ServeMux) {
	mux.HandleFunc(hostedStartPath, unkept(p.start))
	mux.HandleFunc(hostedCallbackPath, unkept(p.callback))
	mux.Handle(ui.CodePagePath, ui.CodePageHandler(p.flow.h.kept.auth))
}

// unkept has no browser and no server on the way keep an answer: where it sends the browser is good once, and names the
// sign-in or carries its code.
func unkept(page http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		page(w, r)
	}
}

// start sends a browser on to a provider. Everything the app asks for is checked before that, so that an app which asks
// wrongly learns so before anybody has signed in.
func (p hostedPages) start(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	provider := pathProvider(r.URL.Path, hostedStartPath)
	if provider == "" {
		http.Error(w, "provider is required", http.StatusBadRequest)
		return
	}
	log := p.flow.h.log.With(zap.String("provider", provider))

	query := r.URL.Query()
	returnTo := strings.TrimSpace(query.Get("return_to"))
	allowed, err := p.flow.h.kept.auth.ReturnAllowlist(r.Context())
	if err != nil {
		log.Error("hosted_oauth_return_urls_unavailable", zap.Error(err))
		http.Error(w, "the project's return URLs are unavailable", http.StatusServiceUnavailable)
		return
	}
	if !allowed.Allows(returnTo) {
		// The answer does not say the address, as anybody can write one.
		log.Info("hosted_oauth_return_to_rejected")
		http.Error(w, "return_to is not allowed", http.StatusBadRequest)
		return
	}
	challenge, ok := hostedAppCodeChallenge(query)
	if !ok {
		log.Info("hosted_oauth_code_challenge_rejected")
		http.Error(w, "code_challenge must be an S256 challenge sent with code_challenge_method=S256", http.StatusBadRequest)
		return
	}
	if refused := codePageReturnRefusal(r, allowed, returnTo, challenge); refused != nil {
		log.Info("hosted_oauth_code_page_return_rejected", zap.String("reason", refused.reason))
		http.Error(w, refused.message, http.StatusBadRequest)
		return
	}

	// The callback comes to this server's own host, and only the state says whose it is. So the state gets the key this
	// request was let in with, which is the header's where both are there.
	projectKey := r.Header.Get(middleware.ProjectKeyHeader)
	if projectKey == "" {
		projectKey = query.Get(middleware.ProjectKeyParam)
	}
	token := rand.Text()
	page, err := p.flow.begin(r.Context(), provider, p.browser.callbackURL(r, provider), returnTo, token, challenge, projectKey)
	if err != nil {
		http.Error(w, "could not start oauth", p.failed(r, provider, "hosted_oauth_start_failed", err))
		return
	}
	// A cookie that cannot be read binds no sign-in any more, so this one begins it again.
	tokens, ok := hostedOAuthCSRFTokens(r, provider)
	if !ok {
		tokens = nil
	}
	http.SetCookie(w, hostedOAuthCSRFCookie(provider, appendHostedOAuthCSRFToken(tokens, token), hostedCookieSeconds))
	http.Redirect(w, r, page, http.StatusFound) // #nosec G710 -- the provider's page, made by this server.
}

// hostedCookieSeconds is how long a browser may take at a provider.
const hostedCookieSeconds = 900

// callback takes the browser back from a provider and sends it to its app, with a code or with why there is none.
func (p hostedPages) callback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, middleware.OAuthFormMaxBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	provider := pathProvider(r.URL.Path, hostedCallbackPath)
	if provider == "" {
		http.Error(w, "provider is required", http.StatusBadRequest)
		return
	}
	tokens, ok := hostedOAuthCSRFTokens(r, provider)
	if !ok {
		p.flow.h.log.Info("hosted_oauth_csrf_cookie_invalid", zap.String("provider", provider))
		http.Error(w, "oauth failed", http.StatusBadRequest)
		return
	}
	answer := identity.Redirect{Code: r.FormValue("code"), AppleUserJSON: r.FormValue("user")}
	target, spent, err := p.flow.back(r.Context(), provider, r.FormValue("state"), answer, r.FormValue("error") != "", tokens)
	if err != nil {
		http.Error(w, "oauth failed", p.failed(r, provider, "hosted_oauth_callback_failed", err))
		return
	}
	p.browser.finishCallback(w, r, provider, tokens, spent, target)
}

// failed writes the line of a sign-in that did not go on, and returns the status to answer with.
func (p hostedPages) failed(r *http.Request, provider, line string, err error) (status int) {
	projectID := identity.ProjectOf(r.Context()).ID
	if refused, is := errors.AsType[*identity.Refusal](err); is {
		refusal.Log(r.Context(), p.flow.h.log, refusal.MsgRPC, refused.Reason,
			refusal.Path(r.URL.Path), refusal.Provider(provider), refusal.ProjectID(projectID))
		return http.StatusBadRequest
	}
	p.flow.h.log.Error(line, zap.String("provider", provider), zap.String("project_id", projectID), zap.Error(err))
	return http.StatusServiceUnavailable
}
