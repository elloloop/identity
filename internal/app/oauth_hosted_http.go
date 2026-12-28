package app

import (
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/service"
)

// hostedOAuthHandler is what the pages of a sign-in with a provider (hostedPages) need of the browser they are opened
// in: the cookie that ties a callback to the browser it began in, and the one address a provider is told to come back
// to. That is <this-origin>/oauth/callback/{provider}, read from the request, so it is the same at both ends.
type hostedOAuthHandler struct{}

const (
	hostedOAuthCSRFCookiePrefix = "__Host-oauth_csrf_"
	hostedOAuthCSRFMaxTokens    = 16
)

// hostedAppCodeChallenge returns the app's own PKCE challenge from a /start
// query, or "" when it sent neither code_challenge nor code_challenge_method.
// ok=false refuses any other pair: the method must be S256 (RFC 7636's plain
// would put the verifier itself in the browser's address bar) and the
// challenge an S256 challenge.
func hostedAppCodeChallenge(q url.Values) (challenge string, ok bool) {
	challenge, method := q.Get("code_challenge"), q.Get("code_challenge_method")
	if challenge == "" && method == "" {
		return "", true
	}
	return challenge, method == "S256" && service.ValidS256Challenge(challenge)
}

// finishCallback spends the flow's CSRF token and redirects to target, a
// return_to recovered from the signed, tamper-proof hosted state token whose
// value was validated against its project's return-URL allowlist at /start.
func (h *hostedOAuthHandler) finishCallback(w http.ResponseWriter, r *http.Request, provider string, csrfTokens []string, spent, target string) {
	remainingCSRFTokens := removeHostedOAuthCSRFToken(csrfTokens, spent)
	maxAge := 900
	if len(remainingCSRFTokens) == 0 {
		maxAge = -1
	}
	http.SetCookie(w, hostedOAuthCSRFCookie(provider, remainingCSRFTokens, maxAge))
	// #nosec G710 -- target is built on the state token's allowlisted
	// return_to, not raw request input.
	http.Redirect(w, r, target, http.StatusFound)
}

func hostedOAuthCSRFCookie(provider string, tokens []string, maxAge int) *http.Cookie {
	sameSite := http.SameSiteLaxMode
	if provider == "apple" {
		sameSite = http.SameSiteNoneMode
	}
	return &http.Cookie{ // #nosec G124 -- Secure and HttpOnly are fixed; SameSite is Lax or None for Apple's cross-site form POST.
		Name:     hostedOAuthCSRFCookieName(provider),
		Value:    strings.Join(tokens, "."),
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: sameSite,
	}
}

func hostedOAuthCSRFCookieName(provider string) string {
	return hostedOAuthCSRFCookiePrefix + provider
}

func hostedOAuthCSRFTokens(r *http.Request, provider string) ([]string, bool) {
	var value string
	found := false
	for _, cookie := range r.Cookies() {
		if cookie.Name != hostedOAuthCSRFCookieName(provider) {
			continue
		}
		if found {
			return nil, false
		}
		found = true
		value = cookie.Value
	}
	if !found {
		return nil, false
	}
	tokens := strings.Split(value, ".")
	if len(tokens) > hostedOAuthCSRFMaxTokens {
		return nil, false
	}
	for _, token := range tokens {
		if token == "" {
			return nil, false
		}
	}
	return tokens, true
}

func appendHostedOAuthCSRFToken(tokens []string, token string) []string {
	if len(tokens) == hostedOAuthCSRFMaxTokens {
		tokens = tokens[1:]
	}
	return append(tokens, token)
}

func removeHostedOAuthCSRFToken(tokens []string, token string) []string {
	remaining := make([]string, 0, len(tokens))
	for _, candidate := range tokens {
		if candidate != token {
			remaining = append(remaining, candidate)
		}
	}
	return remaining
}

// callbackURL reconstructs this server's single redirect URI for the
// provider from the incoming request, honoring X-Forwarded-Proto /
// X-Forwarded-Host when present (set by a trusted reverse proxy). The
// value must be identical at /start and /callback time and must match
// the URI registered with the provider exactly.
func (h *hostedOAuthHandler) callbackURL(r *http.Request, provider string) string {
	origin := ui.RequestOrigin(r)
	return origin.Scheme + "://" + origin.Host + "/oauth/callback/" + provider
}

// codePageRefusal is why a sign-in may not return to this server's code
// page: a fixed reason for the log, and the message the 400 answers with.
type codePageRefusal struct {
	reason  string
	message string
}

// codePageReturnRefusal says why a sign-in may not return to this server's
// code page, or nil when it may, or when returnTo names another page. The
// code page is ui.CodePagePath on the hostname the request reached, on any
// port. The page shows the code for a human to copy, so the sign-in must be
// bound to the app with an S256 challenge, and any state must be one the
// page shows. And only an allowlist entry naming the page exactly admits it:
// an origin, path-prefix or wildcard entry that happens to cover it does not
// opt a deployment into a page whose code a human is asked to hand over.
// The page enforces that last rule itself, on every host; refusing here
// tells the app before the human signs in.
func codePageReturnRefusal(r *http.Request, allowlist service.ReturnAllowlist, returnTo, appCodeChallenge string) *codePageRefusal {
	u, err := url.Parse(returnTo)
	if err != nil {
		// Allows admitted this value, so this cannot happen; refuse rather
		// than skip the checks if it ever does.
		return &codePageRefusal{reason: "unparsable", message: "return_to is not allowed"}
	}
	if !strings.EqualFold(u.Hostname(), ui.RequestOrigin(r).Hostname()) || path.Clean(u.Path) != ui.CodePagePath {
		return nil
	}
	query := u.Query()
	switch {
	case u.Path != ui.CodePagePath:
		return &codePageRefusal{reason: "path_not_exact", message: "a code page return_to must name the page as exactly " + ui.CodePagePath}
	case !allowlist.AllowsExactly(returnTo):
		return &codePageRefusal{reason: "not_listed_exactly", message: "return_to is not allowed: the code page must be listed exactly"}
	case appCodeChallenge == "":
		return &codePageRefusal{
			reason:  "no_code_challenge",
			message: "a sign-in that returns to the code page needs code_challenge with code_challenge_method=S256",
		}
	case query.Has("state") && !ui.ValidCodePageState(query.Get("state")):
		return &codePageRefusal{
			reason: "state_not_hex",
			message: fmt.Sprintf("the state of a code page return_to must be %d to %d lowercase hex characters",
				ui.CodePageStateMinLen, ui.CodePageStateMaxLen),
		}
	}
	return nil
}

// pathProvider extracts the {provider} path segment after prefix and
// rejects any extra path elements (e.g. /oauth/start/google/extra).
func pathProvider(path, prefix string) string {
	rest := strings.TrimPrefix(path, prefix)
	if rest == "" || strings.Contains(rest, "/") {
		return ""
	}
	return strings.ToLower(rest)
}

// appendQueryParam adds key=value to base's query string, preserving any
// existing query. On a malformed base URL it falls back to a simple
// concatenation so the user still lands somewhere on the app origin.
func appendQueryParam(base, key, value string) string {
	u, err := url.Parse(base)
	if err != nil {
		sep := "?"
		if strings.Contains(base, "?") {
			sep = "&"
		}
		return base + sep + url.QueryEscape(key) + "=" + url.QueryEscape(value)
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}
