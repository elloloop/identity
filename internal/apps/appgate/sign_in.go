package appgate

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"go.uber.org/zap"
)

// started is what the state of a sign-in holds, sealed. The browser is tied to it by a secret in a cookie.
type started struct {
	Verifier string `json:"v"`
	Nonce    string `json:"n"`
	Back     string `json:"b"`
	// Browser is the digest of the secret in browserCookie.
	Browser   string `json:"w"`
	ExpiresAt int64  `json:"e"`
}

// maxBackBytes is the longest address inside a tool that is gone back to. It keeps the state within what the identity
// service takes. A longer one leads to the tool's front page.
const maxBackBytes = 400

// What the pages of a gate say.
const (
	saysNotOpened = "This tool is not open to you. Ask your administrator for it."
	saysOver      = "This sign-in is over, or it began in another browser."
	saysFailed    = "The sign-in did not work. Please try again."
	saysAway      = "Nobody can sign in at the moment. Please try again in a minute."
	saysSetWrong  = "This tool is not set up right. Please tell your administrator."
	saysSignOut   = "Do you want to sign out?"
	saysHalfOut   = "You are signed out of this tool, but could not be signed out of your account. Please try again in a minute."
)

// start sends a browser to sign in for a tool.
func (g *Gate) start(w http.ResponseWriter, r *http.Request) {
	tool := g.tools[r.PathValue("tool")]
	// Two tabs share the secret, so that neither undoes the sign-in of the other.
	browser := rand.Text()
	if cookie, err := r.Cookie(browserCookie); err == nil && cookie.Value != "" {
		browser = cookie.Value
	}
	// One such text is shorter than a verifier may be.
	verifier, nonce := rand.Text()+rand.Text(), rand.Text()
	state, err := g.seal.seal(startedUse, tool.Name, started{
		Verifier: verifier, Nonce: nonce, Back: goodBack(r.URL.Query().Get("back")), Browser: digest(browser),
		ExpiresAt: g.now() + signInLasts.Milliseconds(),
	})
	if err != nil {
		g.log.Error("sign_in_not_started", zap.String("tool", tool.Name), zap.Error(err))
		say(w, http.StatusInternalServerError, saysFailed, tool)
		return
	}
	address, err := g.identity.SignInURL(r.Context(), tool, state, nonce, digest(verifier))
	if err != nil {
		g.log.Warn("sign_in_not_started", zap.String("tool", tool.Name), zap.Error(err))
		say(w, http.StatusServiceUnavailable, saysAway, tool)
		return
	}
	setCookie(w, browserCookie, browser, signInLasts)
	sendTo(w, address, http.StatusFound)
}

// digest returns the SHA-256 of a secret as it stands in an address, which is also how a verifier is told beforehand.
func digest(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// goodBack returns the address inside the tool to go back to, or "/". It is never one of the gate's own, which would
// lead round for ever.
func goodBack(raw string) string {
	if len(raw) > maxBackBytes || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsFunc(raw, notInAddress) {
		return "/"
	}
	address, err := url.Parse(raw)
	if err != nil || strings.HasPrefix(path.Clean(address.Path)+"/", ownPath) {
		return "/"
	}
	return raw
}

// notInAddress says whether a character never stands in an address as it is.
func notInAddress(r rune) bool {
	return r <= ' ' || r > '~' || r == '"' || r == '\\'
}

// back takes the browser that comes back from the identity service, and lets it in.
func (g *Gate) back(w http.ResponseWriter, r *http.Request) {
	tool, query, now := g.tools[r.PathValue("tool")], r.URL.Query(), g.now()
	begun, ok := g.begunBy(r, tool, now)
	if !ok {
		say(w, http.StatusBadRequest, saysOver, tool)
		return
	}
	if query.Has("error") {
		g.notOpened(w, tool, &refusedError{code: protocolCode(query.Get("error"))})
		return
	}
	// Before the code is spent, as without it nothing can be asked.
	network, ok := g.networkOf(r, tool)
	if !ok {
		say(w, http.StatusInternalServerError, saysSetWrong, tool)
		return
	}
	session, idToken, err := g.identity.Redeem(r.Context(), tool, query.Get("code"), begun.Verifier, begun.Nonce)
	if err != nil {
		g.notOpened(w, tool, err)
		return
	}
	found, ok := g.answers.about(r.Context(), tool, answer{SessionID: session}, network, now)
	if !ok {
		say(w, http.StatusServiceUnavailable, saysAway, tool)
		return
	}
	who := []zap.Field{zap.String("tool", tool.Name), zap.String("app_session_id", session), zap.String("user_id", found.UserID)}
	// A page and no redirect: whoever may not enter would go round for ever.
	if !found.Open || found.ExpiresAtMs <= now {
		g.log.Info("tool_not_opened", who...)
		say(w, http.StatusForbidden, saysNotOpened, tool)
		return
	}
	if err := g.letIn(w, tool, found, idToken, now); err != nil {
		g.log.Error("sign_in_failed", append(who, zap.Error(err))...)
		say(w, http.StatusInternalServerError, saysFailed, tool)
		return
	}
	g.log.Info("tool_opened", who...)
	sendTo(w, tool.Origin+begun.Back, http.StatusFound)
}

// begunBy returns the sign-in that a browser comes back from, where this very browser began it for this tool.
func (g *Gate) begunBy(r *http.Request, tool Tool, nowMs int64) (begun started, ok bool) {
	query := r.URL.Query()
	if !g.seal.open(startedUse, tool.Name, query.Get("state"), &begun) || begun.ExpiresAt <= nowMs {
		return started{}, false
	}
	cookie, err := r.Cookie(browserCookie)
	if err != nil || subtle.ConstantTimeCompare([]byte(digest(cookie.Value)), []byte(begun.Browser)) != 1 {
		return started{}, false
	}
	if query.Has("iss") && query.Get("iss") != g.config.Issuer {
		return started{}, false
	}
	return begun, true
}

// letIn sets the cookies of somebody who is inside now: who they are, and the id token, by which they sign out.
func (g *Gate) letIn(w http.ResponseWriter, tool Tool, found answer, idToken string, nowMs int64) error {
	inside, err := g.seal.seal(insideUse, tool.Name, found)
	if err != nil {
		return err
	}
	token, err := g.seal.seal(idTokenUse, tool.Name, idToken)
	if err != nil {
		return err
	}
	lasts := time.Duration(found.ExpiresAtMs-nowMs) * time.Millisecond
	setCookie(w, insideCookie, inside, lasts)
	setCookie(w, idTokenCookie, token, lasts)
	return nil
}

// notOpened answers a sign-in that ended without a session.
func (g *Gate) notOpened(w http.ResponseWriter, tool Tool, err error) {
	why := []zap.Field{zap.String("tool", tool.Name), zap.Error(err)}
	code := ""
	var refused *refusedError
	if errors.As(err, &refused) {
		code = refused.code
	}
	switch {
	case errors.Is(err, errAway):
		g.log.Warn("sign_in_failed", why...)
		say(w, http.StatusServiceUnavailable, saysAway, tool)
	case code == codeDenied:
		g.log.Info("tool_not_opened", why...)
		say(w, http.StatusForbidden, saysNotOpened, tool)
	case code == codeSpent:
		g.log.Info("sign_in_failed", why...)
		say(w, http.StatusBadRequest, saysOver, tool)
	default:
		g.log.Error("sign_in_failed", why...)
		say(w, http.StatusBadGateway, saysFailed, tool)
	}
}

// signOut signs somebody out of a tool, and sends them on to end the app session at the identity service.
func (g *Gate) signOut(w http.ResponseWriter, r *http.Request) {
	tool := g.tools[r.PathValue("tool")]
	// A page of another site could else sign somebody out by a link.
	if from := r.Header.Get("Sec-Fetch-Site"); from != "same-origin" && from != "none" {
		writePage(w, http.StatusOK, saysSignOut, tool, tool.Origin+ownPath+tool.Name+signOutWord)
		return
	}
	if inside, ok := g.insideOf(r, tool, g.now()); ok {
		g.answers.forget(tool.Name, inside.SessionID, inside.ExpiresAtMs)
		g.log.Info("app_session_left",
			zap.String("tool", tool.Name), zap.String("app_session_id", inside.SessionID), zap.String("user_id", inside.UserID))
	}
	setCookie(w, insideCookie, "", -time.Second)
	setCookie(w, idTokenCookie, "", -time.Second)
	var idToken string
	if cookie, err := r.Cookie(idTokenCookie); err != nil || !g.seal.open(idTokenUse, tool.Name, cookie.Value, &idToken) {
		sendTo(w, tool.Origin+"/", http.StatusFound)
		return
	}
	address, err := g.identity.SignOutURL(r.Context(), tool, idToken)
	if err != nil {
		g.log.Warn("sign_out_not_finished", zap.String("tool", tool.Name), zap.Error(err))
		say(w, http.StatusServiceUnavailable, saysHalfOut, tool)
		return
	}
	sendTo(w, address, http.StatusFound)
}

// setCookie sets one cookie on a tool's host, for a time. One that is over takes the cookie away.
func setCookie(w http.ResponseWriter, name, value string, lasts time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(math.Ceil(lasts.Seconds())),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// pageStyle is the style of every page of a gate. The policy names it by its digest.
const pageStyle = `:root{color-scheme:light dark}` +
	`body{margin:0;min-height:100vh;display:grid;place-items:center;font:1rem/1.5 system-ui,sans-serif}` +
	`h1{font-size:1.25rem;font-weight:600}` +
	`main{max-width:26rem;padding:2rem;text-align:center}` +
	`a{display:inline-block;margin:.5rem;padding:.6rem 1.2rem;border:1px solid;border-radius:.5rem;color:inherit;text-decoration:none}` +
	`a:focus-visible{outline:3px solid;outline-offset:2px}`

var (
	page = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Says}}</title>
<style>` + pageStyle + `</style>
</head>
<body>
<main>
<h1>{{.Says}}</h1>
{{with .SignOut}}<a href="{{.}}">Sign out</a>{{end}}
<a href="{{.Front}}">Go to the tool</a>
</main>
</body>
</html>
`))
	pagePolicy = "default-src 'none'; style-src 'sha256-" + styleDigest() + "'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

// styleDigest returns the digest of pageStyle as a policy writes it.
func styleDigest() string {
	sum := sha256.Sum256([]byte(pageStyle))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// say writes one sentence as a page, with a link to the tool's front page. Nothing of the request may be in it.
func say(w http.ResponseWriter, status int, sentence string, tool Tool) {
	writePage(w, status, sentence, tool, "")
}

// writePage writes a page as say does, and where signOut is an address, a button that leads there.
func writePage(w http.ResponseWriter, status int, sentence string, tool Tool, signOut string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", pagePolicy)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	// The status is out, so all that can still fail is a browser that has gone.
	_ = page.Execute(w, struct{ Says, Front, SignOut string }{sentence, tool.Origin + "/", signOut})
}
