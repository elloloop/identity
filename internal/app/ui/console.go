package ui

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
)

//go:embed console_assets/index.html
var consoleFS embed.FS

// ConsolePath is where the project console is served.
const ConsolePath = service.ConsolePagePath

// consolePageFile is the console's one document: markup, style and script.
const consolePageFile = "console_assets/index.html"

// consoleNonceBytes is the size of the random value a response's inline style
// and script are admitted by.
const consoleNonceBytes = 24

// consoleAllowedMethods is what the page answers to; it changes nothing.
const consoleAllowedMethods = http.MethodGet + ", " + http.MethodHead

// The console's Content-Security-Policy, one directive each. The page is a
// single document that signs a human in and holds their tokens in memory, so
// it runs nothing but its own inline style and script, each admitted by a
// nonce minted for the response, and talks to nothing but this server.
const (
	consoleCSPDefault = "default-src 'none'"
	consoleCSPScript  = "script-src "
	consoleCSPStyle   = "style-src "
	consoleCSPConnect = "connect-src 'self'"
	consoleCSPImages  = "img-src 'self' data:"
	consoleCSPBaseURI = "base-uri 'none'"
	consoleCSPForms   = "form-action 'none'"
	consoleCSPFraming = "frame-ancestors 'none'"
	consoleCSPJoin    = "; "
)

// ConsoleOptions is what the server tells the page at render time.
type ConsoleOptions struct {
	// ProjectKey is the developer project's publishable key. The page sends
	// it in X-Project-Key with every call, sign-in included, so each reaches
	// the project console accounts belong to whatever address the page was
	// opened on. It is a public lookup key, not a secret. Empty when the
	// project has none, in which case the page's calls resolve by its host.
	ProjectKey string `json:"projectKey"`
	// SettingsApplyWithinSeconds is how long a saved change can take to govern
	// sign-ins: the lifetime of the server's project-resolution cache, which
	// goes on answering from the settings it read until then. 0 means a saved
	// change applies immediately. The page tells the human, so that a setting
	// they just saved and do not yet see enforced is not taken for a failure.
	SettingsApplyWithinSeconds int `json:"settingsApplyWithinSeconds"`
	// SignUp is where the page lets a new developer get an account: one of
	// the ConsoleSignUp values.
	SignUp string `json:"signUp"`
	// PasswordReset reports whether the page offers to mail a reset link for
	// a forgotten password.
	PasswordReset bool `json:"passwordReset"`
	// PolicyRanges is, for each policy value a project sets, the least and most
	// the server lets it hold and the value it takes when left empty, keyed by
	// its path in the project's config. The page builds its number fields from
	// them, so it never copies a bound the server owns.
	PolicyRanges map[string]ConsolePolicyRange `json:"policyRanges"`
}

// ConsolePolicyRange is what a project may hold for one policy value.
type ConsolePolicyRange struct {
	Min     int64 `json:"min"`
	Max     int64 `json:"max"`
	Default int64 `json:"default"`
}

// ConsolePolicyRanges reads each policy value's range under cfg: the compiled
// bounds narrowed by the operator's own (GATEWAY_PROJECT_POLICY_BOUNDS).
func ConsolePolicyRanges(cfg *config.Config) map[string]ConsolePolicyRange {
	values := config.PolicyValues()
	ranges := make(map[string]ConsolePolicyRange, len(values))
	for _, v := range values {
		lo, hi := v.Range(cfg)
		ranges[v.Path] = ConsolePolicyRange{Min: lo, Max: hi, Default: v.Default}
	}
	return ranges
}

// Where the console lets a new developer get an account. The page itself
// signs people up, except where the server asks for a check that a human is
// human at sign-up: the page cannot show one, so it links to the server's own
// sign-in page, which can. Where the developer project lets nobody sign up,
// the page offers no way to.
const (
	ConsoleSignUpHere   = "console"
	ConsoleSignUpHosted = "hosted"
	ConsoleSignUpNone   = ""
)

// ConsoleSignUp is where the console offers sign-up; open reports whether the
// developer project lets people create their own email accounts, and captcha
// is what that project asks of a page at sign-up.
func ConsoleSignUp(captcha service.HostedUICaptcha, open bool) string {
	switch {
	case !open:
		return ConsoleSignUpNone
	case captcha.EnforceSignup:
		return ConsoleSignUpHosted
	default:
		return ConsoleSignUpHere
	}
}

// ConsolePasswordReset reports whether the console offers a reset link for a
// forgotten password: the developer project lets people reset their own, and
// the project asks first for no check that a human is human, which the page
// could not show.
func ConsolePasswordReset(open bool, captcha service.HostedUICaptcha) bool {
	return open && !captcha.EnforceReset
}

// consolePage is what the page template renders.
type consolePage struct {
	Nonce string
	// Options reaches the page's script as a JSON object. html/template
	// encodes a value in a script as JSON and escapes what could end the
	// script, so the options are data there whatever they hold.
	Options ConsoleOptions
}

// ConsoleHandler serves the project console page with the options it reads
// for each request: at ConsolePath, and at each of linked, the pages right
// under it that the links in the developer project's mail lead to. The page
// reads from its address which of them it opens.
func ConsoleHandler(linked []string, options func(*http.Request) (ConsoleOptions, error)) http.Handler {
	page := template.Must(template.ParseFS(consoleFS, consolePageFile))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The page builds every address it calls relative to ConsolePath, so
		// it is served right under it and nowhere else.
		link, under := strings.CutPrefix(r.URL.Path, ConsolePath)
		if !under || link != "" && !slices.Contains(linked, link) {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", consoleAllowedMethods)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		opts, err := options(r)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		nonceBytes := make([]byte, consoleNonceBytes)
		if _, err := rand.Read(nonceBytes); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		// The URL-safe alphabet, so html/template has nothing to escape in
		// the nonce attributes.
		nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
		var body bytes.Buffer
		if err := page.Execute(&body, consolePage{Nonce: nonce, Options: opts}); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", consoleCSP(nonce))
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Length", strconv.Itoa(body.Len()))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body.Bytes())
	})
}

// consoleCSP is the page's policy for a response whose inline style and
// script carry nonce.
func consoleCSP(nonce string) string {
	source := "'nonce-" + nonce + "'"
	return strings.Join([]string{
		consoleCSPDefault,
		consoleCSPScript + source,
		consoleCSPStyle + source,
		consoleCSPConnect,
		consoleCSPImages,
		consoleCSPBaseURI,
		consoleCSPForms,
		consoleCSPFraming,
	}, consoleCSPJoin)
}
