package apppages

import (
	"bytes"
	"crypto/rand"
	"embed"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"go.uber.org/zap"
)

// policyPlain is what a page without a script may do: show its own style.
const policyPlain = "default-src 'none'; style-src 'unsafe-inline'; img-src https:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// noReferrer is the referrer policy of a page that names no other: where a link leads learns nothing of the page.
const noReferrer = "no-referrer"

// somethingWrong is all a person is told of a fault. Its cause is in the log.
const somethingWrong = "something went wrong on our side: try again in a minute"

//go:embed assets
var assets embed.FS

var (
	// parsed are the pages, read once when the program starts. One that does not parse stops the start.
	parsed = template.Must(template.ParseFS(assets, "assets/*.html"))
	// style is the one every page has.
	style = template.CSS(asset("page.css")) //nolint:gosec // G203: a file of this package, and nothing anybody sent.
	// proveScript walks somebody through proving who they are. Every page with a script of its own runs it first.
	proveScript  = template.JS(asset("prove.js"))  //nolint:gosec // G203: a file of this package.
	signInScript = template.JS(asset("signin.js")) //nolint:gosec // G203: a file of this package.
	appsScript   = template.JS(asset("apps.js"))   //nolint:gosec // G203: a file of this package.
)

// asset returns a file of assets. One that is not there stops the start.
func asset(name string) string {
	read, err := assets.ReadFile("assets/" + name)
	if err != nil {
		panic(err)
	}
	return string(read)
}

// policyScript returns what a page that runs ours may do: that one script and this service's own calls, and where a
// captcha is asked for, that provider's.
func policyScript(nonce string, captcha Captcha) string {
	runs, calls, frames := "'nonce-"+nonce+"'", "'self'", ""
	if isSecureOrigin(captcha.Script) {
		runs += " " + captcha.Script
		calls += " " + captcha.Script
	}
	if isSecureOrigin(captcha.Frame) {
		frames = "; frame-src " + captcha.Frame
	}
	return policyPlain + "; script-src " + runs + "; connect-src " + calls + frames
}

// policyForm returns what a page with one form may do.
func policyForm(target, nonce string) string {
	policy := strings.Replace(policyPlain, "form-action 'none'", "form-action "+target, 1)
	if nonce == "" {
		return policy
	}
	return policy + "; script-src 'nonce-" + nonce + "'"
}

// plainHost is a host and its port in the characters that a policy can hold and that end no part of one.
var plainHost = regexp.MustCompile(`^([A-Za-z0-9.-]+|\[::1\])(:[0-9]{1,5})?$`)

// originOf returns the origin of an address that a form of a person's may be sent to: https, or http on this machine
// by its number. It says false of any other.
func originOf(address string) (string, bool) {
	u, err := url.Parse(address)
	if err != nil || u.User != nil || !plainHost.MatchString(u.Host) {
		return "", false
	}
	here := u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if u.Scheme == "https" || u.Scheme == "http" && here {
		return u.Scheme + "://" + u.Host, true
	}
	return "", false
}

// isSecureOrigin says whether a setting is exactly https and a host, and so may stand in a policy.
func isSecureOrigin(setting string) bool {
	origin, ok := originOf(setting)
	return ok && origin == setting && strings.HasPrefix(setting, "https://")
}

// page is what a page is written with. Data goes in by html/template, which writes everything as text.
type page struct {
	Name     string
	Status   int
	Policy   string
	Referrer string
	Nonce    string
	Script   template.JS
	Data     any
}

// written is what a file of assets is filled in with.
type written struct {
	Look   Look
	Style  template.CSS
	Script template.JS
	Nonce  string
	Data   any
}

// write writes a page whole, in the look of the project that the request is for, or an error where it cannot be made:
// never half of one.
func (p *Pages) write(w http.ResponseWriter, r *http.Request, what page) {
	look := p.settings.Look(r.Context())
	// The mark is held to what the policy lets a page show.
	if u, err := url.Parse(look.LogoURL); err != nil || u.Scheme != "https" {
		look.LogoURL = ""
	}
	var made bytes.Buffer
	err := parsed.ExecuteTemplate(&made, what.Name, written{
		Look:   look,
		Style:  template.CSS(tonesOf(look.Color)) + style, //nolint:gosec // G203: numbers that were worked out here.
		Script: what.Script, Nonce: what.Nonce, Data: what.Data,
	})
	if err != nil {
		p.log.Error("page_failed", zap.String("page", what.Name), zap.Error(err))
		writeText(w, http.StatusInternalServerError, somethingWrong)
		return
	}
	setHeaders(w.Header(), "text/html; charset=utf-8", what.Policy, what.Referrer)
	w.WriteHeader(what.Status)
	_, _ = w.Write(made.Bytes()) // Where this fails the browser is gone, and there is nobody left to tell.
}

// writeText answers in one sentence, for a program.
func writeText(w http.ResponseWriter, status int, say string) {
	setHeaders(w.Header(), "text/plain; charset=utf-8", policyPlain, noReferrer)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, say+"\n") // As above: nobody is left to tell.
}

// setHeaders sets what every answer of a page carries, in place of whatever the address it is served at has set.
func setHeaders(h http.Header, media, policy, referrer string) {
	if referrer == "" {
		referrer = noReferrer
	}
	h.Set("Content-Type", media)
	h.Set("Content-Security-Policy", policy)
	h.Set("Referrer-Policy", referrer)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

// nonce returns what lets one script of one answer run.
func nonce() string { return rand.Text() }
