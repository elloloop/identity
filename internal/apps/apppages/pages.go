// Package apppages is the pages a person sees on the way into an app, and out of it: the one that asks who they are and
// shows the app, the list of their apps, and those that answer in one line. They run in the person's browser and are
// given nothing that the person could not have asked for: whatever they show of an app or an account they read by the
// service's own calls, with the person's own token, which lives in the page's memory and nowhere else.
//
// A project that has pages of its own uses the same calls and none of these.
package apppages

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
)

// AppsPath is where a person's apps are listed.
const AppsPath = "/auth/apps"

// Captcha is how the host tells people from programs before a password is tried. An empty Provider asks for nothing.
type Captcha struct {
	Provider string
	SiteKey  string
	// Script and Frame are the origin its script comes from and the one its picture is shown from.
	Script string
	Frame  string
}

// Look is whose pages they are. Any part of it may be empty.
type Look struct {
	Name string
	// LogoURL is the project's mark, where the project may show it.
	LogoURL string
	// Color is "#rrggbb". The pages work all their tones out of it, and any other text counts as none.
	Color string
	// Nobodys says that the page is at a host which no project has. All else is empty then, and the page names no project
	// later either, whatever its script is told.
	Nobodys bool
}

// Initial stands for a project that has no mark.
func (l Look) Initial() string {
	for _, letter := range l.Name {
		return strings.ToUpper(string(letter))
	}
	return ""
}

// Settings reads what a page needs to know before anybody signed in.
type Settings interface {
	Captcha(ctx context.Context) (Captcha, error)
	// Look is that of the project the request is for.
	Look(ctx context.Context) Look
}

// Pages writes the pages.
type Pages struct {
	settings Settings
	log      *zap.Logger
}

// New returns the pages.
func New(settings Settings, log *zap.Logger) *Pages { return &Pages{settings: settings, log: log} }

// Mount puts the pages a person goes to by themselves on a mux: SignInPath, SignedOutPath and AppsPath, by GET alone.
//
// The method is looked at here and not left to the mux, which would hand a POST on to whatever serves the paths above.
func (p *Pages) Mount(mux *http.ServeMux) {
	mux.HandleFunc(apps.SignInPath, p.signIn)
	mux.HandleFunc(apps.SignedOutPath, onlyGet(p.signedOut))
	mux.HandleFunc(AppsPath, p.myApps)
}

// onlyGet refuses every method but GET.
func onlyGet(serve http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeText(w, http.StatusMethodNotAllowed, "this page is only read")
			return
		}
		serve(w, r)
	}
}

// signIn serves the page an app's request leads to. It holds nothing of the request: the page reads the id out of its
// own address, and all else by GetOIDCAuthorization.
//
// What it does is in assets/signin.js, over assets/prove.js. It shows the app only once GetOIDCAuthorization has
// answered, and sends the browser only to an address that an answer gave.
func (p *Pages) signIn(w http.ResponseWriter, r *http.Request) {
	p.Scripted(w, r, "Sign in", signInScript)
}

// myApps serves the list of a person's apps. assets/apps.js signs them in as the page of an app does, and lists them.
func (p *Pages) myApps(w http.ResponseWriter, r *http.Request) {
	p.Scripted(w, r, "Your apps", appsScript)
}

// framed is what the page of a script is filled in with.
type framed struct {
	Title   string
	Captcha Captcha
}

// Scripted answers a GET with a page that signs somebody in and then does what script says: assets/prove.js runs, and
// script after it in the same scope. The page has the look and the policy that all of them share, by which nothing else
// runs in it and nobody frames it. Any other method is refused.
//
// script is part of the program and never made of anything that was sent, as it goes into the page as it is.
func (p *Pages) Scripted(w http.ResponseWriter, r *http.Request, title string, script template.JS) {
	onlyGet(func(w http.ResponseWriter, r *http.Request) { p.scripted(w, r, title, script) })(w, r)
}

func (p *Pages) scripted(w http.ResponseWriter, r *http.Request, title string, script template.JS) {
	captcha, err := p.settings.Captcha(r.Context())
	if err != nil {
		p.Problem(w, r, fmt.Errorf("reading how a browser shows it is a person's: %w", err))
		return
	}
	// The page is not told to load a script that its own policy stops. It says that it cannot ask for a password then.
	if !isSecureOrigin(captcha.Script) {
		captcha.Script = ""
	}
	once := nonce()
	p.write(w, r, page{
		Name: "scripted.html", Status: http.StatusOK, Policy: policyScript(once, captcha), Nonce: once,
		Script: proveScript + script, Data: framed{Title: title, Captcha: captcha},
	})
}

// signedOut serves the page somebody lands on after a sign-out that has no address to go back to. It is the same for
// everybody, whatever the request says.
func (p *Pages) signedOut(w http.ResponseWriter, r *http.Request) {
	p.write(w, r, page{Name: "signed_out.html", Status: http.StatusOK, Policy: policyPlain})
}

// Declined serves the page somebody lands on after a no to an app that is not told of one. It is the same for everybody.
func (p *Pages) Declined(w http.ResponseWriter, r *http.Request) {
	p.write(w, r, page{Name: "declined.html", Status: http.StatusOK, Policy: policyPlain})
}

// asked is what the page "sign out?" is filled in with. The browser's secret is not among it.
type asked struct {
	Action, ClientName, Ticket, ClientID, ReturnTo, State string
}

// AskSignOut asks somebody whether they mean to sign out.
//
// The page names itself to this service alone (strict-origin), as a browser that names no page posts the Origin
// "null", and could not say where the form came from. Browsers hold where a form leads against the page's policy also
// after a redirect, so the policy names the app that the person goes back to.
func (p *Pages) AskSignOut(w http.ResponseWriter, r *http.Request, action string, ask apps.SignOutAsk) {
	target := "'self'"
	if back, ok := originOf(ask.ReturnTo); ok {
		target += " " + back
	}
	p.write(w, r, page{
		Name: "sign_out.html", Status: http.StatusOK, Policy: policyForm(target, ""), Referrer: "strict-origin",
		Data: asked{
			Action: action, ClientName: ask.ClientName,
			Ticket: ask.Ticket, ClientID: ask.ClientID, ReturnTo: ask.ReturnTo, State: ask.State,
		},
	})
}

// Post sends a form to an app by itself, with a button for a browser that runs no script. The page can post to that
// app and to nothing else.
func (p *Pages) Post(w http.ResponseWriter, r *http.Request, post apps.Post) {
	target, ok := originOf(post.Action)
	if !ok { // A registration never holds one, so this is a fault of ours.
		p.problem(w, r, errors.New("an app takes its answers at an address that is neither https nor on this machine"))
		return
	}
	once := nonce()
	p.write(w, r, page{Name: "post.html", Status: http.StatusOK, Policy: policyForm(target, once), Nonce: once, Data: post})
}

// Problem says that a request cannot be answered: a refusal in its own sentence, and of a fault only that there was
// one. The one line of the log that names the cause of a fault is written here.
//
// A program that asks for JSON, or posts to an address that programs call, gets the sentence without a page.
func (p *Pages) Problem(w http.ResponseWriter, r *http.Request, err error) {
	if !wantsText(r) {
		p.problem(w, r, err)
		return
	}
	status, say := p.sayOf(err)
	writeText(w, status, say)
}

// problem is Problem for somebody who looks at a page.
func (p *Pages) problem(w http.ResponseWriter, r *http.Request, err error) {
	status, say := p.sayOf(err)
	p.write(w, r, page{Name: "problem.html", Status: status, Policy: policyPlain, Data: say})
}

// sayOf returns what a person is told of an error, and writes down the cause of one that is ours.
func (p *Pages) sayOf(err error) (status int, say string) {
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return statusOf(refused.Code), refused.Say
	}
	p.log.Error("app_page_fault", zap.Error(err))
	return http.StatusInternalServerError, somethingWrong
}

// statusOf returns the status of a page that says a refusal. One that asks for a sign-in is a 403, as a 401 has to
// name a way that the browser itself could take.
func statusOf(code connect.Code) int {
	switch code {
	case connect.CodeNotFound:
		return http.StatusNotFound
	case connect.CodePermissionDenied, connect.CodeUnauthenticated:
		return http.StatusForbidden
	case connect.CodeAborted, connect.CodeAlreadyExists:
		return http.StatusConflict
	case connect.CodeResourceExhausted:
		return http.StatusTooManyRequests
	case connect.CodeUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadRequest
	}
}

// wantsText says whether a request is a program's. A browser asks for a page, or for nothing in particular.
func wantsText(r *http.Request) bool {
	takes := strings.Join(r.Header.Values("Accept"), ",")
	if strings.Contains(takes, "application/json") && !strings.Contains(takes, "text/html") {
		return true
	}
	return r.Method == http.MethodPost && (r.URL.Path == apps.TokenPath || r.URL.Path == apps.UserInfoPath)
}
