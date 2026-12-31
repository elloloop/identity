//go:build browsere2e

package browsere2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	// pagesPhone and pagesDesk are the narrowest screen that a page has to be right on, and an ordinary one.
	pagesPhone = 320
	pagesDesk  = 1280
	pagesTall  = 720

	// pagesPatience bounds the wait for one screen, and pagesTick is how often it is looked for.
	pagesPatience = 15 * time.Second
	pagesTick     = 20 * time.Millisecond
	// pagesStops is how often Tab may be pressed on the way to one button.
	pagesStops = 200

	pagesMember   = "alice@acme.example"
	pagesStranger = "fay@beta.example"
	// pagesNewcomer is asked for a password and has none. No link goes to pagesMailbox.
	pagesNewcomer = "gail@acme.example"
	pagesMailbox  = "gail@mailbox.example"
	pagesPassword = "a password of nobody's"

	pagesMailCode   = "135790"
	pagesSecondCode = "246801"
	pagesOneTime    = "one-time-word"
	pagesRevision   = 7
	pagesClient     = "app-reports"
)

// pagesHuman is what the service knows of somebody.
type pagesHuman struct {
	stranger bool // They have no place in the company whose app it is.
	apps     []*identitypb.MyApp
	steps    []*identitypb.ProofStep // What the app's company asks of them.
}

type pagesSession struct {
	address string
	stepped bool // The second step was shown in it.
}

type pagesProof struct {
	way     identitypb.Way
	address string
	state   string
}

// pagesHost is the pages as a browser meets them: over HTTP, with an app at an origin of its own that sends people to
// them, and a provider at a third one. The calls the pages make are answered here, in the shapes of the contract and
// from the few facts below, so that a case can say what the service knows and when a request runs out.
type pagesHost struct {
	identityv1connect.UnimplementedIdentityServiceHandler

	pages, app, provider *httptest.Server

	mu       sync.Mutex
	last     int // The number in the last id that was given out.
	people   map[string]pagesHuman
	proofs   map[string]pagesProof
	sessions map[string]pagesSession // By access token.
	requests map[string]time.Time    // Until when each request of the app can be answered.
	// runsOut is how soon after it was read a request is over. Zero: not while a test lasts.
	runsOut time.Duration
	// nobodys says that the pages are at a host that no project has. The calls answer there as anywhere.
	nobodys bool
	// mark is the address of the project's mark. Empty: it has none.
	mark string

	called  []string // The calls, in the order they came.
	judged  []string // Whom the app's request was read for, each time.
	brought []string // The codes that people brought back to the app.
}

// pagesSettings is a project with pagesLook that asks for no captcha.
type pagesSettings struct{ of *pagesHost }

func (pagesSettings) Captcha(context.Context) (apppages.Captcha, error) {
	return apppages.Captcha{}, nil
}

func (s pagesSettings) Look(context.Context) apppages.Look {
	s.of.mu.Lock()
	defer s.of.mu.Unlock()
	if s.of.nobodys {
		return apppages.Look{Nobodys: true}
	}
	return apppages.Look{Name: pagesLook().GetName(), Color: pagesLook().GetColor(), LogoURL: s.of.mark}
}

func newPagesHost(t *testing.T) *pagesHost {
	t.Helper()
	h := &pagesHost{proofs: map[string]pagesProof{}, sessions: map[string]pagesSession{}, requests: map[string]time.Time{}}
	h.app = httptest.NewServer(h.appRoutes())
	t.Cleanup(h.app.Close)
	h.provider = httptest.NewServer(http.HandlerFunc(pagesProvider))
	t.Cleanup(h.provider.Close)
	h.people = map[string]pagesHuman{
		pagesNewcomer: {steps: pagesPasswordStep(true)},
		pagesMember: {steps: pagesSteps(), apps: []*identitypb.MyApp{
			{ClientId: "app-status", Name: "Status", LaunchUrl: h.app.URL + "/status"},
			{
				ClientId: pagesClient, Name: "Reports", LaunchUrl: h.app.URL + "/start", AppRole: "Editor",
				TenantId: "acme", TenantName: "Acme",
				Door: identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED, Steps: pagesSteps(),
			},
		}},
		pagesStranger: {stranger: true},
	}

	mux := http.NewServeMux()
	procedures, calls := identityv1connect.NewIdentityServiceHandler(h)
	mux.HandleFunc(procedures, func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.called = append(h.called, path.Base(r.URL.Path))
		h.mu.Unlock()
		calls.ServeHTTP(w, r)
	})
	pages := apppages.New(pagesSettings{h}, zap.NewNop())
	pages.Mount(mux)
	mux.HandleFunc("GET /asks", func(w http.ResponseWriter, r *http.Request) {
		pages.AskSignOut(w, r, "/leaves", apps.SignOutAsk{Ticket: "ticket", ClientID: pagesClient, ClientName: "Reports", ReturnTo: h.app.URL + "/left"})
	})
	mux.HandleFunc("POST /leaves", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.PostFormValue("post_logout_redirect_uri"), http.StatusSeeOther)
	})
	mux.HandleFunc("GET /posts", func(w http.ResponseWriter, r *http.Request) {
		pages.Post(w, r, apps.Post{Action: h.app.URL + "/answer", Field: "SAMLResponse", Value: pagesOneTime})
	})
	mux.HandleFunc("GET /problem", func(w http.ResponseWriter, r *http.Request) {
		pages.Problem(w, r, identity.Refuse(connect.CodeNotFound, refusal.AppRequestUnknown, "this request is over; start again from the app"))
	})
	h.pages = httptest.NewServer(mux)
	t.Cleanup(h.pages.Close)
	return h
}

// appRoutes is the app: where it starts, where people come back to, and where it is sent a form.
func (h *pagesHost) appRoutes() http.Handler {
	says := func(w http.ResponseWriter, title string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html lang="en"><title>`+title+`</title><h1>`+title+`</h1>`)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, h.pages.URL+h.asks(), http.StatusFound)
	})
	mux.HandleFunc("GET /back", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.brought = append(h.brought, r.FormValue("code"))
		h.mu.Unlock()
		says(w, "Welcome to Reports")
	})
	mux.HandleFunc("POST /answer", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.brought = append(h.brought, r.PostFormValue("SAMLResponse"))
		h.mu.Unlock()
		says(w, "Welcome to Reports")
	})
	mux.HandleFunc("GET /left", func(w http.ResponseWriter, _ *http.Request) { says(w, "You left Reports") })
	return mux
}

// pagesProvider is a provider that knows the person already, and sends them back with a code at once.
func pagesProvider(w http.ResponseWriter, r *http.Request) {
	back := r.FormValue("redirect_uri") + "?" + url.Values{"code": {pagesOneTime}, "state": {r.FormValue("state")}}.Encode()
	http.Redirect(w, r, back, http.StatusFound)
}

// asks makes a request of the app's, and returns where a person answers it.
func (h *pagesHost) asks() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	id := h.next("request-")
	h.requests[id] = time.Now().Add(10 * time.Minute)
	return apps.SignInPath + "?request_id=" + id
}

// next returns an id nobody has yet. The caller holds the lock.
func (h *pagesHost) next(begins string) string {
	h.last++
	return begins + strconv.Itoa(h.last)
}

// opens makes a session. The caller holds the lock.
func (h *pagesHost) opens(session pagesSession) string {
	token := h.next("token-")
	h.sessions[token] = session
	return token
}

// session returns whose token a call carries. The caller holds the lock.
func (h *pagesHost) session(header http.Header) (pagesSession, error) {
	session, ok := h.sessions[strings.TrimPrefix(header.Get("Authorization"), "Bearer ")]
	if !ok {
		return pagesSession{}, connect.NewError(connect.CodeUnauthenticated, errors.New("sign in first"))
	}
	return session, nil
}

// request returns until when a request can be answered. The caller holds the lock.
func (h *pagesHost) request(id string) (time.Time, error) {
	until, ok := h.requests[id]
	if !ok || !time.Now().Before(until) {
		return time.Time{}, connect.NewError(connect.CodeNotFound, errors.New("this request is over; start again from the app"))
	}
	return until, nil
}

func (h *pagesHost) runsOutIn(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.runsOut = d
}

// noted returns a copy of one of the lists that the host keeps.
func (h *pagesHost) noted(list *[]string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), *list...)
}

func pagesSteps() []*identitypb.ProofStep {
	return []*identitypb.ProofStep{{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_AUTHENTICATOR}}}}
}

// pagesPasswordStep asks for a password, or for one to be set.
func pagesPasswordStep(add bool) []*identitypb.ProofStep {
	return []*identitypb.ProofStep{{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PASSWORD, Add: add}}}}
}

func pagesLook() *identitypb.Look {
	return &identitypb.Look{
		Name: "Example", Color: "#0d6b63", Support: "help@example.com",
		TermsUrl: "https://example.com/terms", PrivacyUrl: "https://example.com/privacy",
	}
}

func (h *pagesHost) GetLook(context.Context, *connect.Request[identitypb.GetLookRequest]) (*connect.Response[identitypb.GetLookResponse], error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	look := pagesLook()
	look.LogoUrl = h.mark
	return connect.NewResponse(&identitypb.GetLookResponse{Look: look}), nil
}

func (h *pagesHost) FindWays(_ context.Context, req *connect.Request[identitypb.FindWaysRequest]) (*connect.Response[identitypb.FindWaysResponse], error) {
	ways := []*identitypb.WayOption{{Way: identitypb.Way_WAY_EMAIL_CODE}}
	if req.Msg.GetAddress() == "" {
		ways = append(ways, &identitypb.WayOption{Way: identitypb.Way_WAY_PROVIDER, Provider: "example", Name: "Example ID"})
	}
	return connect.NewResponse(&identitypb.FindWaysResponse{Options: ways}), nil
}

func (h *pagesHost) StartProof(_ context.Context, req *connect.Request[identitypb.StartProofRequest]) (*connect.Response[identitypb.StartProofResponse], error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	proof := pagesProof{way: req.Msg.GetWay(), address: req.Msg.GetAddress()}
	id := h.next("proof-")
	answer := &identitypb.StartProofResponse{ProofId: id, ExpiresAt: timestamppb.New(time.Now().Add(10 * time.Minute))}
	switch proof.way {
	case identitypb.Way_WAY_EMAIL_CODE:
		_, domain, _ := strings.Cut(proof.address, "@")
		answer.Ask = &identitypb.StartProofResponse_CodeSent{CodeSent: &identitypb.CodeSent{
			Shown: "•••@" + domain, Digits: int32(len(pagesMailCode)),
			SendAgainAt: timestamppb.New(time.Now().Add(30 * time.Second)), From: "no-reply@example.com",
		}}
	case identitypb.Way_WAY_PROVIDER:
		proof.state = h.next("state-")
		answer.Ask = &identitypb.StartProofResponse_RedirectUrl{RedirectUrl: h.provider.URL + "/?" + url.Values{
			"state": {proof.state}, "redirect_uri": {req.Msg.GetRedirectUri()},
		}.Encode()}
	case identitypb.Way_WAY_AUTHENTICATOR:
		if _, err := h.session(req.Header()); err != nil {
			return nil, err
		}
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("that way is not open here"))
	}
	h.proofs[id] = proof
	return connect.NewResponse(answer), nil
}

// RequestPasswordReset answers alike whoever has the address. Here the link is used as soon as it was mailed.
func (h *pagesHost) RequestPasswordReset(_ context.Context, req *connect.Request[identitypb.RequestPasswordResetRequest]) (*connect.Response[identitypb.RequestPasswordResetResponse], error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if req.Msg.GetEmail() == pagesNewcomer {
		h.people[pagesNewcomer] = pagesHuman{steps: pagesPasswordStep(false)}
	}
	return connect.NewResponse(&identitypb.RequestPasswordResetResponse{AskAdmin: req.Msg.GetEmail() == pagesMailbox}), nil
}

// steps answers a step that was shown in a session. The caller holds the lock.
func (h *pagesHost) steps(proofID string, session pagesSession) *connect.Response[identitypb.FinishProofResponse] {
	session.stepped = true
	return connect.NewResponse(&identitypb.FinishProofResponse{ProofId: proofID, Result: &identitypb.FinishProofResponse_Proved{
		Proved: &identitypb.Proved{UseBefore: timestamppb.New(time.Now().Add(5 * time.Minute)), AccessToken: h.opens(session), ExpiresIn: 300},
	}})
}

func (h *pagesHost) FinishProof(_ context.Context, req *connect.Request[identitypb.FinishProofRequest]) (*connect.Response[identitypb.FinishProofResponse], error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if req.Msg.GetStart().GetWay() == identitypb.Way_WAY_PASSWORD {
		session, err := h.session(req.Header())
		if err != nil {
			return nil, err
		}
		if req.Msg.GetPassword() != pagesPassword {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("that password is not right"))
		}
		return h.steps(h.next("proof-"), session), nil
	}
	id := req.Msg.GetProofId()
	proof, ok := h.proofs[id]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("this sign-in is over; start again"))
	}
	wrong := connect.NewError(connect.CodeInvalidArgument, errors.New("that code is not right"))
	address := proof.address
	switch proof.way {
	case identitypb.Way_WAY_AUTHENTICATOR:
		session, err := h.session(req.Header())
		if err != nil {
			return nil, err
		}
		if req.Msg.GetCode() != pagesSecondCode {
			return nil, wrong
		}
		delete(h.proofs, id)
		return h.steps(id, session), nil
	case identitypb.Way_WAY_PROVIDER:
		if back := req.Msg.GetRedirect(); back.GetState() != proof.state || back.GetCode() != pagesOneTime {
			return nil, wrong
		}
		address = pagesMember
	default:
		if req.Msg.GetCode() != pagesMailCode {
			return nil, wrong
		}
	}
	delete(h.proofs, id)
	return connect.NewResponse(&identitypb.FinishProofResponse{ProofId: id, Result: &identitypb.FinishProofResponse_SignedIn{
		SignedIn: &identitypb.SignedIn{User: &identitypb.User{Email: address}, AccessToken: h.opens(pagesSession{address: address}), ExpiresIn: 300},
	}}), nil
}

func (h *pagesHost) GetOIDCAuthorization(_ context.Context, req *connect.Request[identitypb.GetOIDCAuthorizationRequest]) (*connect.Response[identitypb.GetOIDCAuthorizationResponse], error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	session, err := h.session(req.Header())
	if err != nil {
		return nil, err
	}
	id := req.Msg.GetRequestId()
	until, err := h.request(id)
	if err != nil {
		return nil, err
	}
	h.judged = append(h.judged, session.address)
	if h.runsOut > 0 {
		until = time.Now().Add(h.runsOut)
		h.requests[id] = until
	}
	answer := &identitypb.GetOIDCAuthorizationResponse{
		RequestId: id, Revision: pagesRevision, ClientId: pagesClient, Scopes: []string{"openid", "email"},
		ConsentRequired: true, RequestExpiresAtMs: until.UnixMilli(), Look: pagesLook(),
	}
	if h.people[session.address].stranger {
		answer.Door = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER
		return connect.NewResponse(answer), nil
	}
	answer.ClientName, answer.TenantId, answer.AppRole, answer.Fits = "Reports", "acme", "Editor", true
	answer.Look.Tenant = &identitypb.TenantLook{TenantId: "acme", Name: "Acme", Domain: "acme.example", Help: "the desk on the first floor"}
	if session.stepped {
		answer.MayOpen = true
		return connect.NewResponse(answer), nil
	}
	answer.Door, answer.Steps = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED, h.people[session.address].steps
	return connect.NewResponse(answer), nil
}

func (h *pagesHost) DecideOIDCAuthorization(_ context.Context, req *connect.Request[identitypb.DecideOIDCAuthorizationRequest]) (*connect.Response[identitypb.DecideOIDCAuthorizationResponse], error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	session, err := h.session(req.Header())
	if err != nil {
		return nil, err
	}
	if _, err := h.request(req.Msg.GetRequestId()); err != nil {
		return nil, err
	}
	if !session.stepped || !req.Msg.GetApprove() || req.Msg.GetExpectedRevision() != pagesRevision {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("this app is not open to you"))
	}
	delete(h.requests, req.Msg.GetRequestId())
	back := h.app.URL + "/back?" + url.Values{"code": {h.next("code-")}}.Encode()
	return connect.NewResponse(&identitypb.DecideOIDCAuthorizationResponse{RedirectUri: back}), nil
}

func (h *pagesHost) ListMyApps(_ context.Context, req *connect.Request[identitypb.ListMyAppsRequest]) (*connect.Response[identitypb.ListMyAppsResponse], error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	session, err := h.session(req.Header())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListMyAppsResponse{Apps: h.people[session.address].apps}), nil
}

// pagesTab is one open page. It is driven by its keys alone, as by somebody who has no mouse.
type pagesTab struct {
	t   *testing.T
	ctx context.Context
}

// newPagesTab opens an empty page of that width in a running browser. Nothing moves in it, so a colour is read as it
// stays.
func newPagesTab(t *testing.T, browser context.Context, width int64) *pagesTab {
	t.Helper()
	ctx, cancel := chromedp.NewContext(browser)
	t.Cleanup(cancel)
	p := &pagesTab{t: t, ctx: ctx}
	watchPage(t, ctx)
	p.do("opening a page", chromedp.EmulateViewport(width, pagesTall), emulation.SetFocusEmulationEnabled(true), pagesScheme("light"))
	return p
}

func pagesScheme(scheme string) chromedp.Action {
	return emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{
		{Name: "prefers-color-scheme", Value: scheme}, {Name: "prefers-reduced-motion", Value: "reduce"},
	})
}

func (p *pagesTab) do(what string, actions ...chromedp.Action) {
	p.t.Helper()
	require.NoError(p.t, chromedp.Run(p.ctx, actions...), what)
}

func (p *pagesTab) goes(address string) {
	p.t.Helper()
	p.do("going to "+address, chromedp.Navigate(address))
}

// reads returns what an expression is on the page.
func (p *pagesTab) reads(expression string) string {
	p.t.Helper()
	var said string
	p.do("reading "+expression, chromedp.Evaluate(`String(`+expression+`)`, &said))
	return said
}

// marks answers for the site that has the project's marks: with a picture, or with nothing where that site is down.
func (p *pagesTab) marks(address string, down bool) {
	p.t.Helper()
	chromedp.ListenTarget(p.ctx, func(event any) {
		asked, is := event.(*fetch.EventRequestPaused)
		if !is {
			return
		}
		// The browser says nothing more to a listener that waits for it.
		go func() {
			var answer chromedp.Action = fetch.FulfillRequest(asked.RequestID, http.StatusOK).
				WithResponseHeaders([]*fetch.HeaderEntry{{Name: "Content-Type", Value: "image/svg+xml"}}).
				WithBody(base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="44" height="44"><circle cx="22" cy="22" r="20"/></svg>`)))
			if down {
				answer = fetch.FailRequest(asked.RequestID, network.ErrorReasonConnectionRefused)
			}
			if err := chromedp.Run(p.ctx, answer); err != nil && p.ctx.Err() == nil {
				p.t.Errorf("answering for %s: %v", asked.Request.URL, err)
			}
		}()
	})
	p.do("answering for "+address, fetch.Enable().WithPatterns([]*fetch.RequestPattern{{URLPattern: address}}))
}

// until waits for something to hold, over a change of page too. It fails with what the page says in its place.
func (p *pagesTab) until(holds string) {
	p.t.Helper()
	if assert.Eventually(p.t, func() bool {
		var yes bool
		return chromedp.Run(p.ctx, chromedp.Evaluate(`Boolean(`+holds+`)`, &yes)) == nil && yes
	}, pagesPatience, pagesTick, holds) {
		return
	}
	p.t.Fatalf("the page says: %s", p.reads(`document.title + '\n' + document.body.innerText`))
}

// screen waits until the page's script shows a screen with this heading and waits for nobody. Then it looks it over.
func (p *pagesTab) screen(title string) {
	p.t.Helper()
	p.until(`document.getElementById('title')?.textContent === ` + pagesQuoted(title) + ` && !document.querySelector('[aria-busy]')`)
	p.looksRight(title)
}

// arrives waits for a page of any origin with this heading.
func (p *pagesTab) arrives(title string) {
	p.t.Helper()
	p.until(`document.querySelector('h1')?.textContent === ` + pagesQuoted(title))
}

func (p *pagesTab) says(sentences ...string) {
	p.t.Helper()
	text := p.reads(`document.body.innerText`)
	for _, sentence := range sentences {
		assert.Contains(p.t, text, sentence)
	}
}

// pagesFocus is what the keyboard is on.
type pagesFocus struct {
	Name string `json:"name"`
	// Seen says that the page shows where the keyboard is.
	Seen bool `json:"seen"`
}

// onto presses Tab until the keyboard is on what has this name. It fails where the keyboard never gets there, and
// where nobody could see that it did.
func (p *pagesTab) onto(name string) {
	p.t.Helper()
	var passed []string
	for range pagesStops {
		var at pagesFocus
		p.do("reading where the keyboard is", chromedp.Evaluate(pagesNames+pagesFocused, &at))
		if at.Name == name {
			require.True(p.t, at.Seen, "nothing shows that the keyboard is on %q", name)
			return
		}
		passed = append(passed, at.Name)
		p.do("going on by Tab", chromedp.KeyEvent(kb.Tab))
	}
	require.Failf(p.t, "the keyboard cannot reach it", "%q is not among %q", name, passed[:min(len(passed), 20)])
}

func (p *pagesTab) press(name string) {
	p.t.Helper()
	p.onto(name)
	p.do("pressing "+name, chromedp.KeyEvent(kb.Enter))
}

// types writes into a field, over what it holds.
func (p *pagesTab) types(field, text string) {
	p.t.Helper()
	p.onto(field)
	p.do("typing into "+field, chromedp.Evaluate(`document.activeElement.select()`, nil), chromedp.KeyEvent(text))
}

// chooses takes an option of a list by its words. Which keys open a list is the browser's own, so none is tried.
func (p *pagesTab) chooses(list, option string) {
	p.t.Helper()
	p.onto(list)
	p.until(`((list) => {
  const one = [...list.options].find((other) => other.text === ` + pagesQuoted(option) + `);
  if (!one) return false;
  list.value = one.value;
  for (const kind of ['input', 'change']) list.dispatchEvent(new Event(kind, { bubbles: true }));
  return true;
})(document.activeElement)`)
}

// asksWho waits for the first question, which says under its title what the sign-in is for.
func (p *pagesTab) asksWho(why string) {
	p.t.Helper()
	p.screen("Sign in to Example")
	p.says(why)
}

// signsIn goes from the first question to an open session, by a code that was mailed.
func (p *pagesTab) signsIn(why, address string) {
	p.t.Helper()
	p.asksWho(why)
	p.types("Email address", address+kb.Enter)
	p.screen("Look at your email")
	p.types("Code", pagesMailCode+kb.Enter)
}

// showsSecondStep goes through the step that the app's company asks for.
func (p *pagesTab) showsSecondStep() {
	p.t.Helper()
	p.screen("One more step")
	p.says("Acme asks you to show this before Reports opens.")
	p.press("Use your authenticator app")
	p.screen("Enter the code of your authenticator app")
	p.types("Code", pagesSecondCode+kb.Enter)
}

// looksRight looks the page over, in light and in dark.
func (p *pagesTab) looksRight(what string) {
	p.t.Helper()
	for _, scheme := range []string{"dark", "light"} {
		var wrong []string
		p.do("looking over "+what, pagesScheme(scheme), chromedp.Evaluate(pagesNames+pagesFaults, &wrong))
		assert.Empty(p.t, wrong, "%s, %s", what, scheme)
	}
}

// pagesQuoted writes a text as a script does.
func pagesQuoted(text string) string {
	quoted, err := json.Marshal(text)
	if err != nil {
		panic(err)
	}
	return string(quoted)
}

const (
	// pagesAnother is the button beside the account that is signed in, which is the way to be somebody else.
	pagesAnother = "Switch account"
	// pagesNames says what an element is called to somebody who hears the page.
	pagesNames = `(() => {
  const words = (node) => {
    if (node.nodeType === Node.TEXT_NODE) return node.data;
    if (node.nodeType !== Node.ELEMENT_NODE || node.getAttribute('aria-hidden') === 'true') return '';
    return node.tagName === 'IMG' ? node.alt : [...node.childNodes].map(words).join(' ');
  };
  const named = (el) => (el.getAttribute('aria-label') || (el.labels?.length ? words(el.labels[0]) : words(el))).trim().replace(/\s+/g, ' ');
`
	pagesFocused = `
  const el = document.activeElement;
  const style = getComputedStyle(el);
  const ring = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
  return { name: named(el), seen: el.matches(':focus-visible') && ring };
})()`
	// pagesFaults lists what would keep somebody from reading or using the page.
	pagesFaults = `
  const wrong = [];
  const say = (what, el) => wrong.push(what + (el ? ': ' + el.outerHTML.slice(0, 160) : ''));
  const root = document.documentElement;
  const seen = (el) => {
    const box = el.getBoundingClientRect();
    return box.width > 1 && box.height > 1 && getComputedStyle(el).visibility !== 'hidden';
  };
  const all = [...document.body.querySelectorAll('*')].filter(seen);

  if (!root.lang) say('it names no language');
  if (!document.title.trim()) say('it has no title');
  for (const one of ['main', 'h1']) if (all.filter((el) => el.matches(one)).length !== 1) say('it has not one ' + one);
  if (/user-scalable|maximum-scale/.test(document.querySelector('meta[name=viewport]')?.content || '')) say('it cannot be made larger');
  let level = 0;
  for (const el of all.filter((one) => /^H[1-6]$/.test(one.tagName))) {
    if (Number(el.tagName[1]) > level + 1) say('a heading is left out before it', el);
    level = Number(el.tagName[1]);
  }

  if (root.scrollWidth > root.clientWidth) say('it scrolls sideways');
  for (const el of all) {
    const box = el.getBoundingClientRect();
    if (box.left < -1 || box.right > root.clientWidth + 1) say('it is off the screen', el);
  }

  const ids = [...document.querySelectorAll('[id]')].map((el) => el.id);
  if (new Set(ids).size !== ids.length) say('an id is there twice');
  for (const by of ['aria-labelledby', 'aria-describedby']) {
    for (const el of document.querySelectorAll('[' + by + ']')) {
      for (const id of el.getAttribute(by).split(/\s+/)) if (!ids.includes(id)) say(by + ' names nothing', el);
    }
  }
  for (const el of all) {
    if (el.tagName === 'IMG' && !el.hasAttribute('alt')) say('a picture has no words', el);
    if (!el.matches('a[href], button, input, select, textarea')) continue;
    if (!named(el)) say('it has no name', el);
    const box = el.getBoundingClientRect();
    if (getComputedStyle(el).display !== 'inline' && (box.width < 24 || box.height < 24)) say('it is too small to touch', el);
  }

  const read = (colour) => {
    const [red, green, blue, solid = 1] = colour.match(/[\d.]+/g).map(Number);
    return { parts: [red, green, blue], solid };
  };
  const light = (colour) => {
    const [red, green, blue] = colour.parts.map((part) => (part / 255 <= 0.04045 ? part / 255 / 12.92 : ((part / 255 + 0.055) / 1.055) ** 2.4));
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
  };
  const behind = (el) => {
    for (let at = el; at; at = at.parentElement) {
      const colour = read(getComputedStyle(at).backgroundColor);
      if (colour.solid === 1) return colour;
    }
    return { parts: [255, 255, 255], solid: 1 };
  };
  for (const el of all) {
    if (![...el.childNodes].some((node) => node.nodeType === Node.TEXT_NODE && node.data.trim())) continue;
    const style = getComputedStyle(el);
    const size = parseFloat(style.fontSize);
    const large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
    const [more, less] = [light(read(style.color)), light(behind(el))].sort((a, b) => b - a);
    const apart = (more + 0.05) / (less + 0.05);
    if (apart < (large ? 3 : 4.5)) say('it is hard to read, at ' + apart.toFixed(2) + ' to 1', el);
  }
  return wrong;
})()`
)
