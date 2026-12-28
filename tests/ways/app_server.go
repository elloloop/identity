//go:build e2e || load

package ways

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/pkg/jwt"
)

// The addresses of an app's server. Any other shows who is inside, or sends to appSignIn.
const (
	appSignIn    = "/sign-in"
	appBack      = "/back"
	appSignOut   = "/sign-out"
	appLeft      = "/left"
	appSignedOut = "/signed-out"
)

// The cookies of an app's server: who is inside, and that a sign-in began in this browser, with its state behind it.
const (
	appInside = "__Host-inside"
	appBegun  = "__Host-began-"
)

// appFront is what stands at an app's address: its gate, or its own server.
type appFront struct{ a *App }

// ServeHTTP hands a request to whichever it is now.
func (f appFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if gate := f.a.gate.Load(); gate != nil {
		gate.ServeHTTP(w, r)
		return
	}
	f.a.site.ServeHTTP(w, r)
}

// appSite is the server of an app that signs people in itself. It believes nothing it did not check, and says what was
// wrong to the browser and never to the test, as it answers on goroutines of its own.
type appSite struct {
	a *App
	// saml is set for an app that speaks SAML, and all others speak OpenID Connect.
	saml *appSAML

	mu sync.Mutex
	// began are the sign-ins under way, by their state, and inside who is in, by their cookie.
	began  map[string]appBegan
	inside map[string]*appSession
	// taken are the ids of the answers and notices that came, each of which is good once.
	taken map[string]bool
	keys  []jwt.PublicKey
}

// appBegan is a sign-in an app sent a browser away with.
type appBegan struct {
	// back is the page that was asked for.
	back string
	// nonce and verifier are for OpenID Connect, and request is the id of a SAML request.
	nonce, verifier, request string
}

// appSession is somebody inside an app, as the app was told of them.
type appSession struct {
	who appShown
	// id is the session's name at the service, and until when the app's own is over.
	id    string
	until time.Time
	// access, renews and idToken are what an app that speaks OpenID Connect got for its code.
	access, renews, idToken string
	// format says in which form a SAML app knows the person.
	format string
	said   map[string]any
}

// ServeHTTP answers a browser, or the service where it tells of a sign-out.
func (s *appSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var err error
	switch r.URL.Path {
	case appSignIn:
		err = s.signsIn(w, r)
	case appBack:
		err = s.letsIn(w, r)
	case appSignOut:
		err = s.signsOut(w, r)
	case appLeft:
		_, err = io.WriteString(w, "You are signed out.")
	case appSignedOut:
		err = s.isTold(w, r)
	default:
		err = s.shows(w, r)
	}
	if err != nil {
		http.Error(w, "This did not work: "+withoutAddress(err).Error()+".", http.StatusForbidden)
	}
}

// signsIn sends a browser to the service. prompt and max_age go with it where the address has them.
func (s *appSite) signsIn(w http.ResponseWriter, r *http.Request) error {
	asked, state := r.URL.Query(), randomHex(16)
	began := appBegan{back: asked.Get("back")}
	if !strings.HasPrefix(began.back, "/") || strings.HasPrefix(began.back, "//") {
		began.back = "/"
	}
	var to string
	if s.saml != nil {
		began.request = "_" + randomHex(16)
		signed, err := s.saml.asksToOpen(began.request, state)
		if err != nil {
			return err
		}
		to = signed
	} else {
		began.nonce, began.verifier = randomHex(16), randomHex(32)
		s.a.w.secret("the verifier of an app", began.verifier)
		to = s.asksToOpen(state, began, asked)
	}
	s.mu.Lock()
	s.began[state] = began
	s.mu.Unlock()
	http.SetCookie(w, appCookie(appBegun+state, "yes"))
	http.Redirect(w, r, to, http.StatusFound)
	return nil
}

// asksToOpen is the address of a request of OpenID Connect.
func (s *appSite) asksToOpen(state string, began appBegan, more url.Values) string {
	known, proof := s.a.known.Load(), sha256.Sum256([]byte(began.verifier))
	asks := url.Values{
		"response_type": {"code"}, "client_id": {known.id}, "redirect_uri": {s.a.Server.URL + appBack}, "scope": {known.scopes},
		"state": {state}, "nonce": {began.nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(proof[:])}, "code_challenge_method": {"S256"},
	}
	for _, one := range []string{"prompt", "max_age"} {
		if more.Has(one) {
			asks.Set(one, more.Get(one))
		}
	}
	return s.a.atService(apps.AuthorizePath) + "?" + asks.Encode()
}

// appCookie is a cookie an app sets. A SAML answer is posted from the service's own page, so it must come with that too.
func appCookie(name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode}
}

// startedHere is the sign-in a browser comes back from, where this very browser began it. It is over with that.
func (s *appSite) startedHere(r *http.Request, state string) (appBegan, error) {
	_, err := r.Cookie(appBegun + state)
	s.mu.Lock()
	defer s.mu.Unlock()
	began, has := s.began[state]
	if err != nil || !has {
		return appBegan{}, errors.New("this sign-in is over, or began in another browser")
	}
	delete(s.began, state)
	return began, nil
}

// letsIn takes a browser that comes back with an answer, and leads it to the page it asked for.
func (s *appSite) letsIn(w http.ResponseWriter, r *http.Request) error {
	answered := s.byCode
	if s.saml != nil {
		answered = s.saml.byAnswer
	}
	in, back, err := answered(r)
	if err != nil {
		return err
	}
	cookie := randomHex(16)
	s.mu.Lock()
	s.inside[cookie] = in
	s.mu.Unlock()
	http.SetCookie(w, appCookie(appInside, cookie))
	http.Redirect(w, r, back, http.StatusSeeOther)
	return nil
}

// byCode trades the code a browser brings.
func (s *appSite) byCode(r *http.Request) (*appSession, string, error) {
	said := r.URL.Query()
	began, err := s.startedHere(r, said.Get("state"))
	switch {
	case err != nil:
		return nil, "", err
	case said.Get("iss") != s.a.issuer():
		return nil, "", errors.New("the answer names another issuer")
	case said.Has("error"):
		return nil, "", fmt.Errorf("the service answered %s", said.Get("error"))
	}
	got, err := s.a.trades(r.Context(), s.tradeFor(said.Get("code"), began.verifier))
	if err != nil {
		return nil, "", err
	}
	if got.Error != "" {
		return nil, "", fmt.Errorf("the code was refused with %s", got.Error)
	}
	in, err := s.meets(r.Context(), got, began.nonce)
	return in, began.back, err
}

// tradeFor is what the app sends for a code.
func (s *appSite) tradeFor(code, verifier string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {s.a.Server.URL + appBack},
	}
}

// tradeOf is what the app is going to send for a code that a browser is on its way with.
func (s *appSite) tradeOf(code, state string) (url.Values, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	began, has := s.began[state]
	if !has || code == "" {
		return nil, errors.New("no browser is on its way back with a code")
	}
	return s.tradeFor(code, began.verifier), nil
}

// meets reads who somebody is out of what the app got for their code. Their profile must be of the same person.
func (s *appSite) meets(ctx context.Context, got appTokens, nonce string) (*appSession, error) {
	said, err := s.reads(ctx, got.ID, got.Access)
	if err != nil {
		return nil, err
	}
	if said["nonce"] != nonce {
		return nil, errors.New("the ID token is for another sign-in")
	}
	status, text, err := s.a.profile(ctx, got.Access)
	if err != nil {
		return nil, err
	}
	var profile map[string]any
	if err := json.Unmarshal([]byte(text), &profile); err != nil || status != http.StatusOK || profile["sub"] != said["sub"] {
		return nil, fmt.Errorf("the profile, with status %d, is not of the person in the ID token", status)
	}
	return &appSession{
		who:    appShown{User: textIn(said, "sub"), Name: textIn(said, "name"), Address: textIn(said, "email"), Role: textIn(said, "app_role")},
		id:     textIn(said, "sid"),
		until:  s.a.w.Clock.Now().Add(s.a.known.Load().lasts),
		access: got.Access, renews: got.Renews, idToken: got.ID, said: said,
	}, nil
}

// textIn is a claim that is a text, and empty where there is none.
func textIn(claims map[string]any, name string) string {
	text, _ := claims[name].(string)
	return text
}

// reads checks an ID token as an app must, and returns what it says. access is the token it came with. The clock of the
// server that made it may be up to a minute ahead.
func (s *appSite) reads(ctx context.Context, token, access string) (map[string]any, error) {
	known, claims := s.a.known.Load(), gojwt.MapClaims{}
	parser := gojwt.NewParser(
		gojwt.WithValidMethods([]string{"RS256"}), gojwt.WithIssuer(s.a.issuer()), gojwt.WithAudience(known.id),
		gojwt.WithExpirationRequired(), gojwt.WithIssuedAt(), gojwt.WithLeeway(time.Minute),
		gojwt.WithTimeFunc(s.a.w.Clock.Now),
	)
	if _, err := parser.ParseWithClaims(token, claims, s.signedBy(ctx)); err != nil {
		return nil, fmt.Errorf("read an ID token: %w", err)
	}
	to, err := claims.GetAudience()
	switch {
	case err != nil:
		return nil, fmt.Errorf("read whom an ID token is for: %w", err)
	case len(to) != 1 || claims["azp"] != known.id:
		return nil, errors.New("the ID token is for others too")
	case claims["at_hash"] != jwt.AccessTokenHash(access):
		return nil, errors.New("the ID token came with another access token")
	case textIn(claims, "sub") == "" || textIn(claims, "sid") == "" || claims["auth_time"] == nil:
		return nil, errors.New("the ID token does not say who, in which session or since when")
	}
	return claims, nil
}

// signedBy finds the key a token names among those the service publishes. It keeps every key it saw, so what was signed
// before a key was changed can still be read.
func (s *appSite) signedBy(ctx context.Context) gojwt.Keyfunc {
	return func(token *gojwt.Token) (any, error) {
		id, _ := token.Header["kid"].(string)
		if key := s.keyOf(id); key != nil {
			return key, nil
		}
		text, err := s.a.fetches(ctx, apps.KeysPath)
		if err != nil {
			return nil, err
		}
		keys, err := keysOf(text)
		if err != nil {
			return nil, fmt.Errorf("read the keys of the service: %w", err)
		}
		s.mu.Lock()
		s.keys = append(s.keys, keys...)
		s.mu.Unlock()
		if key := s.keyOf(id); key != nil {
			return key, nil
		}
		return nil, errors.New("it is signed with a key the service does not publish")
	}
}

// keyOf is a key by its id, or nil.
func (s *appSite) keyOf(id string) *rsa.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := slices.IndexFunc(s.keys, func(k jwt.PublicKey) bool { return k.KID == id })
	if at < 0 {
		return nil
	}
	return s.keys[at].Key
}

// at is somebody inside, by their cookie, while their session lasts.
func (s *appSite) at(cookie string) (appSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	in, has := s.inside[cookie]
	if !has || !s.a.w.Clock.Now().Before(in.until) {
		return appSession{}, false
	}
	return *in, true
}

// drops ends the app's own session, by its name at the service.
func (s *appSite) drops(session string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for cookie, in := range s.inside {
		if in.id == session {
			delete(s.inside, cookie)
		}
	}
}

// insideBy is who a request comes from.
func (s *appSite) insideBy(r *http.Request) (appSession, bool) {
	cookie, err := r.Cookie(appInside)
	if err != nil {
		return appSession{}, false
	}
	return s.at(cookie.Value)
}

// shows answers with a page that says who is inside, or sends the browser to sign in and to come back here.
func (s *appSite) shows(w http.ResponseWriter, r *http.Request) error {
	in, is := s.insideBy(r)
	if !is {
		http.Redirect(w, r, appSignIn+"?back="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return nil
	}
	return appShows(w, r, in.who)
}

// appShows writes the page of an app or a tool: where it is, and who it takes the person for.
func appShows(w http.ResponseWriter, r *http.Request, who appShown) error {
	who.Path = r.URL.RequestURI()
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(who)
}

// signsOut ends the app's own session and sends the browser to the service, to end it there.
func (s *appSite) signsOut(w http.ResponseWriter, r *http.Request) error {
	in, is := s.insideBy(r)
	if !is {
		http.Redirect(w, r, appLeft, http.StatusFound)
		return nil
	}
	state := randomHex(16)
	to := s.a.atService(apps.EndSessionPath) + "?" + url.Values{
		"id_token_hint": {in.idToken}, "client_id": {s.a.known.Load().id}, "state": {state},
		"post_logout_redirect_uri": {s.a.Server.URL + appLeft},
	}.Encode()
	if s.saml != nil {
		began := appBegan{request: "_" + randomHex(16)}
		signed, err := s.saml.asksToLeave(began.request, state, in)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.began[state] = began
		s.mu.Unlock()
		http.SetCookie(w, appCookie(appBegun+state, "yes"))
		to = signed
	}
	s.drops(in.id)
	http.Redirect(w, r, to, http.StatusFound)
	return nil
}

// appNotice is a sign-out an app was told of, with what it checks before it believes it.
type appNotice struct {
	Notice
	// id is the notice's own, and made and until are when it may be believed.
	id          string
	made, until time.Time
}

// noticeIn reads the notice in a request to appSignedOut. One that is good at its time is good here, as it may be read
// again long after. What a browser brings there is the answer to a sign-out of the app's own, and is none.
func (s *appSite) noticeIn(r *http.Request) (notice appNotice, isOne bool, err error) {
	if err := r.ParseForm(); err != nil {
		return appNotice{}, true, fmt.Errorf("read a form: %w", err)
	}
	if s.saml != nil {
		if r.PostForm.Has("SAMLResponse") {
			return appNotice{}, false, nil
		}
		notice, err = s.saml.noticeIn(r)
		return notice, true, err
	}
	notice, err = s.noticeOf(r.Context(), r.PostForm.Get("logout_token"))
	return notice, true, err
}

// backChannel is the event of a logout token.
const backChannel = "http://schemas.openid.net/event/backchannel-logout"

// noticeOf checks a logout token as OpenID Connect Back-Channel Logout says an app must.
func (s *appSite) noticeOf(ctx context.Context, token string) (appNotice, error) {
	claims := gojwt.MapClaims{}
	parser := gojwt.NewParser(gojwt.WithValidMethods([]string{"RS256"}), gojwt.WithoutClaimsValidation())
	read, err := parser.ParseWithClaims(token, claims, s.signedBy(ctx))
	if err != nil {
		return appNotice{}, fmt.Errorf("read a logout token: %w", err)
	}
	to, noAudience := claims.GetAudience()
	made, noStart := claims.GetIssuedAt()
	until, noEnd := claims.GetExpirationTime()
	if err := errors.Join(noAudience, noStart, noEnd); err != nil {
		return appNotice{}, fmt.Errorf("read a logout token: %w", err)
	}
	events, _ := claims["events"].(map[string]any)
	_, ofLogout := events[backChannel].(map[string]any)
	_, hasNonce := claims["nonce"]
	notice := appNotice{Notice: Notice{Session: textIn(claims, "sid"), User: textIn(claims, "sub")}, id: textIn(claims, "jti")}
	switch {
	case read.Header["typ"] != "logout+jwt":
		return appNotice{}, errors.New("it is no logout token")
	case claims["iss"] != s.a.issuer():
		return appNotice{}, errors.New("it is from another issuer")
	case !slices.Equal(to, gojwt.ClaimStrings{s.a.known.Load().id}):
		return appNotice{}, errors.New("it is for another app")
	case !ofLogout || hasNonce:
		return appNotice{}, errors.New("it does not have the event of a logout, or has a nonce")
	case notice.Session == "" || notice.User == "" || notice.id == "":
		return appNotice{}, errors.New("it does not say whose session, which or under what id")
	case made == nil || until == nil || !made.Before(until.Time) || until.Sub(made.Time) > 2*time.Minute:
		return appNotice{}, errors.New("it is good for more than two minutes, or for none")
	}
	notice.made, notice.until = made.Time, until.Time
	return notice, nil
}

// isTold ends the session a notice names, once.
func (s *appSite) isTold(w http.ResponseWriter, r *http.Request) error {
	notice, isOne, err := s.noticeIn(r)
	if err != nil {
		return err
	}
	if !isOne {
		return s.saml.hasLeft(w, r)
	}
	if now := s.a.w.Clock.Now(); now.Before(notice.made) || !now.Before(notice.until) {
		return errors.New("the notice is not of now")
	}
	if !s.takes(notice.id) {
		return errors.New("the notice came before")
	}
	s.drops(notice.Session)
	_, err = io.WriteString(w, "Signed out.")
	return err
}

// takes says whether an id comes for the first time.
func (s *appSite) takes(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	first := !s.taken[id]
	s.taken[id] = true
	return first
}
