package appweb

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/samlidp"
)

const (
	webNetwork = "198.51.100.4"
	webState   = "a state & more"
	webNonce   = "n-0S6_WzA2Mj"
	// webVerifier and webChallenge are the example of RFC 7636.
	webVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	webChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	webName    = "Alice Archer"
	webAddress = "alice@acme.example"
	webAccount = 1 // the account these tests sign in to
	webOther   = 2 // somebody else
)

// webBench is the addresses of this package as a server with a certificate, over the real service, the real pages and
// a real database. The other areas are fakes.
type webBench struct {
	ctx      context.Context
	db       *store.DB
	service  *apps.Service
	server   *httptest.Server
	settings *webSettings
	signer   *jwttest.Signer
	keys     *webKeys
	tries    *webTries
	ending   *webEnding
	logs     *observer.ObservedLogs
	log      *zap.Logger
}

func newWebBench(t *testing.T, change ...func(*pgxpool.Config)) *webBench {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	project := identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{
		Allowed: []string{identity.WayEmailCode}, AddressInTokens: true, TenantApps: 10,
	}}
	ctx = identity.WithCaller(identity.WithProject(ctx, project), identity.Caller{Network: webNetwork})
	storetest.Accounts(ctx, t, db, webOther)

	meters, err := apps.NewMeters(noop.NewMeterProvider().Meter(""))
	require.NoError(t, err)
	core, logs := observer.New(zapcore.DebugLevel)
	log := zap.New(core)
	b := &webBench{
		ctx: ctx, db: db, logs: logs, log: log,
		server:   httptest.NewUnstartedServer(nil),
		settings: &webSettings{},
		signer:   jwttest.NewSigner(t, "key-1"),
		keys:     &webKeys{},
		tries:    &webTries{},
		ending:   &webEnding{db: db},
	}
	b.settings.on.Store(true)
	b.settings.samlOn.Store(true)
	b.service = apps.New(apps.Deps{
		DB:         db,
		Clients:    store.NewOIDCClients(db),
		Apps:       store.NewApps(db),
		Lines:      store.NewAppLines(db),
		Openings:   store.NewAppSessions(db),
		Requests:   store.NewOIDCAuthorizations(db),
		Consents:   store.NewOIDCConsents(db),
		Projects:   webProjects{},
		Sessions:   webSessions{rows: store.NewSessions(db)},
		Ending:     b.ending,
		Events:     webEvents{db: db},
		Visitors:   webVisitors{rows: store.NewSessions(db)},
		People:     webPeople{},
		Groups:     store.NewGroups(db),
		Holds:      store.NewSessions(db),
		Places:     store.NewMemberships(db),
		Rules:      webRules{},
		Looks:      webLooks{},
		Settings:   b.settings,
		Origins:    webOrigin(func() string { return b.server.URL }),
		Signer:     b.signer,
		SAMLKeys:   b.keys,
		TenantKeys: store.NewTenantSAMLKeys(db),
		Seals:      service.NewProjectSecretVault([]byte("01234567890123456789012345678901")),
		Tries:      b.tries,
		Meters:     meters,
		HTTP:       &http.Client{Timeout: time.Second},
		Limits:     apps.Limits{ProjectApps: 100, Requests: store.RequestLimits{PerClient: 100, PerRequester: 100}},
		Log:        log,
	})
	b.ending.apps = b.service

	mux := http.NewServeMux()
	pages := apppages.New(webCaptcha{}, log)
	pages.Mount(mux)
	New(b.service, pages, log).Mount(mux)
	mux.HandleFunc("GET "+apps.KeysPath, func(w http.ResponseWriter, _ *http.Request) {
		set, err := jwt.JWKS(b.signer)
		assert.NoError(t, err)
		_, _ = w.Write(set)
	})
	served := Bounds(mux)
	b.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		here := identity.WithProject(r.Context(), project)
		served.ServeHTTP(w, r.WithContext(identity.WithCaller(here, identity.Caller{Network: webNetwork})))
	})
	b.server.StartTLS()
	t.Cleanup(b.server.Close)
	return b
}

// webApp is an app that was registered.
type webApp struct {
	id, secret string
	// back is where it takes an answer.
	back string
}

func (b *webBench) app(t *testing.T, clientType string, change ...func(*apps.Registration)) webApp {
	t.Helper()
	r := apps.Registration{
		Name:                   "Reader",
		RedirectURIs:           []string{"https://reader.example.com/callback"},
		PostLogoutRedirectURIs: []string{"https://reader.example.com/bye"},
		Scopes:                 []string{apps.ScopeOpenID, apps.ScopeProfile, apps.ScopeEmail},
		RequirePKCE:            true,
		Lines:                  []identity.AppAccess{{WhoKind: apps.WhoEveryone, AppRole: "reader"}},
	}
	for _, c := range change {
		c(&r)
	}
	made, secret, err := b.service.CreateClient(b.ctx, "", clientType, r)
	require.NoError(t, err)
	app := webApp{id: made.Client.ID, secret: secret}
	if len(r.RedirectURIs) > 0 {
		app.back = r.RedirectURIs[0]
	}
	return app
}

// webTold makes an app one that is told when a session ended, and so has nothing to renew.
func webTold(r *apps.Registration) { r.SignOutURL = "https://reader.example.com/signed-out" }

// person signs somebody in and returns the context of their calls.
func (b *webBench) person(t *testing.T, account int) context.Context {
	t.Helper()
	caller := identity.Caller{
		UserID: storetest.AccountID(b.ctx, account), SID: identity.NewID(), ProjectID: identity.ProjectOf(b.ctx).ID,
		Claims: identity.Claims{Kind: identity.ClaimPerson}, Network: webNetwork,
	}
	require.NoError(t, store.NewSessions(b.db).Insert(b.ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: caller.ProjectID, SID: caller.SID, UserID: caller.UserID, CreatedAtMs: identity.NowMs(),
	}))
	return identity.WithCaller(b.ctx, caller)
}

// leave ends the session of a person.
func (b *webBench) leave(person context.Context, t *testing.T) {
	t.Helper()
	require.NoError(t, b.ending.Session(person, identity.CallerOf(person).SID, identity.End{Why: "signed_out"}))
}

// browser returns a browser with nothing in it. It follows no address by itself.
func (b *webBench) browser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := *b.server.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

type webAnswer struct {
	status int
	header http.Header
	body   string
}

// to is where an answer sends the browser.
func (a webAnswer) to(t *testing.T) *url.URL {
	t.Helper()
	require.NotEmpty(t, a.header.Get("Location"), "%d %s", a.status, a.body)
	to, err := url.Parse(a.header.Get("Location"))
	require.NoError(t, err)
	return to
}

var (
	webAction = regexp.MustCompile(`<form[^>]* action="([^"]*)"`)
	webField  = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)
)

// form reads the one form of a page: where it goes, and what it holds.
func (a webAnswer) form(t *testing.T) (action string, fields url.Values) {
	t.Helper()
	require.Equal(t, http.StatusOK, a.status, a.body)
	forms := webAction.FindAllStringSubmatch(a.body, -1)
	require.Len(t, forms, 1, a.body)
	fields = url.Values{}
	for _, field := range webField.FindAllStringSubmatch(a.body, -1) {
		fields.Add(html.UnescapeString(field[1]), html.UnescapeString(field[2]))
	}
	return html.UnescapeString(forms[0][1]), fields
}

// cookie returns what an answer tells a browser to keep under a name.
func (a webAnswer) cookie(t *testing.T, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range (&http.Response{Header: a.header}).Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	require.Fail(t, "the answer sets no cookie "+name)
	return nil
}

// told says that an answer is a page for a person, which sends the browser nowhere.
func (a webAnswer) told(t *testing.T, status int, says string) {
	t.Helper()
	assert.Equal(t, status, a.status, a.body)
	assert.Empty(t, a.header.Get("Location"))
	assert.Contains(t, a.header.Get("Content-Type"), "text/html")
	assert.Contains(t, html.UnescapeString(a.body), says)
}

// request builds a request to an address of the server. A form makes it a POST.
func (b *webBench) request(t *testing.T, path string, form url.Values) *http.Request {
	t.Helper()
	method, body := http.MethodGet, io.Reader(nil)
	if form != nil {
		method, body = http.MethodPost, strings.NewReader(form.Encode())
	}
	r, err := http.NewRequestWithContext(t.Context(), method, b.server.URL+path, body)
	require.NoError(t, err)
	if form != nil {
		r.Header.Set("Content-Type", formType)
	}
	return r
}

func webSend(t *testing.T, client *http.Client, r *http.Request) webAnswer {
	t.Helper()
	answer, err := client.Do(r)
	require.NoError(t, err)
	defer func() { _ = answer.Body.Close() }()
	body, err := io.ReadAll(answer.Body)
	require.NoError(t, err)
	return webAnswer{status: answer.StatusCode, header: answer.Header, body: string(body)}
}

// get reads an address of the server with a browser that has nothing in it.
func (b *webBench) get(t *testing.T, path string) webAnswer {
	t.Helper()
	return webSend(t, b.browser(t), b.request(t, path, nil))
}

// webAuthorize is the address an app sends a browser to.
func webAuthorize(app webApp, change ...func(url.Values)) string {
	query := url.Values{
		"response_type": {"code"}, "client_id": {app.id}, "redirect_uri": {app.back}, "scope": {"openid profile email"},
		"state": {webState}, "nonce": {webNonce}, "code_challenge": {webChallenge}, "code_challenge_method": {"S256"},
	}
	for _, c := range change {
		c(query)
	}
	return apps.AuthorizePath + "?" + query.Encode()
}

// webWith sets one parameter of a request.
func webWith(name, value string) func(url.Values) {
	return func(form url.Values) { form.Set(name, value) }
}

// webWithout takes one away.
func webWithout(name string) func(url.Values) {
	return func(form url.Values) { form.Del(name) }
}

// allow decides a request that waits, as somebody who is signed in, and returns where the browser goes.
func (b *webBench) allow(person context.Context, t *testing.T, requestID string) *url.URL {
	t.Helper()
	shown, err := b.service.Authorization(person, requestID)
	require.NoError(t, err)
	next, err := b.service.Decide(person, requestID, shown.Revision, true)
	require.NoError(t, err)
	to, err := url.Parse(next)
	require.NoError(t, err)
	return to
}

// code opens an app for somebody and returns the code it is given.
func (b *webBench) code(person context.Context, t *testing.T, app webApp) string {
	t.Helper()
	asked := b.get(t, webAuthorize(app)).to(t)
	require.Equal(t, apps.SignInPath, asked.Path)
	back := b.allow(person, t, asked.Query().Get("request_id"))
	require.NotEmpty(t, back.Query().Get("code"), back.Query().Get("error"))
	return back.Query().Get("code")
}

// trade sends a form to the token endpoint, with the app's secret in the header where it has one.
func (b *webBench) trade(t *testing.T, app webApp, form url.Values) webAnswer {
	t.Helper()
	if app.secret == "" {
		form.Set("client_id", app.id)
	}
	r := b.request(t, apps.TokenPath, form)
	if app.secret != "" {
		r.SetBasicAuth(url.QueryEscape(app.id), url.QueryEscape(app.secret))
	}
	return webSend(t, b.browser(t), r)
}

func webCodeForm(app webApp, code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {app.back}, "code_verifier": {webVerifier},
	}
}

func webRenewForm(token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}
}

type webTokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	ID      string `json:"id_token"`
	Type    string `json:"token_type"`
	Seconds int64  `json:"expires_in"`
	Scope   string `json:"scope"`
}

func (a webAnswer) tokens(t *testing.T) webTokens {
	t.Helper()
	require.Equal(t, http.StatusOK, a.status, a.body)
	var got webTokens
	require.NoError(t, json.Unmarshal([]byte(a.body), &got))
	return got
}

// tokens opens an app for somebody and trades the code.
func (b *webBench) tokens(person context.Context, t *testing.T, app webApp) webTokens {
	t.Helper()
	return b.trade(t, app, webCodeForm(app, b.code(person, t, app))).tokens(t)
}

// webNonceKey says in a context which nonce an id token must carry. A renewed one carries none.
type webNonceKey struct{}

// Where an app puts its secret, as golang.org/x/oauth2 numbers the two.
const (
	webSecretInForm   = 1
	webSecretInHeader = 2
)

// library returns the client library of another author, as an app uses it. It knows the issuer and reads the rest.
func (b *webBench) library(t *testing.T, app webApp, secretIn rp.Option) rp.RelyingParty {
	t.Helper()
	library, err := rp.NewRelyingPartyOIDC(t.Context(), b.server.URL+apps.IssuerPath, app.id, app.secret, app.back,
		[]string{apps.ScopeOpenID, apps.ScopeProfile, apps.ScopeEmail},
		rp.WithHTTPClient(b.server.Client()), secretIn,
		rp.WithVerifierOpts(rp.WithNonce(func(ctx context.Context) string {
			nonce, _ := ctx.Value(webNonceKey{}).(string)
			return nonce
		})))
	require.NoError(t, err)
	return library
}

// opened goes the way of a browser from the app's library to its code, and trades the code by the library.
func (b *webBench) opened(person context.Context, t *testing.T, library rp.RelyingParty) *oidc.Tokens[*oidc.IDTokenClaims] {
	t.Helper()
	address := rp.AuthURL(webState, library, rp.WithCodeChallenge(webChallenge), rp.AuthURLOpt(rp.WithURLParam("nonce", webNonce)))
	asked := b.get(t, strings.TrimPrefix(address, b.server.URL)).to(t)
	require.Equal(t, apps.SignInPath, asked.Path)
	back := b.allow(person, t, asked.Query().Get("request_id"))
	require.Equal(t, webState, back.Query().Get("state"))
	require.Equal(t, b.server.URL+apps.IssuerPath, back.Query().Get("iss"))
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](context.WithValue(t.Context(), webNonceKey{}, webNonce),
		back.Query().Get("code"), library, rp.WithCodeVerifier(webVerifier))
	require.NoError(t, err)
	return tokens
}

// profile asks for what an access token may read.
func (b *webBench) profile(t *testing.T, token string) webAnswer {
	t.Helper()
	r := b.request(t, apps.UserInfoPath, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return webSend(t, b.browser(t), r)
}

type webSettings struct {
	on, samlOn atomic.Bool
}

func (s *webSettings) Provider(context.Context) (apps.Provider, error) {
	return apps.Provider{
		On: s.on.Load(), SAMLOn: s.samlOn.Load(), SignInMaxAgeSeconds: 12 * 3600, MaxAccessTokenSeconds: 3600,
	}, nil
}

type webCaptcha struct{}

func (webCaptcha) Captcha(context.Context) (apppages.Captcha, error) { return apppages.Captcha{}, nil }
func (webCaptcha) Look(context.Context) apppages.Look                { return apppages.Look{} }

// webOrigin is where the server is, once it runs.
type webOrigin func() string

func (o webOrigin) Of(context.Context) (string, error) { return o(), nil }

// webTries takes every try until it is set to refuse.
type webTries struct{ over atomic.Bool }

func (l *webTries) Allow(string, time.Time) bool { return !l.over.Load() }

// webKeys keeps one SAML key, or none.
type webKeys struct{ key atomic.Pointer[apps.SAMLKey] }

// make gives the project a key.
func (k *webKeys) make(t *testing.T) {
	t.Helper()
	k.key.Store(&apps.SAMLKey{Pair: webPair(t)})
}

func webPair(t *testing.T) samlidp.KeyPair {
	t.Helper()
	pair, err := samlidp.GenerateKeyPair("auth.example.com", time.Now().Add(-time.Minute), time.Hour)
	require.NoError(t, err)
	return pair
}

func (k *webKeys) Open(context.Context) (*apps.SAMLKey, error) { return k.key.Load(), nil }

func (k *webKeys) Replace(_ context.Context, next func(*apps.SAMLKey) (apps.SAMLKey, error)) error {
	key, err := next(k.key.Load())
	if err != nil {
		return err
	}
	k.key.Store(&key)
	return nil
}

type webProjects struct{ identity.Projects }

func (webProjects) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

type webLooks struct{}

func (webLooks) Shown(_ context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
	shown := map[string]identity.ShownTenant{}
	for _, id := range tenantIDs {
		shown[id] = identity.ShownTenant{}
	}
	return shown, nil
}

// webEvents keeps no word of what is done, and takes every request for a new one.
type webEvents struct {
	identity.Events
	db *store.DB
}

func (e webEvents) Once(ctx context.Context, _ string, _ proto.Message, _ any, do func(ctx context.Context) error) error {
	return e.db.InTx(ctx, do)
}

// webRules lets every company add apps.
type webRules struct{ identity.Rules }

func (webRules) Hold(context.Context, string) (identity.TenantRule, error) {
	return identity.TenantRule{}, nil
}

func (webEvents) Write(context.Context, ...identity.Event) error      { return nil }
func (webEvents) Audit(context.Context, ...identity.AuditEvent) error { return nil }

type webPeople struct{}

func (webPeople) Account(_ context.Context, userID string) (*identity.User, error) {
	return &identity.User{
		ID: userID, Name: webName, Email: webAddress, EmailVerified: true,
		Status: identity.StatusActive, Kind: identity.UserKindHuman,
	}, nil
}

func (webPeople) Standing(context.Context, string) (identity.Claims, error) {
	return identity.Claims{Kind: identity.ClaimPerson}, nil
}

// webVisitors gives everybody one address, proved just before by a code to it.
type webVisitors struct{ rows *store.Sessions }

func (v webVisitors) Visitor(ctx context.Context, sid, _, network string) (identity.Visitor, error) {
	row, err := v.rows.Get(ctx, sid)
	if err != nil {
		return identity.Visitor{}, err
	}
	if row == nil || row.RevokedAtMs != 0 {
		return identity.Visitor{}, errWebSessionOver
	}
	id := "identifier-" + row.UserID
	return identity.Visitor{
		UserID: row.UserID, Kind: identity.ClaimPerson, Project: identity.ProjectOf(ctx).Ways, Network: network, NowMs: identity.NowMs(),
		Identifiers: []identity.Identifier{{
			ID: id, ProjectID: row.ProjectID, UserID: row.UserID, Kind: identity.KindEmail, Value: webAddress,
			Address: webAddress, Domain: "acme.example",
			State: identity.IdentifierActive, IsMain: true, ProvedAtMs: row.CreatedAtMs,
		}},
		Proofs: []identity.SessionProof{{
			ProjectID: row.ProjectID, SID: sid, IdentifierID: id, Way: identity.WayEmailCode, ProvedAtMs: row.CreatedAtMs,
		}},
	}, nil
}

var errWebSessionOver = identity.Refuse(connect.CodeUnauthenticated, refusal.AppSessionEnded, "this session is over")

type webSessions struct {
	identity.Sessions
	rows *store.Sessions
}

func (webSessions) Places(context.Context, string) ([]identity.Place, identity.Missing, error) {
	return nil, nil, nil
}

func (s webSessions) Used(ctx context.Context, sid, _ string) error {
	row, err := s.rows.Get(ctx, sid)
	if err != nil {
		return err
	}
	if row == nil || row.RevokedAtMs != 0 {
		return errWebSessionOver
	}
	return nil
}

// webEnding ends a session with every app session it opened, in one transaction.
type webEnding struct {
	identity.Ending
	db   *store.DB
	apps *apps.Service
}

func (e *webEnding) Session(ctx context.Context, sid string, end identity.End) error {
	return e.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := store.NewSessions(e.db).End(ctx, []string{sid}, end.Why, identity.NowMs()); err != nil {
			return err
		}
		_, err := e.apps.End(ctx, identity.Which{ProjectID: identity.ProjectOf(ctx).ID, SID: sid}, apps.EndedSession)
		return err
	})
}
