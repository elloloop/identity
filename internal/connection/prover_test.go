package connection

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/samlidp"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

const (
	// provingNow is the time in the tests of proving, until one of them moves its clock.
	provingNow = int64(1_800_000_000_000)
	// provingOrigin is where the project's own pages are, and provingReturn is its app's address.
	provingOrigin = "https://id.example.com"
	provingReturn = "https://app.example.com/signed-in"
	// provingSecretOf stands before the id of a client in its secret, at every provider of these tests.
	provingSecretOf = "the-secret-of-"
)

var (
	errProving = errors.New("the database went away")
	provingKey = []byte("an-example-key-of-32-bytes-long!")
)

// provingConns is for a test that has several calls at once: each has a connection of its own.
func provingConns(c *pgxpool.Config) { c.MaxConns = 12 }

// provingBench is the service on the real tables, with real providers to talk to and the other areas beside it. Its
// clock stands still until the test moves it.
type provingBench struct {
	*Service
	db       *store.DB
	rows     *store.SignInConnections
	attempts *provingAttempts
	places   *provingPlaces
	rules    *provingRules
	accounts *provingAccounts
	events   *provingEvents
	logs     *observer.ObservedLogs
	clock    *atomic.Int64
}

// newProvingBench makes the service in a project of its own that lets companies use a sign-in of their own.
func newProvingBench(t *testing.T, change ...func(*pgxpool.Config)) (*provingBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zapcore.InfoLevel)
	b := &provingBench{
		db: db, rows: store.NewSignInConnections(db), logs: logs, clock: &atomic.Int64{},
		places: &provingPlaces{}, rules: &provingRules{}, accounts: &provingAccounts{}, events: &provingEvents{db: db},
	}
	b.clock.Store(provingNow)
	b.attempts = &provingAttempts{now: b.clock.Load}
	b.Service = New(Deps{
		DB: db, Connections: b.rows, Attempts: b.attempts, Domains: provingDomains{b.rules}, Places: b.places, Events: b.events, Names: b.accounts,
		Projects: provingProjects{}, Rules: b.rules, Accounts: b.accounts, Origins: provingOrigins{},
		Returns: provingReturns{provingReturn}, HTTP: http.DefaultClient, SecretKey: provingKey, Log: zap.New(core),
		Issuers: oauth.NewIssuers(oauth.IssuersConfig{
			HTTPClient: &http.Client{Timeout: 10 * time.Second},
			CheckURL:   func(string) error { return nil },
			Now:        func() time.Time { return time.UnixMilli(b.clock.Load()) },
		}),
	})
	b.now = b.clock.Load
	return b, provingTaken(ctx)
}

// provingTaken returns ctx for the same project, which takes companies' own sign-ins.
func provingTaken(ctx context.Context) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways.CompanySignIn, project.Ways.Allowed = true, []string{identity.WayEmailCode, identity.WayCompany}
	return identity.WithProject(ctx, project)
}

// provingBy returns ctx for a call of one person.
func provingBy(ctx context.Context, userID string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, Claims: identity.Claims{Kind: identity.ClaimPerson}})
}

// pass moves the clock on.
func (b *provingBench) pass(ms int64) { b.clock.Add(ms) }

// company adds a company with a verified domain and other names for it, and returns that domain.
func (b *provingBench) company(ctx context.Context, t *testing.T, domain string, aliases ...string) identity.Controller {
	t.Helper()
	id := identity.NewID()
	_, err := b.db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Acme', 'claimed', 1, 1)`,
		id, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return b.domain(ctx, id, domain, aliases...)
}

// domain gives a company one more verified domain, with other names for it.
func (b *provingBench) domain(ctx context.Context, tenantID, domain string, aliases ...string) identity.Controller {
	c := identity.Controller{TenantID: tenantID, DomainID: identity.NewID(), Domain: domain, VerifiedAtMs: 1}
	for _, name := range append(aliases, domain) {
		b.rules.set(ctx, name, c)
	}
	return c
}

// connection adds a sign-in of a company's own: one that is on for every domain of it, unless change says otherwise.
func (b *provingBench) connection(
	ctx context.Context, t *testing.T, tenantID string, set Settings, change ...func(*identity.SignInConnection),
) identity.SignInConnection {
	t.Helper()
	row := identity.SignInConnection{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Name: "Acme sign-in",
		Protocol: ProtocolSAML, State: StateOn, Version: 1, CreatedBy: "alice", CreatedAtMs: 1,
	}
	if set.OIDC != nil {
		sealed, err := secretcrypto.Encrypt(provingSecretOf+set.OIDC.ClientID, provingKey)
		require.NoError(t, err)
		row.Protocol, row.SecretEncrypted = ProtocolOIDC, []byte(sealed)
	}
	var err error
	row.Settings, err = set.row()
	require.NoError(t, err)
	for _, do := range change {
		do(&row)
	}
	added, err := b.rows.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "a connection in this state is there for the domain")
	return b.row(ctx, t, row.ID)
}

// provingDraft makes a connection a draft that takes the place of another, or of none.
func provingDraft(replacesID string) func(*identity.SignInConnection) {
	return func(row *identity.SignInConnection) { row.State, row.ReplacesID = StateDraft, replacesID }
}

// provingOff turns a connection off, and provingFor makes it one for a single domain.
func provingOff(row *identity.SignInConnection) { row.State = StateOff }

func provingFor(domainID string) func(*identity.SignInConnection) {
	return func(row *identity.SignInConnection) { row.DomainID = domainID }
}

// row is a connection as the table has it now.
func (b *provingBench) row(ctx context.Context, t *testing.T, id string) identity.SignInConnection {
	t.Helper()
	row, err := b.rows.ByID(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, row, "the connection is gone")
	return *row
}

// changed writes another version of a connection, as somebody does who saves it.
func (b *provingBench) changed(ctx context.Context, t *testing.T, id string, change func(*identity.SignInConnection)) {
	t.Helper()
	row := b.row(ctx, t, id)
	change(&row)
	written, err := b.rows.Change(ctx, row, row.Version)
	require.NoError(t, err)
	require.True(t, written)
}

// health is what the table says of how a connection fares.
func (b *provingBench) health(ctx context.Context, t *testing.T, id string) Health {
	t.Helper()
	set, err := readSettings(b.row(ctx, t, id))
	require.NoError(t, err)
	return set.Health
}

// attempt is a proof that begins now. userID is empty for one of somebody who is not signed in.
func (b *provingBench) attempt(ctx context.Context, use, userID string) identity.ProofAttempt {
	now := b.clock.Load()
	return identity.ProofAttempt{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: use, Way: identity.WayCompany, UserID: userID,
		CreatedAtMs: now, ExpiresAtMs: now + 600_000,
	}
}

// provingStart is how alice begins at a connection.
func provingStart(connectionID string) identity.Start {
	return identity.Start{
		Way: identity.WayCompany, Address: "alice@acme.example", ConnectionID: connectionID, RedirectURI: provingReturn,
	}
}

// asks begins a proof at a connection and keeps its attempt, as the caller of Ask does: to sign in, or, for somebody
// with an account, from their session.
func (b *provingBench) asks(ctx context.Context, t *testing.T, conn identity.SignInConnection, userID string) identity.Asked {
	t.Helper()
	use := identity.ProofSignIn
	if userID != "" {
		use = identity.ProofSession
	}
	asked, err := b.Ask(ctx, b.attempt(ctx, use, userID), provingStart(conn.ID))
	require.NoError(t, err)
	b.attempts.keep(asked.Attempt)
	return asked
}

// opens is a browser that comes to the return page.
func (b *provingBench) opens(ctx context.Context, r *http.Request) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /company/{tenant_id}/return", b.ServeReturn)
	mux.HandleFunc("POST /company/{tenant_id}/return", b.ServeReturn)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r.WithContext(ctx))
	return w
}

// provingPost is the request of a browser that a provider's page makes post a form to a company's return page.
func provingPost(tenantID string, form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, returnAddress(provingOrigin, tenantID), strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

// comesBack is a browser that a provider sends back with a code. It returns what the app then reads in its address.
func (b *provingBench) comesBack(ctx context.Context, t *testing.T, address string) identity.Answer {
	t.Helper()
	w := b.opens(ctx, httptest.NewRequest(http.MethodGet, address, nil))
	require.Equal(t, http.StatusSeeOther, w.Code)
	app, query, _ := strings.Cut(w.Header().Get("Location"), "?")
	require.Equal(t, provingReturn, app)
	q, err := url.ParseQuery(query)
	require.NoError(t, err)
	return identity.Answer{Redirect: &identity.Redirect{Code: q.Get("code"), State: q.Get("state")}}
}

// comesBackPosting is comesBack for a SAML provider, whose page makes the browser post what it says.
func (b *provingBench) comesBackPosting(ctx context.Context, t *testing.T, tenantID string, form url.Values) identity.Answer {
	t.Helper()
	w := b.opens(ctx, provingPost(tenantID, form))
	require.Equal(t, http.StatusOK, w.Code)
	app, fragment, _ := strings.Cut(provingLink(t, w), "#")
	require.Equal(t, provingReturn, app)
	q, err := url.ParseQuery(fragment)
	require.NoError(t, err)
	return identity.Answer{Redirect: &identity.Redirect{SAMLResponse: q.Get("saml_response"), State: q.Get("state")}}
}

var provingHref = regexp.MustCompile(`<a id="on" href="([^"]*)">`)

// provingLink is the address the one link of the hand-over page leads to, as a browser reads it.
func provingLink(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	link := provingHref.FindStringSubmatch(w.Body.String())
	require.NotNil(t, link, "the page has no link")
	return html.UnescapeString(link[1])
}

// provingRefused checks that a call was refused in this way.
func provingRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	_ = provingRefusal(t, err, code, reason)
}

// provingRefusal is provingRefused where the refusal itself is looked at, which it returns.
func provingRefusal(t *testing.T, err error, code connect.Code, reason refusal.Reason) *identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code, refused.Say)
	assert.Equal(t, reason, refused.Reason, refused.Say)
	return refused
}

// provingFault checks that a call failed for a reason the caller has no part in.
func provingFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var refused *identity.Refusal
	assert.NotErrorAs(t, err, &refused)
}

// provingAtOnce makes calls at the same moment and returns what each answered.
func provingAtOnce(calls ...func() error) []error {
	errs, start := make([]error, len(calls)), make(chan struct{})
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Go(func() {
			<-start
			errs[i] = call()
		})
	}
	close(start)
	wg.Wait()
	return errs
}

// provingAttempts keeps the attempts of a test and finds them as the table does.
type provingAttempts struct {
	now  func() int64
	err  error
	mu   sync.Mutex
	rows []identity.ProofAttempt
}

func (p *provingAttempts) keep(a identity.ProofAttempt) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rows = append(p.rows, a)
}

func (p *provingAttempts) BySecret(ctx context.Context, way string, digest []byte) (*identity.ProofAttempt, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	at := slices.IndexFunc(p.rows, func(a identity.ProofAttempt) bool {
		return a.ProjectID == identity.ProjectOf(ctx).ID && a.Way == way && bytes.Equal(a.SecretSHA256, digest) &&
			a.ProvedAtMs == 0 && a.ExpiresAtMs > p.now()
	})
	if p.err != nil || at < 0 {
		return nil, p.err
	}
	found := p.rows[at]
	return &found, nil
}

// provingPlaces are the places people have in companies.
type provingPlaces struct {
	err error
	of  []identity.TenantMembership
}

// set gives somebody a place, or another one.
func (p *provingPlaces) set(tenantID, userID, role, status string) {
	p.leaves(tenantID, userID)
	p.of = append(p.of, identity.TenantMembership{TenantID: tenantID, UserID: userID, Role: role, Status: status})
}

// leaves takes somebody's place in a company away.
func (p *provingPlaces) leaves(tenantID, userID string) {
	p.of = slices.DeleteFunc(p.of, func(m identity.TenantMembership) bool { return m.TenantID == tenantID && m.UserID == userID })
}

func (p *provingPlaces) Place(_ context.Context, tenantID, userID string) (*identity.TenantMembership, error) {
	for _, m := range p.of {
		if m.TenantID == tenantID && m.UserID == userID {
			return &m, p.err
		}
	}
	return nil, p.err
}

// provingRules knows which company verified which domain.
type provingRules struct {
	identity.Rules
	mu  sync.Mutex
	err error
	of  map[[2]string]identity.Controller
}

func (r *provingRules) set(ctx context.Context, domain string, c identity.Controller) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.of == nil {
		r.of = map[[2]string]identity.Controller{}
	}
	r.of[[2]string{identity.ProjectOf(ctx).ID, domain}] = c
}

func (r *provingRules) Controller(ctx context.Context, domain string) (*identity.Controller, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, there := r.of[[2]string{identity.ProjectOf(ctx).ID, domain}]; there && r.err == nil {
		return &c, nil
	}
	return nil, r.err
}

func (r *provingRules) Hold(context.Context, string) (identity.TenantRule, error) {
	return identity.TenantRule{}, r.err
}

// provingDomains are the same domains as a company's list of its own, for whoever saves a connection.
type provingDomains struct{ rules *provingRules }

func (d provingDomains) Of(_ context.Context, tenantID string) ([]identity.Domain, error) {
	d.rules.mu.Lock()
	defer d.rules.mu.Unlock()
	var domains []identity.Domain
	for _, c := range d.rules.of {
		if c.TenantID == tenantID {
			domains = append(domains, identity.Domain{ID: c.DomainID, TenantID: tenantID, Domain: c.Domain, Status: "verified"})
		}
	}
	return domains, d.rules.err
}

// provingAccounts knows who holds which address, and counts how often it was asked.
type provingAccounts struct {
	identity.Accounts
	err   error
	asked atomic.Int32
	of    []identity.Identifier
}

// set says who holds an address they sign in with, unless change says otherwise.
func (a *provingAccounts) set(ctx context.Context, userID, address string, change ...func(*identity.Identifier)) {
	held := identity.Identifier{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: identity.KindEmail, Value: address,
		Use: identity.ForSignIn, State: identity.IdentifierActive,
	}
	for _, do := range change {
		do(&held)
	}
	a.of = append(a.of, held)
}

func (a *provingAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	a.asked.Add(1)
	for _, held := range a.of {
		if held.ProjectID == identity.ProjectOf(ctx).ID && held.Kind == n.Kind && held.Value == n.Value {
			return &held, a.err
		}
	}
	return nil, a.err
}

// comes says that an account last came in at a connection as somebody, at a moment.
func (a *provingAccounts) comes(ctx context.Context, userID, connectionID, as string, atMs int64) {
	a.set(ctx, userID, as, func(held *identity.Identifier) {
		held.Kind, held.Source, held.ProvedAtMs, held.LastUsedAtMs = identity.KindCompany, connectionID, 1, atMs
	})
}

func (a *provingAccounts) Of(ctx context.Context, userIDs ...string) ([]identity.Identifier, error) {
	var of []identity.Identifier
	for _, held := range a.of {
		if held.ProjectID == identity.ProjectOf(ctx).ID && slices.Contains(userIDs, held.UserID) {
			of = append(of, held)
		}
	}
	return of, a.err
}

// provingEvents keeps the events and audit lines of transactions that ended well, as the tables would.
type provingEvents struct {
	identity.Events
	db    *store.DB
	err   error
	mu    sync.Mutex
	wrote []identity.Event
	lines []identity.AuditEvent
}

func (e *provingEvents) Write(ctx context.Context, events ...identity.Event) error {
	if e.err != nil {
		return e.err
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.wrote = append(e.wrote, events...)
	})
	return nil
}

func (e *provingEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.lines = append(e.lines, lines...)
	})
	return nil
}

func (e *provingEvents) Once(ctx context.Context, _ string, _ proto.Message, _ any, do func(ctx context.Context) error) error {
	return e.db.InTx(ctx, do)
}

// written are the events there are by now.
func (e *provingEvents) written() []identity.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.wrote)
}

// told are the events of one kind that a company got by now.
func (e *provingEvents) told(tenantID, kind string) []identity.Event {
	return slices.DeleteFunc(e.written(), func(event identity.Event) bool { return event.TenantID != tenantID || event.Type != kind })
}

type provingProjects struct{ identity.Projects }

func (provingProjects) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

type provingOrigins struct{}

func (provingOrigins) Of(context.Context) (string, error) { return provingOrigin, nil }

// provingReturns are the addresses of its apps that a project has on its list.
type provingReturns []string

func (r provingReturns) Allows(_ context.Context, address string) (bool, error) {
	return slices.Contains(r, address), nil
}

// provingProvider is a company's own OpenID provider, run by the test. It takes each code once, from the client it was
// given to and with the verifier of the same sign-in, and signs what it says with a key it publishes.
type provingProvider struct {
	*httptest.Server
	clock   *atomic.Int64
	key     jwk.Key
	refuses atomic.Bool  // it turns this server's own credentials down
	away    atomic.Bool  // nothing of it answers
	keeps   atomic.Bool  // it is there, and does not answer whoever comes with a code
	asked   atomic.Int32 // how often somebody came with a code
	mu      sync.Mutex
	codes   map[string]provingGrant
}

// provingGrant is what a code stands for: the page it was got at, and what the provider signs for it.
type provingGrant struct {
	page  url.Values
	token string
}

func newProvingProvider(t *testing.T, clock *atomic.Int64) *provingProvider {
	t.Helper()
	p := &provingProvider{clock: clock, key: provingSigningKey(t), codes: map[string]provingGrant{}}
	public, err := p.key.PublicKey()
	require.NoError(t, err)
	keys := jwk.NewSet()
	require.NoError(t, keys.AddKey(public))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		provingJSON(w, http.StatusOK, map[string]string{
			"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/keys",
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) { provingJSON(w, http.StatusOK, keys) })
	mux.HandleFunc("POST /token", p.redeems)
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.away.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

func provingSigningKey(t *testing.T) jwk.Key {
	t.Helper()
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key, err := jwk.FromRaw(raw)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.KeyIDKey, "key-1"))
	require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.ES256))
	return key
}

func provingJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// redeems is the token endpoint.
func (p *provingProvider) redeems(w http.ResponseWriter, r *http.Request) {
	p.asked.Add(1)
	if p.keeps.Load() {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	client := r.PostFormValue("client_id")
	if p.refuses.Load() || r.PostFormValue("client_secret") != provingSecretOf+client {
		provingJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	code := r.PostFormValue("code")
	grant, there := p.codes[code]
	delete(p.codes, code)
	if !there || client != grant.page.Get("client_id") || r.PostFormValue("redirect_uri") != grant.page.Get("redirect_uri") ||
		oauth.CodeChallengeS256(r.PostFormValue("code_verifier")) != grant.page.Get("code_challenge") {
		provingJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	provingJSON(w, http.StatusOK, map[string]string{"access_token": "of-no-use", "token_type": "Bearer", "id_token": grant.token})
}

// settings are those of a connection to this provider.
func (p *provingProvider) settings(change ...func(*OIDCSettings)) Settings {
	o := OIDCSettings{Issuer: p.URL, ClientID: "acme-client"}
	for _, do := range change {
		do(&o)
	}
	return Settings{OIDC: &o}
}

// signIn is somebody who signs in at the provider's page. It returns the address their browser is sent back to. change
// makes the provider say something else of them.
func (p *provingProvider) signIn(t *testing.T, page, address string, change ...func(claims map[string]any)) string {
	t.Helper()
	at, err := url.Parse(page)
	require.NoError(t, err)
	q, now := at.Query(), p.clock.Load()/1000
	claims := map[string]any{
		"iss": p.URL, "sub": "subject-of-" + address, "aud": q.Get("client_id"), "nonce": q.Get("nonce"),
		"iat": now, "exp": now + 3600, "email": address, "email_verified": true, "name": "Alice Example",
	}
	for _, do := range change {
		do(claims)
	}
	code := p.grants(t, q, p.key, claims)
	return q.Get("redirect_uri") + "?" + url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {p.URL}}.Encode()
}

// grants returns a code for claims that key signed.
func (p *provingProvider) grants(t *testing.T, page url.Values, key jwk.Key, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signed, err := jws.Sign(payload, jws.WithKey(jwa.ES256, key))
	require.NoError(t, err)
	code := identity.NewID()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.codes[code] = provingGrant{page: page, token: string(signed)}
	return code
}

// answers is somebody who signs in at an OpenID provider's page and comes back to the app with a code.
func (b *provingBench) answers(
	ctx context.Context, t *testing.T, asked identity.Asked, p *provingProvider, address string, change ...func(map[string]any),
) identity.Answer {
	t.Helper()
	return b.comesBack(ctx, t, p.signIn(t, asked.RedirectURL, address, change...))
}

// provingSAML is a company's own SAML provider, as far as its metadata goes. samlSignsIn is one that also answers.
type provingSAML struct {
	entityID string
	pair     samlidp.KeyPair
}

func newProvingSAML(t *testing.T, nowMs int64) *provingSAML {
	t.Helper()
	return &provingSAML{entityID: "https://signin.acme.example/saml", pair: provingCertificate(t, nowMs, 365)}
}

// provingCertificate is a key whose certificate began a year ago and ends so many days from now.
func provingCertificate(t *testing.T, nowMs int64, days int) samlidp.KeyPair {
	t.Helper()
	const before = 365
	begins := time.UnixMilli(nowMs).Add(-before * 24 * time.Hour)
	pair, err := samlidp.GenerateKeyPair("Acme sign-in", begins, time.Duration(before+days)*24*time.Hour)
	require.NoError(t, err)
	return pair
}

// provingMetadata is what a SAML provider publishes of itself.
func provingMetadata(entityID string, signsWith ...samlidp.KeyPair) string {
	var keys strings.Builder
	for _, pair := range signsWith {
		keys.WriteString(`<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
			`<ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(pair.CertDER) +
			`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`)
	}
	return fmt.Sprintf(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">`+
		`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">%s`+
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://signin.acme.example/saml/sso"/>`+
		`</md:IDPSSODescriptor></md:EntityDescriptor>`, entityID, keys.String())
}

// settings are those of a connection to this provider, whose metadata was pasted.
func (p *provingSAML) settings() Settings {
	return Settings{SAML: &SAMLSettings{MetadataXML: provingMetadata(p.entityID, p.pair)}}
}

// provingRequest is what a request to sign in says, with the state beside it.
type provingRequest struct {
	ID         string `xml:"ID,attr"`
	Issuer     string `xml:"Issuer"`
	ACSURL     string `xml:"AssertionConsumerServiceURL,attr"`
	RelayState string `xml:"-"`
}

// asks reads the request a page's address carries.
func (p *provingSAML) asks(t *testing.T, page string) provingRequest {
	t.Helper()
	at, err := url.Parse(page)
	require.NoError(t, err)
	packed, err := base64.StdEncoding.DecodeString(at.Query().Get("SAMLRequest"))
	require.NoError(t, err)
	raw, err := io.ReadAll(flate.NewReader(bytes.NewReader(packed)))
	require.NoError(t, err)
	request := provingRequest{RelayState: at.Query().Get("RelayState")}
	require.NoError(t, xml.Unmarshal(raw, &request))
	return request
}

func TestProfileOf(t *testing.T) {
	t.Parallel()
	alice := identity.Profile{Name: "Alice Example", GivenName: "Alice", FamilyName: "Example"}
	for _, tc := range []struct {
		name                 string
		whole, given, family string
		want                 identity.Profile
	}{
		{"all three", "Alice Example", "Alice", "Example", alice},
		{"only the halves", "", "Alice", "Example", alice},
		{"only one half", "", "Alice", "", identity.Profile{Name: "Alice", GivenName: "Alice"}},
		{"only the whole", "Alice Example", "", "", identity.Profile{Name: "Alice Example"}},
		{"none", "", " ", "", identity.Profile{}},
		{"spaces around and within", " Alice  Example ", "Alice ", " Example", alice},
		{"an address in the place of the whole", "alice@acme.example", "Alice", "Example", alice},
		{"a link in every place", "https://beta.example", "https://beta.example", "http://beta.example", identity.Profile{}},
		{"two lines", "Alice\nYour account is closed", "", "", identity.Profile{}},
		{"letters that run backwards", "Alice \u202eelpmaxE", "Alice", "Example", alice},
		{"a letter nobody sees", "Alice\u200b Example", "Alice", "Example", alice},
		{"too long", strings.Repeat("a", identity.MostHumanName+1), "", "", identity.Profile{}},
		{"bytes that are no text", "Alice \xff", "", "", identity.Profile{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, profileOf(tc.whole, tc.given, tc.family))
		})
	}
}

func TestAskSendsToTheCompanysPage(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	provider := newProvingProvider(t, b.clock)
	conn := b.connection(ctx, t, acme.TenantID, provider.settings())

	t.Run("OIDC", func(t *testing.T) {
		t.Parallel()
		a := b.attempt(ctx, identity.ProofSignIn, "")
		asked, err := b.Ask(ctx, a, provingStart(conn.ID))
		require.NoError(t, err)

		page, query, _ := strings.Cut(asked.RedirectURL, "?")
		assert.Equal(t, provider.URL+"/authorize", page)
		q, err := url.ParseQuery(query)
		require.NoError(t, err)
		ch, err := readChallenge(asked.Attempt)
		require.NoError(t, err)
		assert.Equal(t, challenge{
			ConnectionID: conn.ID, Version: conn.Version, ReturnTo: provingReturn, Nonce: q.Get("nonce"), Verifier: ch.Verifier,
		}, ch)
		assert.NotEmpty(t, ch.Nonce)
		assert.Equal(t, oauth.CodeChallengeS256(ch.Verifier), q.Get("code_challenge"))
		assert.Equal(t, returnAddress(provingOrigin, acme.TenantID), q.Get("redirect_uri"))
		assert.Equal(t, "alice@acme.example", q.Get("login_hint"))
		digest := sha256.Sum256([]byte(q.Get("state")))
		assert.Equal(t, digest[:], asked.Attempt.SecretSHA256)

		rest := asked.Attempt
		rest.SecretSHA256, rest.Challenge = nil, nil
		assert.Equal(t, a, rest, "the rest of the attempt is the caller's")
	})

	t.Run("SAML", func(t *testing.T) {
		t.Parallel()
		beta := b.company(ctx, t, "beta.example")
		provider := newProvingSAML(t, provingNow)
		conn := b.connection(ctx, t, beta.TenantID, provider.settings())
		asked, err := b.Ask(ctx, b.attempt(ctx, identity.ProofSignIn, ""), provingStart(conn.ID))
		require.NoError(t, err)

		page, _, _ := strings.Cut(asked.RedirectURL, "?")
		assert.Equal(t, "https://signin.acme.example/saml/sso", page)
		request := provider.asks(t, asked.RedirectURL)
		assert.Equal(t, entityID(provingOrigin, beta.TenantID), request.Issuer)
		assert.Equal(t, returnAddress(provingOrigin, beta.TenantID), request.ACSURL)
		digest := sha256.Sum256([]byte(request.RelayState))
		assert.Equal(t, digest[:], asked.Attempt.SecretSHA256)
		ch, err := readChallenge(asked.Attempt)
		require.NoError(t, err)
		assert.Equal(t, challenge{ConnectionID: conn.ID, Version: conn.Version, ReturnTo: provingReturn, RequestID: request.ID}, ch)
	})

	t.Run("no such connection", func(t *testing.T) {
		t.Parallel()
		_, err := b.Ask(ctx, b.attempt(ctx, identity.ProofSignIn, ""), provingStart("nobodys"))
		provingRefused(t, err, connect.CodeNotFound, refusal.ConnectionNotFound)
	})

	t.Run("one of another project", func(t *testing.T) {
		t.Parallel()
		elsewhere := provingTaken(storetest.Project(t, b.db))
		_, err := b.Ask(elsewhere, b.attempt(elsewhere, identity.ProofSignIn, ""), provingStart(conn.ID))
		provingRefused(t, err, connect.CodeNotFound, refusal.ConnectionNotFound)
	})

	t.Run("no address typed", func(t *testing.T) {
		t.Parallel()
		start := provingStart(conn.ID)
		start.Address = ""
		asked, err := b.Ask(ctx, b.attempt(ctx, identity.ProofSignIn, ""), start)
		require.NoError(t, err)
		assert.NotContains(t, asked.RedirectURL, "login_hint")
	})

	t.Run("an app address the project does not allow", func(t *testing.T) {
		t.Parallel()
		start := provingStart(conn.ID)
		start.RedirectURI = "https://elsewhere.example/signed-in"
		_, err := b.Ask(ctx, b.attempt(ctx, identity.ProofSignIn, ""), start)
		provingRefused(t, err, connect.CodeInvalidArgument, refusal.ConnectionReturnNotAllowed)
	})

	t.Run("a project that takes none any more", func(t *testing.T) {
		t.Parallel()
		project := identity.ProjectOf(ctx)
		project.Ways.CompanySignIn = false
		_, err := b.Ask(identity.WithProject(ctx, project), b.attempt(ctx, identity.ProofSignIn, ""), provingStart(conn.ID))
		provingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionNotAllowed)
	})

	t.Run("a provider that is away", func(t *testing.T) {
		t.Parallel()
		gamma := b.company(ctx, t, "gamma.example")
		away := newProvingProvider(t, b.clock)
		away.away.Store(true)
		conn := b.connection(ctx, t, gamma.TenantID, away.settings())
		_, err := b.Ask(ctx, b.attempt(ctx, identity.ProofSignIn, ""), provingStart(conn.ID))
		provingRefused(t, err, connect.CodeUnavailable, refusal.ConnectionBroken)
		assert.Equal(t, Health{Why: whyUnreachable, SinceMs: provingNow}, b.health(ctx, t, conn.ID))
	})
}

func TestAskThroughADraft(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	provider := newProvingProvider(t, b.clock)
	draft := b.connection(ctx, t, acme.TenantID, provider.settings(), provingDraft(""),
		func(row *identity.SignInConnection) { row.TrierUserID = "carol" })
	off := b.connection(ctx, t, acme.TenantID, provider.settings(), provingOff)
	b.places.set(acme.TenantID, "alice", identity.RoleOwner, identity.PlaceActive)
	b.places.set(acme.TenantID, "carol", identity.RoleMember, identity.PlaceActive)
	b.places.set(acme.TenantID, "dave", identity.RoleAdmin, identity.PlaceActive)

	for _, tc := range []struct {
		name, connectionID, use, userID string
		may                             bool
	}{
		{"an owner from their session", draft.ID, identity.ProofSession, "alice", true},
		{"the member named", draft.ID, identity.ProofSession, "carol", true},
		{"an admin", draft.ID, identity.ProofSession, "dave", false},
		{"for signing in", draft.ID, identity.ProofSignIn, "", false},
		{"for signing in, by an owner", draft.ID, identity.ProofSignIn, "alice", false},
		{"one that is off", off.ID, identity.ProofSession, "alice", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			asked, err := b.Ask(ctx, b.attempt(ctx, tc.use, tc.userID), provingStart(tc.connectionID))
			if tc.may {
				require.NoError(t, err)
				assert.NotEmpty(t, asked.RedirectURL)
				return
			}
			provingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
			assert.Empty(t, asked.RedirectURL)
		})
	}
}

func TestAskKeepsNoSecretInTheAddress(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	conn := b.connection(ctx, t, acme.TenantID, newProvingProvider(t, b.clock).settings())

	var states, nonces, verifiers []string
	for range 2 {
		asked := b.asks(ctx, t, conn, "")
		at, err := url.Parse(asked.RedirectURL)
		require.NoError(t, err)
		ch, err := readChallenge(asked.Attempt)
		require.NoError(t, err)
		state := at.Query().Get("state")
		assert.NotContains(t, asked.RedirectURL, ch.Verifier)
		assert.NotContains(t, asked.RedirectURL, asked.Attempt.ID)
		kept, err := json.Marshal(asked.Attempt)
		require.NoError(t, err)
		assert.NotContains(t, string(kept), state)
		states, nonces, verifiers = append(states, state), append(nonces, ch.Nonce), append(verifiers, ch.Verifier)
	}
	all := slices.Concat(states, nonces, verifiers)
	slices.Sort(all)
	assert.Len(t, slices.Compact(all), 6, "two attempts share no value")
}

func TestCheckProvesTheAddress(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example", "acme.test")
	provider := newProvingProvider(t, b.clock)
	conn := b.connection(ctx, t, acme.TenantID, provider.settings())
	subject := func(address string) string { return provider.URL + " subject-of-" + address }

	t.Run("OIDC", func(t *testing.T) {
		t.Parallel()
		asked := b.asks(ctx, t, conn, "")
		proven, err := b.Check(ctx, asked.Attempt, b.answers(ctx, t, asked, provider, "alice@acme.example"))
		require.NoError(t, err)
		require.NotNil(t, proven.Spend)
		proven.Spend = nil
		assert.Equal(t, identity.Proven{
			Way: identity.WayCompany, Source: conn.ID, ProviderRunsAccount: true, Profile: identity.Profile{Name: "Alice Example"},
			Names: []identity.Name{
				{
					Kind: identity.KindCompany, Source: conn.ID, Value: subject("alice@acme.example"),
					Address: "alice@acme.example", Domain: "acme.example",
				},
				{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"},
			},
		}, proven)
	})

	t.Run("an alias of the domain", func(t *testing.T) {
		t.Parallel()
		asked := b.asks(ctx, t, conn, "")
		proven, err := b.Check(ctx, asked.Attempt, b.answers(ctx, t, asked, provider, "bob@acme.test"))
		require.NoError(t, err)
		require.Len(t, proven.Names, 2)
		assert.Equal(t, identity.Name{
			Kind: identity.KindEmail, Value: "bob@acme.example", Address: "bob@acme.test", Domain: "acme.test",
		}, proven.Names[1])
	})

	t.Run("a new person", func(t *testing.T) {
		t.Parallel()
		asked := b.asks(ctx, t, conn, "")
		proven, err := b.Check(ctx, asked.Attempt, b.answers(ctx, t, asked, provider, "newcomer@acme.example"))
		require.NoError(t, err)
		assert.Empty(t, proven.UserID)
		assert.Equal(t, "newcomer@acme.example", proven.Names[1].Value)
		assert.Zero(t, b.accounts.asked.Load(), "who holds an address is the caller's to ask")
	})

	for _, tc := range []struct {
		name    string
		methods []string
		two     bool
	}{
		{"two steps said", []string{"pwd", "otp"}, true},
		{"two steps not said", []string{"pwd"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			asked := b.asks(ctx, t, conn, "")
			back := b.answers(ctx, t, asked, provider, "alice@acme.example", func(claims map[string]any) { claims["amr"] = tc.methods })
			proven, err := b.Check(ctx, asked.Attempt, back)
			require.NoError(t, err)
			assert.Equal(t, tc.two, proven.TwoSteps)
		})
	}
}

func TestCheckProvesTheAddressBySAML(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	key := samlTheirs(t)
	conn := b.connection(ctx, t, acme.TenantID, Settings{SAML: &SAMLSettings{MetadataXML: samlMetadata(key)}})

	asked := b.asks(ctx, t, conn, "")
	back := b.comesBackPosting(ctx, t, acme.TenantID, samlSignsIn(t, key, asked.RedirectURL, "alice@acme.example"))
	proven, err := b.Check(ctx, asked.Attempt, back)
	require.NoError(t, err)
	assert.Equal(t, conn.ID, proven.Source)
	assert.False(t, proven.TwoSteps)
	assert.True(t, proven.ProviderRunsAccount)
	assert.Equal(t, []identity.Name{
		{
			Kind: identity.KindCompany, Source: conn.ID, Value: samlProviderID + " subject-of-alice",
			Address: "alice@acme.example", Domain: "acme.example",
		},
		{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"},
	}, proven.Names)
	require.NoError(t, b.db.InTx(ctx, proven.Spend))
}

func TestCheckRefusesAnAnswerForAnother(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	provider := newProvingProvider(t, b.clock)
	conn := b.connection(ctx, t, acme.TenantID, provider.settings())
	// begins is a proof that somebody finished at the page, with what came back of it.
	begins := func(t *testing.T) (identity.Asked, identity.Redirect) {
		t.Helper()
		asked := b.asks(ctx, t, conn, "")
		return asked, *b.answers(ctx, t, asked, provider, "alice@acme.example").Redirect
	}
	mine, right := begins(t)
	earlier, before := begins(t)
	_, theirs := begins(t)
	require.Zero(t, provider.asked.Load())

	other := newProvingProvider(t, b.clock)
	beta := b.company(ctx, t, "beta.example")
	atBeta := b.asks(ctx, t, b.connection(ctx, t, beta.TenantID, other.settings()), "")
	fromBeta := *b.answers(ctx, t, atBeta, other, "alice@acme.example").Redirect

	for _, tc := range []struct {
		name   string
		answer identity.Answer
		code   connect.Code
		reason refusal.Reason
	}{
		{"the state of another attempt", identity.Answer{Redirect: &theirs}, connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked},
		{"of an earlier attempt of the same person", identity.Answer{Redirect: &before}, connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked},
		{
			"no state",
			identity.Answer{Redirect: &identity.Redirect{Code: right.Code}},
			connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked,
		},
		{
			"nothing in it, of another attempt",
			identity.Answer{Redirect: &identity.Redirect{State: theirs.State}},
			connect.CodeInvalidArgument, refusal.ConnectionAnswerMissing,
		},
		{"another connection's answer", identity.Answer{Redirect: &fromBeta}, connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked},
		{"no answer of a page", identity.Answer{Code: "123456"}, connect.CodeInvalidArgument, refusal.ConnectionAnswerMissing},
		{
			"nothing in it",
			identity.Answer{Redirect: &identity.Redirect{State: right.State}},
			connect.CodeInvalidArgument, refusal.ConnectionAnswerMissing,
		},
		{
			"an answer of the other protocol",
			identity.Answer{Redirect: &identity.Redirect{State: right.State, SAMLResponse: "PHhtbC8+"}},
			connect.CodeInvalidArgument, refusal.ConnectionAnswerMissing,
		},
	} {
		_, err := b.Check(ctx, mine.Attempt, tc.answer)
		require.Error(t, err, tc.name)
		provingRefused(t, err, tc.code, tc.reason)
	}
	assert.Zero(t, provider.asked.Load()+other.asked.Load(), "none of them reached a provider")

	// An attempt that keeps the digest of nothing is not answered by an answer without a state.
	stateless := mine.Attempt
	nothing := sha256.Sum256(nil)
	stateless.SecretSHA256 = nothing[:]
	_, err := b.Check(ctx, stateless, identity.Answer{Redirect: &identity.Redirect{Code: right.Code}})
	provingRefused(t, err, connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked)

	// A code of Beta's provider, put beside the state of an attempt at Acme's.
	_, err = b.Check(ctx, earlier.Attempt, identity.Answer{Redirect: &identity.Redirect{State: before.State, Code: fromBeta.Code}})
	provingRefused(t, err, connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid)
	assert.Zero(t, other.asked.Load())

	// Another project's attempt is never found, and its connection is not there.
	elsewhere := provingTaken(storetest.Project(t, b.db))
	back := url.Values{"state": {right.State}, "code": {right.Code}}
	w := b.opens(elsewhere, httptest.NewRequest(http.MethodGet, returnAddress(provingOrigin, acme.TenantID)+"?"+back.Encode(), nil))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	_, err = b.Check(elsewhere, mine.Attempt, identity.Answer{Redirect: &right})
	provingRefused(t, err, connect.CodeAborted, refusal.ConnectionChanged)

	// All of that used nothing up.
	_, err = b.Check(ctx, mine.Attempt, identity.Answer{Redirect: &right})
	require.NoError(t, err)
}

func TestCheckRefusesAnotherDomain(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	provider := newProvingProvider(t, b.clock)
	conn := b.connection(ctx, t, acme.TenantID, provider.settings())
	beta := b.company(ctx, t, "beta.example")
	second := b.domain(ctx, acme.TenantID, "second.example")
	b.connection(ctx, t, acme.TenantID, provider.settings(), provingFor(second.DomainID))

	for _, tc := range []struct{ name, domain string }{
		{"another company's", "beta.example"},
		{"nobody's", "nobody.example"},
		{"a public mail provider's", "gmail.com"},
		{"one of the company's that another connection names", "second.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked := b.asks(ctx, t, conn, "")
			_, err := b.Check(ctx, asked.Attempt, b.answers(ctx, t, asked, provider, "alice@"+tc.domain))
			refused := provingRefusal(t, err, connect.CodePermissionDenied, refusal.ConnectionOtherDomain)
			assert.Contains(t, refused.Say, tc.domain)
			assert.NotContains(t, refused.Say, beta.TenantID)
			assert.NotContains(t, refused.Say, "alice")

			lines := b.logs.FilterMessage("connection_answer_refused").FilterField(zap.String("attempt_id", asked.Attempt.ID)).All()
			require.Len(t, lines, 1)
			said := lines[0].ContextMap()
			assert.Equal(t, conn.ID, said["connection_id"])
			assert.Equal(t, string(refusal.ConnectionOtherDomain), said["reason"])
		})
	}
}

func TestCheckAfterTheConnectionChanged(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, conn identity.SignInConnection)
		fine   bool
	}{
		{"turned off", func(t *testing.T, conn identity.SignInConnection) {
			t.Helper()
			b.changed(ctx, t, conn.ID, provingOff)
		}, false},
		{"removed", func(t *testing.T, conn identity.SignInConnection) {
			t.Helper()
			gone, err := b.rows.Delete(ctx, conn.ID)
			require.NoError(t, err)
			require.True(t, gone)
		}, false},
		{"replaced while the person was at the page", func(t *testing.T, conn identity.SignInConnection) {
			t.Helper()
			b.changed(ctx, t, conn.ID, func(row *identity.SignInConnection) { row.Name = "The new one" })
		}, false},
		{"a note about it is no change", func(t *testing.T, conn identity.SignInConnection) {
			t.Helper()
			set, err := readSettings(conn)
			require.NoError(t, err)
			set.Health.CertDays = 30
			row, err := set.row()
			require.NoError(t, err)
			kept, err := b.rows.Keep(ctx, conn.ID, conn.Version, row)
			require.NoError(t, err)
			require.True(t, kept)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := newProvingProvider(t, b.clock)
			domain := identity.NewID() + ".example"
			acme := b.company(ctx, t, domain)
			conn := b.connection(ctx, t, acme.TenantID, provider.settings())
			asked := b.asks(ctx, t, conn, "")
			back := b.answers(ctx, t, asked, provider, "alice@"+domain)

			tc.change(t, conn)
			_, err := b.Check(ctx, asked.Attempt, back)
			if tc.fine {
				require.NoError(t, err)
				return
			}
			provingRefused(t, err, connect.CodeAborted, refusal.ConnectionChanged)
			assert.Zero(t, provider.asked.Load(), "the code of a connection that changed is not redeemed")
		})
	}
}

func TestCheckOfOneThatIsOffWhateverItsVersionSays(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	conn := b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, newProvingProvider(t, b.clock).settings(), provingOff)
	_, err := b.askedAt(ctx, challenge{ConnectionID: conn.ID, Version: conn.Version}, b.attempt(ctx, identity.ProofSignIn, ""))
	provingRefused(t, err, connect.CodeAborted, refusal.ConnectionChanged)
}

func TestCheckAfterTheMetadataWasReadAgain(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	key := samlTheirs(t)
	conn := b.connection(ctx, t, acme.TenantID, Settings{SAML: &SAMLSettings{MetadataXML: samlMetadata(key)}})
	asked := b.asks(ctx, t, conn, "")
	back := b.comesBackPosting(ctx, t, acme.TenantID, samlSignsIn(t, key, asked.RedirectURL, "alice@acme.example"))

	row, err := Settings{SAML: &SAMLSettings{MetadataXML: samlMetadata(samlOther(t), key)}}.row()
	require.NoError(t, err)
	kept, err := b.rows.Keep(ctx, conn.ID, conn.Version, row)
	require.NoError(t, err)
	require.True(t, kept)

	proven, err := b.Check(ctx, asked.Attempt, back)
	require.NoError(t, err)
	require.NoError(t, b.db.InTx(ctx, proven.Spend))
}

func TestCheckOfADraft(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	provider := newProvingProvider(t, b.clock)
	draft := b.connection(ctx, t, acme.TenantID, provider.settings(), provingDraft(""))
	b.places.set(acme.TenantID, "alice", identity.RoleOwner, identity.PlaceActive)
	b.accounts.set(ctx, "alice", "alice@acme.example")
	b.accounts.set(ctx, "bob", "bob@acme.example")

	asked := b.asks(ctx, t, draft, "alice")
	proven, err := b.Check(ctx, asked.Attempt, b.answers(ctx, t, asked, provider, "alice@acme.example"))
	require.NoError(t, err)
	assert.Equal(t, "alice@acme.example", proven.Names[1].Value)
	assert.Equal(t, draft, b.row(ctx, t, draft.ID), "it stays a draft until the proof finishes")

	asked = b.asks(ctx, t, draft, "alice")
	_, err = b.Check(ctx, asked.Attempt, b.answers(ctx, t, asked, provider, "bob@acme.example"))
	provingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionNotTheirAddress)
	assert.Len(t, b.logs.FilterMessage("connection_answer_refused").FilterField(zap.String("attempt_id", asked.Attempt.ID)).All(), 1)

	asked = b.asks(ctx, t, draft, "alice")
	back := b.answers(ctx, t, asked, provider, "alice@acme.example")
	b.places.set(acme.TenantID, "alice", identity.RoleAdmin, identity.PlaceActive)
	_, err = b.Check(ctx, asked.Attempt, back)
	provingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
	assert.Equal(t, draft, b.row(ctx, t, draft.ID))
}

func TestFinish(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	provider := newProvingProvider(t, b.clock)

	t.Run("one that is on", func(t *testing.T) {
		conn := b.connection(ctx, t, b.company(ctx, t, "one.example").TenantID, provider.settings())
		require.NoError(t, b.db.InTx(ctx, b.finish(conn, "", "")))
		want := conn
		want.LastUsedAtMs = provingNow
		assert.Equal(t, want, b.row(ctx, t, conn.ID))
	})

	t.Run("turned off between the answer and here", func(t *testing.T) {
		conn := b.connection(ctx, t, b.company(ctx, t, "two.example").TenantID, provider.settings())
		b.changed(ctx, t, conn.ID, provingOff)
		provingRefused(t, b.db.InTx(ctx, b.finish(conn, "", "")), connect.CodeAborted, refusal.ConnectionChanged)
		assert.Zero(t, b.row(ctx, t, conn.ID).LastUsedAtMs)
	})

	t.Run("off, whatever its version says", func(t *testing.T) {
		conn := b.connection(ctx, t, b.company(ctx, t, "six.example").TenantID, provider.settings(), provingOff)
		provingRefused(t, b.db.InTx(ctx, b.finish(conn, "", "")), connect.CodeAborted, refusal.ConnectionChanged)
		assert.Zero(t, b.row(ctx, t, conn.ID).LastUsedAtMs)
	})

	t.Run("changed or removed between the answer and here", func(t *testing.T) {
		conn := b.connection(ctx, t, b.company(ctx, t, "three.example").TenantID, provider.settings())
		b.changed(ctx, t, conn.ID, func(row *identity.SignInConnection) { row.Name = "The new one" })
		provingRefused(t, b.db.InTx(ctx, b.finish(conn, "", "")), connect.CodeAborted, refusal.ConnectionChanged)
		_, err := b.rows.Delete(ctx, conn.ID)
		require.NoError(t, err)
		provingRefused(t, b.db.InTx(ctx, b.finish(conn, "", "")), connect.CodeAborted, refusal.ConnectionChanged)
	})

	t.Run("a draft turns on", func(t *testing.T) {
		draft := b.connection(ctx, t, b.company(ctx, t, "four.example").TenantID, provider.settings(), provingDraft(""))
		b.places.set(draft.TenantID, "alice", identity.RoleOwner, identity.PlaceActive)
		require.NoError(t, b.db.InTx(ctx, b.finish(draft, "alice", "")))
		on := b.row(ctx, t, draft.ID)
		assert.Equal(t, StateOn, on.State)
		assert.Equal(t, "alice", on.TriedBy)
	})

	t.Run("last used is written once a minute", func(t *testing.T) {
		b, ctx := newProvingBench(t)
		conn := b.connection(ctx, t, b.company(ctx, t, "acme.example").TenantID, provider.settings())
		for _, step := range []struct{ after, want int64 }{
			{0, provingNow},
			{everyMinute, provingNow},
			{1, provingNow + everyMinute + 1},
		} {
			b.pass(step.after)
			require.NoError(t, b.db.InTx(ctx, b.finish(conn, "", "")))
			assert.Equal(t, step.want, b.row(ctx, t, conn.ID).LastUsedAtMs)
		}
	})

	t.Run("and not when the transaction fails", func(t *testing.T) {
		conn := b.connection(ctx, t, b.company(ctx, t, "five.example").TenantID, provider.settings())
		err := b.db.InTx(ctx, func(ctx context.Context) error {
			if err := b.finish(conn, "", "")(ctx); err != nil {
				return err
			}
			return errProving
		})
		require.ErrorIs(t, err, errProving)
		assert.Equal(t, conn, b.row(ctx, t, conn.ID))
	})
}

// A company has its provider send another number for each person. Tried by one of them, it names all of them anew.
func TestADraftThatNamesPeopleAnew(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	provider := newProvingProvider(t, b.clock)
	for name, tc := range map[string]struct {
		as   string
		anew bool
	}{
		"as before": {as: "subject-of-alice"}, "anew": {as: "number-7", anew: true},
	} {
		t.Run(name, func(t *testing.T) {
			domain := identity.NewID() + ".example"
			tenantID := b.company(ctx, t, domain).TenantID
			set := provider.settings()
			set.Provider = Provider{ID: set.OIDC.Issuer + " " + set.OIDC.ClientID, SinceMs: 5}
			on := b.connection(ctx, t, tenantID, set)
			b.places.set(tenantID, "alice", identity.RoleOwner, identity.PlaceActive)
			b.accounts.set(ctx, "alice", "alice@"+domain)
			b.accounts.comes(ctx, "alice", on.ID, provider.URL+" subject-of-alice", 40)
			draft := b.connection(ctx, t, tenantID, provider.settings(), provingDraft(on.ID))

			asked := b.asks(ctx, t, draft, "alice")
			back := b.answers(ctx, t, asked, provider, "alice@"+domain, func(claims map[string]any) { claims["sub"] = tc.as })
			proven, err := b.Check(ctx, asked.Attempt, back)
			require.NoError(t, err)
			require.NoError(t, b.db.InTx(ctx, proven.Spend))

			since, err := b.ProviderSince(ctx, on.ID)
			require.NoError(t, err)
			if tc.anew {
				assert.EqualValues(t, provingNow, since)
			} else {
				assert.EqualValues(t, 5, since)
			}
		})
	}
}

func TestReadChallenge(t *testing.T) {
	t.Parallel()
	oidc := challenge{ConnectionID: "connection-1", Version: 3, ReturnTo: provingReturn, Nonce: "a-nonce", Verifier: "a-verifier"}
	saml := challenge{ConnectionID: "connection-1", Version: 3, ReturnTo: provingReturn, RequestID: "_a-request"}
	kept := func(c challenge) string {
		row, err := c.row()
		require.NoError(t, err)
		return string(row)
	}
	for _, tc := range []struct {
		name, kept string
		want       challenge // the zero one is a fault
	}{
		{"OIDC's", kept(oidc), oidc},
		{"SAML's", kept(saml), saml},
		{"an attempt of another way", `{"relying_party":"example.com"}`, challenge{}},
		{"empty", "", challenge{}},
		{"an empty object", "{}", challenge{}},
		{"no version", kept(challenge{ConnectionID: "connection-1", ReturnTo: provingReturn}), challenge{}},
		{"no address to go back to", kept(challenge{ConnectionID: "connection-1", Version: 3}), challenge{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := readChallenge(identity.ProofAttempt{ID: "attempt-1", Challenge: json.RawMessage(tc.kept)})
			assert.Equal(t, tc.want, got)
			if tc.want == (challenge{}) {
				provingFault(t, err)
				assert.ErrorContains(t, err, "attempt-1")
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestAddressName(t *testing.T) {
	t.Parallel()
	name := func(value, address, domain string) identity.Name {
		return identity.Name{Kind: identity.KindEmail, Value: value, Address: address, Domain: domain}
	}
	for _, tc := range []struct {
		name, address string
		want          identity.Name // the zero one is refused
	}{
		{"plain", "alice@acme.example", name("alice@acme.example", "alice@acme.example", "acme.example")},
		{"capitals", "Alice@ACME.example", name("alice@acme.example", "alice@acme.example", "acme.example")},
		{"a tag, which its mail keeps", "alice+work@acme.example", name("alice@acme.example", "alice+work@acme.example", "acme.example")},
		{
			"a domain in another script", "alice@bücher.example",
			name("alice@xn--bcher-kva.example", "alice@xn--bcher-kva.example", "xn--bcher-kva.example"),
		},
		{"two addresses with a comma", "alice@acme.example,mallory@other.example", identity.Name{}},
		{"two with a comma and a space", "alice@acme.example, mallory@other.example", identity.Name{}},
		{"a display name", "Alice <alice@acme.example>", identity.Name{}},
		{"the address in brackets", "<alice@acme.example>", identity.Name{}},
		{"a quoted local part with an @ in it", `"mallory@other.example"@acme.example`, identity.Name{}},
		{"two of @", "mallory@other.example@acme.example", identity.Name{}},
		{"a comment", "alice@acme.example (Alice)", identity.Name{}},
		{"a comment inside", "alice(Alice)@acme.example", identity.Name{}},
		{"a line break", "alice@acme.example\r\n", identity.Name{}},
		{"a line break inside", "alice\n@acme.example", identity.Name{}},
		{"a space before it", " alice@acme.example", identity.Name{}},
		{"a zero byte", "alice@acme.example\x00", identity.Name{}},
		{"a letter nobody sees", "alice\u200b@acme.example", identity.Name{}},
		{"no valid text", "alice\xff@acme.example", identity.Name{}},
		{"nothing but a tag", "+work@acme.example", identity.Name{}},
		{"no domain", "alice", identity.Name{}},
		{"a domain of one part", "alice@localhost", identity.Name{}},
		{"longer than an address is", strings.Repeat("a", maxAddressBytes) + "@acme.example", identity.Name{}},
		{"empty", "", identity.Name{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := addressName(tc.address)
			assert.Equal(t, tc.want, got)
			if tc.want == (identity.Name{}) {
				provingRefused(t, err, connect.CodePermissionDenied, refusal.ConnectionAddressUnusable)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestProvenNames(t *testing.T) {
	t.Parallel()
	acme := identity.Controller{TenantID: "acme", DomainID: "domain-1", Domain: "acme.example"}
	alice := identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice+work@acme.example", Domain: "acme.example"}
	account := identity.Name{
		Kind: identity.KindCompany, Source: "connection-1", Value: "https://signin.acme.example 1234",
		Address: "alice+work@acme.example", Domain: "acme.example",
	}
	p := said{Issuer: "https://signin.acme.example", Subject: "1234", Address: "alice+work@acme.example"}

	assert.Equal(t, []identity.Name{account, alice}, provenNames(p, alice, acme, "connection-1"), "both, the account first")

	unnamed := p
	unnamed.Subject = ""
	assert.Equal(t, []identity.Name{alice}, provenNames(unnamed, alice, acme, "connection-1"), "no lasting subject")

	byAlias := identity.Name{Kind: identity.KindEmail, Value: "alice@acme.test", Address: "alice@acme.test", Domain: "acme.test"}
	names := provenNames(p, byAlias, acme, "connection-1")
	require.Len(t, names, 2)
	assert.Equal(t, identity.Name{
		Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.test", Domain: "acme.test",
	}, names[1], "an alias")
	assert.Equal(t, "alice@acme.test", names[0].Address)

	moved := p
	moved.Issuer = "https://signin.beta.example"
	assert.NotEqual(t, provenNames(p, alice, acme, "connection-1")[0].Value, provenNames(moved, alice, acme, "connection-1")[0].Value,
		"the same subject at two issuers is two accounts")
}
