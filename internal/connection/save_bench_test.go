package connection

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

const (
	savingNow    = int64(1_800_000_000_000)
	savingOrigin = "https://signin.example.com"
	// savingDomain and savingOther are two domains Acme verified.
	savingDomain = "domain-1"
	savingOther  = "domain-2"
)

var (
	savingKey      = bytes.Repeat([]byte{7}, secretcrypto.KeySize)
	errSavingFault = errors.New("the database went away")
)

// savingBench is the service on the real tables and the real writer of events, with a company Acme. What other areas
// answer stands beside it, each no bigger than what a connection asks of it.
type savingBench struct {
	*Service
	db       *store.DB
	acme     string
	provider *savingProvider
	domains  *savingDomains
	places   savingPlaces
	rules    *savingRules
	projects *savingProjects
	ways     *savingWays
	subjects *savingSubjects
	events   *savingEvents
	logs     *observer.ObservedLogs
}

// newSavingBench returns the bench, and a context in which Alice calls: an owner of Acme, in a project that lets
// companies use a sign-in of their own.
func newSavingBench(t *testing.T, change ...func(*Deps)) (*savingBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	return savingBenchOn(ctx, t, db, change...)
}

func savingBenchOn(ctx context.Context, t *testing.T, db *store.DB, change ...func(*Deps)) (*savingBench, context.Context) {
	t.Helper()
	ctx = identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{
		CompanySignIn: true, Allowed: []string{identity.WayEmailCode, identity.WayCompany},
	}})
	ctx = savingAs(ctx, identity.Caller{UserID: "alice"})
	meters, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	core, logs := observer.New(zapcore.DebugLevel)
	b := &savingBench{
		db: db, logs: logs, acme: savingCompany(ctx, t, db),
		provider: &savingProvider{}, rules: &savingRules{tenants: store.NewTenants(db)}, projects: &savingProjects{},
		ways: &savingWays{}, subjects: &savingSubjects{}, places: savingPlaces{},
		domains: &savingDomains{list: []identity.Domain{
			{ID: savingDomain, Domain: "acme.example", Status: "verified"},
			{ID: savingOther, Domain: "acme.example.net", Status: "verified"},
		}},
	}
	b.events = &savingEvents{Events: event.New(event.Deps{
		DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
		Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Teller: savingTeller{}, Meters: meters, Log: zap.NewNop(),
	})}
	deps := Deps{
		DB: db, Connections: store.NewSignInConnections(db), Domains: b.domains, Places: b.places, WaysLeft: b.ways,
		Subjects: b.subjects, Events: b.events, Projects: b.projects, Rules: b.rules, Issuers: b.provider,
		Origins: savingOrigins(savingOrigin), SecretKey: savingKey, Log: zap.New(core),
	}
	for _, by := range change {
		by(&deps)
	}
	b.Service = New(deps)
	b.now = func() int64 { return savingNow }
	return b, ctx
}

// savingAs is ctx with somebody else who calls.
func savingAs(ctx context.Context, caller identity.Caller) context.Context {
	caller.Procedure = "/identity.v1.IdentityService/SetSignInConnection"
	return identity.WithCaller(ctx, caller)
}

// savingCompany adds a company to the project of ctx.
func savingCompany(ctx context.Context, t *testing.T, db *store.DB) string {
	t.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Acme', '', 'claimed', 1, 1)`, id, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return id
}

// ask is a new connection of Acme, as its owner sends it.
func (b *savingBench) ask(with ...func(*Saving)) Saving {
	ofAcme := func(in *Saving) { in.TenantID = b.acme }
	return savingNew(slices.Concat([]func(*Saving){ofAcme}, with)...)
}

// put writes a connection of Acme past the service, and returns it as the table keeps it.
func (b *savingBench) put(ctx context.Context, t *testing.T, state string, with ...func(*identity.SignInConnection)) identity.SignInConnection {
	t.Helper()
	row := savingRow(t, state, with...)
	row.ProjectID, row.TenantID = identity.ProjectOf(ctx).ID, b.acme
	added, err := b.deps.Connections.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return b.row(ctx, t, row.ID)
}

// row returns a connection that has to be there.
func (b *savingBench) row(ctx context.Context, t *testing.T, id string) identity.SignInConnection {
	t.Helper()
	row, err := b.deps.Connections.ByID(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// rows returns every connection of Acme.
func (b *savingBench) rows(ctx context.Context, t *testing.T) []identity.SignInConnection {
	t.Helper()
	rows, err := b.deps.Connections.Of(ctx, b.acme)
	require.NoError(t, err)
	return rows
}

// lines returns the lines of one type in the audit list of the project.
func (b *savingBench) lines(ctx context.Context, t *testing.T, kind string) []identity.AuditEvent {
	t.Helper()
	lines, err := store.NewAuditEvents(b.db).Page(ctx, store.ProjectAuditFilter{Type: kind, Limit: 100})
	require.NoError(t, err)
	return lines
}

// whats returns what the lines of one type say was done, the last first.
func (b *savingBench) whats(ctx context.Context, t *testing.T, kind string) []string {
	t.Helper()
	var all []string
	for _, line := range b.lines(ctx, t, kind) {
		var said struct {
			What string `json:"what"`
		}
		require.NoError(t, json.Unmarshal(line.Details, &said))
		all = append(all, said.What)
	}
	return all
}

// savingRow is a connection as the table keeps it: OpenID Connect with a secret, at version 3, changed by with.
func savingRow(t *testing.T, state string, with ...func(*identity.SignInConnection)) identity.SignInConnection {
	t.Helper()
	settings, err := savingOIDC().row()
	require.NoError(t, err)
	sealed, err := secretcrypto.Encrypt(savingSecret, savingKey)
	require.NoError(t, err)
	row := identity.SignInConnection{
		ID: identity.NewID(), ProjectID: "project-1", TenantID: "acme", Name: "Acme sign-in", Protocol: ProtocolOIDC,
		Settings: settings, SecretEncrypted: []byte(sealed), State: state, Version: 3, CreatedBy: "alice", CreatedAtMs: savingNow,
	}
	for _, change := range with {
		change(&row)
	}
	return row
}

// savingFor makes a connection one for a domain alone.
func savingFor(domainID string) func(*identity.SignInConnection) {
	return func(row *identity.SignInConnection) { row.DomainID = domainID }
}

// savingInPlaceOf makes a draft one that replaces another connection.
func savingInPlaceOf(on identity.SignInConnection) func(*identity.SignInConnection) {
	return func(row *identity.SignInConnection) { row.ReplacesID, row.DomainID = on.ID, on.DomainID }
}

// savingCalled gives a connection another name.
func savingCalled(name string) func(*identity.SignInConnection) {
	return func(row *identity.SignInConnection) { row.Name = name }
}

// savingSet gives a connection other settings, and no secret.
func savingSet(t *testing.T, protocol string, set Settings) func(*identity.SignInConnection) {
	t.Helper()
	settings, err := set.row()
	require.NoError(t, err)
	return func(row *identity.SignInConnection) {
		row.Protocol, row.Settings, row.SecretEncrypted = protocol, settings, nil
	}
}

// savingOpened is savingRow with its settings read and its secret decrypted.
func savingOpened(t *testing.T, state string, with ...func(*identity.SignInConnection)) opened {
	t.Helper()
	row := savingRow(t, state, with...)
	set, err := readSettings(row)
	require.NoError(t, err)
	o := opened{SignInConnection: row, settings: set}
	if len(row.SecretEncrypted) > 0 {
		o.secret = savingSecret
	}
	return o
}

// savingBack is a connection as somebody who has read it sends it back, without a state and without its secret.
func savingBack(t *testing.T, row identity.SignInConnection, with ...func(*Saving)) Saving {
	t.Helper()
	set, err := readSettings(row)
	require.NoError(t, err)
	in := Saving{
		TenantID: row.TenantID, ID: row.ID, Name: row.Name, Protocol: row.Protocol, Settings: set,
		MakesAccounts: row.MakesAccounts, DomainID: row.DomainID, TrierUserID: row.TrierUserID, ExpectedVersion: row.Version,
	}
	for _, change := range with {
		change(&in)
	}
	return in
}

func savingNamed(name string) func(*Saving) { return func(in *Saving) { in.Name = name } }

func savingState(state string) func(*Saving) { return func(in *Saving) { in.State = state } }

func savingVersion(version int64) func(*Saving) {
	return func(in *Saving) { in.ExpectedVersion = version }
}

// savingFrom makes a saving one of another issuer.
func savingFrom(issuer string) func(*Saving) {
	return func(in *Saving) { in.Settings = savingOIDC(func(o *OIDCSettings) { o.Issuer = issuer }) }
}

// savingProvider is every provider there is. It answers with fault, and remembers who was asked for and whether that
// was inside a transaction. What meanwhile does happens while it is asked.
type savingProvider struct {
	Issuers
	fault     error
	meanwhile func()

	mu     sync.Mutex
	asked  []string
	inside bool
}

func (p *savingProvider) Reach(ctx context.Context, issuer string) error {
	p.mu.Lock()
	p.asked = append(p.asked, issuer)
	p.inside = p.inside || store.Inside(ctx)
	p.mu.Unlock()
	if p.meanwhile != nil {
		p.meanwhile()
	}
	return p.fault
}

// savingDomains are the domains of a company. What meanwhile does happens while they are read.
type savingDomains struct {
	list      []identity.Domain
	meanwhile func(ctx context.Context)
	fault     error
}

func (d *savingDomains) Of(ctx context.Context, _ string) ([]identity.Domain, error) {
	if d.meanwhile != nil {
		d.meanwhile(ctx)
	}
	return d.list, d.fault
}

// savingPlaces are the places people have in companies, by who they are.
type savingPlaces map[string]identity.TenantMembership

func (p savingPlaces) Place(_ context.Context, tenantID, userID string) (*identity.TenantMembership, error) {
	place, has := p[userID]
	if !has || place.TenantID != tenantID {
		return nil, nil
	}
	return &place, nil
}

// savingRules holds a company as the real rules do, by its row. What meanwhile does happens just before.
type savingRules struct {
	identity.Rules
	tenants    *store.Tenants
	meanwhile  func(ctx context.Context)
	controller *identity.Controller
	fault      error
}

func (r *savingRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	if r.meanwhile != nil {
		r.meanwhile(ctx)
	}
	if _, err := r.tenants.Lock(ctx, tenantID); err != nil {
		return identity.TenantRule{}, err
	}
	return identity.TenantRule{TenantID: tenantID}, r.fault
}

func (r *savingRules) Controller(context.Context, string) (*identity.Controller, error) {
	return r.controller, nil
}

// savingProjects holds the settings the context has, or those somebody saved meanwhile.
type savingProjects struct {
	identity.Projects
	meanwhile func(ways *identity.ProjectWays)
}

func (p *savingProjects) Hold(ctx context.Context) (context.Context, error) {
	if !store.Inside(ctx) {
		return ctx, errors.New("nothing is held outside a transaction")
	}
	project := identity.ProjectOf(ctx)
	if p.meanwhile != nil {
		p.meanwhile(&project.Ways)
	}
	return identity.WithProject(ctx, project), nil
}

// savingWays counts the people who could not come in as count says, or nobody. It remembers what it was asked with.
type savingWays struct {
	count func(left []identity.SignInConnection) int
	fault error
	asked [][]identity.SignInConnection
}

func (w *savingWays) ShutOut(_ context.Context, _ string, left []identity.SignInConnection) (int, error) {
	w.asked = append(w.asked, left)
	if w.count == nil {
		return 0, w.fault
	}
	return w.count(left), w.fault
}

// savingShutOut is a count that is always the same.
func savingShutOut(n int) func([]identity.SignInConnection) int {
	return func([]identity.SignInConnection) int { return n }
}

// savingSubjects remembers whose accounts were ended, in transactions that were kept.
type savingSubjects struct {
	fault error
	mu    sync.Mutex
	ended []string
}

func (s *savingSubjects) EndSource(ctx context.Context, kind, source string) (int, error) {
	store.After(ctx, func(context.Context) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.ended = append(s.ended, kind+" "+source)
	})
	return 1, s.fault
}

// savingOrigins is the address the project's pages are at.
type savingOrigins string

func (o savingOrigins) Of(context.Context) (string, error) { return string(o), nil }

// savingTeller tells nobody.
type savingTeller struct{ identity.Teller }

func (savingTeller) Tell(context.Context, string, identity.Told) error { return nil }

// savingEvents is the real writer. It keeps the events of transactions that were kept, and fails at an audit line of
// the type failsAt, once those before it are written.
type savingEvents struct {
	identity.Events
	failsAt string

	mu      sync.Mutex
	written []identity.Event
}

func (e *savingEvents) Write(ctx context.Context, events ...identity.Event) error {
	if err := e.Events.Write(ctx, events...); err != nil {
		return err
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.written = append(e.written, events...)
	})
	return nil
}

func (e *savingEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	for i, line := range lines {
		if line.EventType != e.failsAt {
			continue
		}
		if err := e.Events.Audit(ctx, lines[:i]...); err != nil {
			return err
		}
		return errSavingFault
	}
	return e.Events.Audit(ctx, lines...)
}

// of returns the events of one company.
func (e *savingEvents) of(tenantID string) []identity.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	var events []identity.Event
	for _, one := range e.written {
		if one.TenantID == tenantID {
			events = append(events, one)
		}
	}
	return events
}

// savingSite is a provider on this machine. What it answers may change while it runs, and it may go down.
type savingSite struct {
	*httptest.Server
	asked atomic.Int64
	down  atomic.Bool

	mu      sync.Mutex
	answers map[string]http.HandlerFunc
}

func newSavingSite(t *testing.T) *savingSite {
	t.Helper()
	p := &savingSite{answers: map[string]http.HandlerFunc{}}
	p.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.asked.Add(1)
		if p.down.Load() {
			panic(http.ErrAbortHandler)
		}
		p.mu.Lock()
		answer := p.answers[r.URL.Path]
		p.mu.Unlock()
		if answer == nil {
			http.NotFound(w, r)
			return
		}
		answer(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

// answer sets what stands at a path.
func (p *savingSite) answer(path string, by http.HandlerFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answers[path] = by
}

// describes makes the site one that speaks OpenID Connect, under the name of an issuer.
func (p *savingSite) describes(t *testing.T, issuer string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := key.PublicKey.ECDH()
	require.NoError(t, err)
	point := public.Bytes() // A byte that says it is whole, then the two halves.
	p.answer("/.well-known/openid-configuration", savingJSON(t, map[string]any{
		"issuer": issuer, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token", "jwks_uri": p.URL + "/keys",
	}))
	p.answer("/keys", savingJSON(t, map[string]any{"keys": []any{map[string]any{
		"kty": "EC", "crv": "P-256", "kid": "key-1", "use": "sig", "alg": "ES256",
		"x": base64.RawURLEncoding.EncodeToString(point[1:33]), "y": base64.RawURLEncoding.EncodeToString(point[33:]),
	}}}))
}

// client asks the site as the server would: it waits for no longer than that, and follows no redirect.
func (p *savingSite) client(wait time.Duration) *http.Client {
	return &http.Client{
		Transport: p.Client().Transport, Timeout: wait,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func savingJSON(t *testing.T, value any) http.HandlerFunc {
	t.Helper()
	body, err := json.Marshal(value)
	require.NoError(t, err)
	return savingText("application/json", string(body))
}

func savingText(kind, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", kind)
		_, _ = w.Write([]byte(body)) // One who hung up gets nothing.
	}
}

// savingMetadata is what a SAML provider says of itself, with a certificate that ends at a moment.
func savingMetadata(t *testing.T, ends time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	about := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "signin.acme.example"},
		NotBefore: ends.AddDate(-1, 0, 0), NotAfter: ends,
	}
	certificate, err := x509.CreateCertificate(rand.Reader, about, about, &key.PublicKey, key)
	require.NoError(t, err)
	return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + savingIssuer + `/saml">` +
		`<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>` +
		base64.StdEncoding.EncodeToString(certificate) +
		`</X509Certificate></X509Data></KeyInfo></KeyDescriptor>` +
		`<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="` + savingIssuer + `/saml/page"/>` +
		`</IDPSSODescriptor></EntityDescriptor>`
}
