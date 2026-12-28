package apps

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

const (
	ownersNow    = int64(1_800_000_000_000)
	ownersMinute = int64(60 * 1000)
	ownersHour   = 60 * ownersMinute
	ownersDay    = 24 * ownersHour
	// ownersBroken is a service that cannot be read.
	ownersBroken = "https://broken.example.com"
	// ownersReplay is how long the projects of these tests answer a renewal token again, in milliseconds.
	ownersReplay = int64(10_000)
	ownersOrigin = "https://auth.example.com"
	// ownersMost is how many apps the project may have of its own here, and each of its companies.
	ownersMost = 4
	ownersEnds = "https://wiki.example.com/ended"
)

// ownersBench is the service on the real tables, the real door and the real writer of events. The parts that hold
// accounts, sessions and the rules of companies stand beside it, each no bigger than what an app asks of it.
type ownersBench struct {
	*Service
	ctx      context.Context
	db       *store.DB
	clock    atomic.Int64
	settings *ownersSettings
	people   *ownersPeople
	signer   *jwttest.Signer
	logs     *observer.ObservedLogs
	programs ownersPrograms
}

// ownersPrograms stands in for what programs do for people. It keeps which apps it was ended for.
type ownersPrograms struct {
	ended []string
	fault error
}

func (p *ownersPrograms) EndApp(ctx context.Context, clientID string) (int, error) {
	if !store.Inside(ctx) {
		return 0, errors.New("not in the transaction that removes the app")
	}
	p.ended = append(p.ended, clientID)
	return 0, p.fault
}

func newOwnersBench(t *testing.T, change ...func(*pgxpool.Config)) *ownersBench {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	project := identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{
		Allowed: []string{identity.WayEmailCode}, AddressInTokens: true, TenantApps: ownersMost,
		Times: identity.Times{ReplaySeconds: ownersReplay / 1000},
	}}
	core, logs := observer.New(zapcore.DebugLevel)
	b := &ownersBench{
		ctx: identity.WithCaller(identity.WithProject(ctx, project), identity.Caller{
			Procedure: "CreateOidcClient", Credential: "back office", ProjectID: project.ID,
		}),
		db: db, logs: logs, signer: jwttest.NewSigner(t, "key-1"), people: &ownersPeople{users: store.NewUsers(db)},
		settings: &ownersSettings{provider: Provider{
			On: true, SAMLOn: true, SignInMaxAgeSeconds: 12 * 3600, MaxAccessTokenSeconds: 3600,
		}},
	}
	b.clock.Store(ownersNow)

	numbers := metricnoop.NewMeterProvider().Meter("test")
	eventMeters, err := event.NewMeters(numbers)
	require.NoError(t, err)
	meters, err := NewMeters(numbers)
	require.NoError(t, err)
	sessions := store.NewSessions(db)
	ending := &ownersEnding{db: db, now: b.clock.Load}
	b.Service = New(Deps{
		DB:       db,
		Clients:  store.NewOIDCClients(db),
		Apps:     store.NewApps(db),
		Lines:    store.NewAppLines(db),
		Openings: store.NewAppSessions(db),
		Requests: store.NewOIDCAuthorizations(db),
		Consents: store.NewOIDCConsents(db),
		Projects: ownersProjects{},
		Rules:    ownersRules{tenants: store.NewTenants(db)},
		Sessions: ownersSessions{},
		Ending:   ending,
		Events: event.New(event.Deps{
			DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
			Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Teller: ownersTeller{},
			Meters: eventMeters, Log: zap.NewNop(),
		}),
		Visitors:   ownersVisitors{visitors: store.NewVisitors(db), now: b.clock.Load},
		People:     b.people,
		Groups:     store.NewGroups(db),
		Holds:      sessions,
		Places:     store.NewMemberships(db),
		Programs:   &b.programs,
		Services:   ownersServices,
		Looks:      ownersLooks{},
		Settings:   b.settings,
		Origins:    ownersOrigins{},
		Signer:     b.signer,
		TenantKeys: store.NewTenantSAMLKeys(db),
		Seals:      ownersVault(),
		Tries:      ownersTries{},
		Meters:     meters,
		Limits:     Limits{ProjectApps: ownersMost, Requests: store.RequestLimits{PerClient: 100, PerRequester: 100}},
		Log:        zap.New(core),
	})
	b.now = b.clock.Load
	ending.apps = b.Service
	return b
}

// ownersVault seals what the bench keeps, as a host that has a secret does.
func ownersVault() *service.ProjectSecretVault {
	return service.NewProjectSecretVault([]byte("01234567890123456789012345678901"))
}

// project returns the id of the project of the bench.
func (b *ownersBench) project() string { return identity.ProjectOf(b.ctx).ID }

// ways changes the settings of the project for every call after it.
func (b *ownersBench) ways(change func(*identity.ProjectWays)) {
	project := identity.ProjectOf(b.ctx)
	change(&project.Ways)
	b.ctx = identity.WithProject(b.ctx, project)
}

// ownersHuman is somebody with an account, and a session of theirs that proved each address they have.
type ownersHuman struct{ id, sid string }

// person adds somebody whose main address this is.
func (b *ownersBench) person(t *testing.T, address string) ownersHuman {
	t.Helper()
	name, _, _ := strings.Cut(address, "@")
	p := ownersHuman{id: b.project() + "-" + name, sid: b.project() + "-" + name + "-session"}
	_, err := b.db.Exec(b.ctx, `
		INSERT INTO users (id, project_id, name, identity_kind, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, $5)`, p.id, b.project(), name, identity.UserKindHuman, b.now())
	require.NoError(t, err)
	require.NoError(t, store.NewSessions(b.db).Insert(b.ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: b.project(), SID: p.sid, UserID: p.id, CreatedAtMs: b.now(),
	}))
	b.proves(t, p, address, true)
	return p
}

// again is another sign-in of somebody, by an address they have.
func (b *ownersBench) again(t *testing.T, p ownersHuman, address, from string) ownersHuman {
	t.Helper()
	other := ownersHuman{id: p.id, sid: p.sid + "-" + from}
	require.NoError(t, store.NewSessions(b.db).Insert(b.ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: b.project(), SID: other.sid, UserID: p.id, CreatedAtMs: b.now(),
	}))
	require.NoError(t, store.NewSessionProofs(b.db).Insert(b.ctx, []identity.SessionProof{{
		ProjectID: b.project(), SID: other.sid, AttemptID: identity.NewID(), IdentifierID: b.project() + "-" + address,
		Way: identity.WayEmailCode, ProvedAtMs: b.now(),
	}}))
	return other
}

// proves gives somebody an address, which their session proves with a code just now, and returns its id.
func (b *ownersBench) proves(t *testing.T, p ownersHuman, address string, isMain bool) string {
	t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	id := b.project() + "-" + address
	added, err := store.NewIdentifiers(b.db).Insert(b.ctx, identity.Identifier{
		ID: id, ProjectID: b.project(), UserID: p.id, Kind: identity.KindEmail, Value: address, Address: address,
		Domain: domain, Use: identity.ForSignIn, State: identity.IdentifierActive, IsMain: isMain,
		AddedAtMs: b.now(), ProvedAtMs: b.now(),
	})
	require.NoError(t, err)
	require.True(t, added)
	require.NoError(t, store.NewSessionProofs(b.db).Insert(b.ctx, []identity.SessionProof{{
		ProjectID: b.project(), SID: p.sid, AttemptID: identity.NewID(), IdentifierID: id,
		Way: identity.WayEmailCode, ProvedAtMs: b.now(),
	}}))
	return id
}

// company adds a company to the project, and returns its id.
func (b *ownersBench) company(t *testing.T, name string) string {
	t.Helper()
	id := name + "-" + b.project()
	require.NoError(t, store.NewTenants(b.db).Add(b.ctx, identity.Tenant{
		ID: id, ProjectID: b.project(), Name: name, Status: "claimed", CreatedAtMs: b.now(), UpdatedAtMs: b.now(),
	}))
	return id
}

// joins gives somebody a place in a company by a new address of theirs, and returns the id of the place.
func (b *ownersBench) joins(t *testing.T, p ownersHuman, tenantID, role, address string) string {
	t.Helper()
	place := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: b.project(), TenantID: tenantID, UserID: p.id,
		IdentifierID: b.proves(t, p, address, false), Source: identity.ByAdding, Role: role, Status: identity.PlaceActive,
		Duties: []string{}, CreatedAtMs: b.now(), UpdatedAtMs: b.now(),
	}
	added, err := store.NewMemberships(b.db).Insert(b.ctx, place)
	require.NoError(t, err)
	require.True(t, added)
	return place.ID
}

// group adds a group of a company, or of the project where tenantID is empty, with these people in it.
func (b *ownersBench) group(t *testing.T, tenantID, name string, people ...ownersHuman) string {
	t.Helper()
	groups, id := store.NewGroups(b.db), identity.NewID()
	added, err := groups.Add(b.ctx, store.Group{
		ID: id, ProjectID: b.project(), TenantID: tenantID, Name: name, CreatedAtMs: b.now(), UpdatedAtMs: b.now(),
	})
	require.NoError(t, err)
	require.True(t, added)
	for _, p := range people {
		added, err := groups.Put(b.ctx, id, p.id, b.now())
		require.NoError(t, err)
		require.True(t, added)
	}
	return id
}

// as is the context of a call that somebody makes.
func (b *ownersBench) as(p ownersHuman, procedure string) context.Context {
	return identity.WithCaller(b.ctx, identity.Caller{
		Procedure: procedure, UserID: p.id, SID: p.sid, ProjectID: b.project(), Claims: identity.Claims{Kind: identity.ClaimPerson},
	})
}

// asStaff is the context of a call by the product's staff.
func (b *ownersBench) asStaff(procedure string) context.Context {
	return identity.WithCaller(b.ctx, identity.Caller{
		Procedure: procedure, Credential: "support", ProjectID: b.project(), Staff: true, Reason: "asked by phone",
	})
}

// ownersWiki is an app that anybody may open and that is told when they leave, changed by change.
func ownersWiki(change ...func(*Registration)) Registration {
	r := Registration{
		Name:                   "Wiki",
		RedirectURIs:           []string{"https://wiki.example.com/back"},
		PostLogoutRedirectURIs: []string{"https://wiki.example.com/bye"},
		Scopes:                 []string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopeGroups, ScopeRoles},
		RequirePKCE:            true,
		Lines:                  []identity.AppAccess{{WhoKind: WhoEveryone, AppRole: "Viewer"}},
		SignOutURL:             ownersEnds,
	}
	for _, c := range change {
		c(&r)
	}
	return r
}

// ownersNamed gives an app another name.
func ownersNamed(name string) func(*Registration) {
	return func(r *Registration) { r.Name = name }
}

// ownersFor gives an app these lines and no other.
func ownersFor(lines ...identity.AppAccess) func(*Registration) {
	return func(r *Registration) { r.Lines = lines }
}

func ownersForGroup(id string) func(*Registration) {
	return ownersFor(identity.AppAccess{WhoKind: WhoGroup, Who: id, AppRole: "Editor"})
}

func ownersForHuman(id string) func(*Registration) {
	return ownersFor(identity.AppAccess{WhoKind: WhoHuman, Who: id, AppRole: "Editor"})
}

// ownersUntold makes an app one that is told nothing, so that it renews.
func ownersUntold(r *Registration) { r.SignOutURL = "" }

func ownersOff(r *Registration) { r.Disabled = true }

// ownersSAML makes an app one that speaks SAML under an entity id.
func ownersSAML(entityID string) func(*Registration) {
	return func(r *Registration) {
		r.Kind, r.RedirectURIs = KindSAML, nil
		r.SAML = &SAMLSettings{EntityID: entityID, ACSURLs: []string{"https://wiki.example.com/acs"}, NameID: NameIDAccount}
	}
}

// own adds an app of the project's own that keeps a secret.
func (b *ownersBench) own(t *testing.T, change ...func(*Registration)) (Registered, string) {
	t.Helper()
	app, secret, err := b.CreateClient(b.ctx, "", store.ClientConfidential, ownersWiki(change...))
	require.NoError(t, err)
	return app.Registered, secret
}

// ofCompany adds an app of a company that keeps a secret.
func (b *ownersBench) ofCompany(t *testing.T, tenantID string, change ...func(*Registration)) (Registered, string) {
	t.Helper()
	listed, secret, err := b.SetTenantApp(b.ctx, TenantApp{
		TenantID: tenantID, Type: store.ClientConfidential, Registration: ownersWiki(change...),
	})
	require.NoError(t, err)
	return listed.Registered, secret
}

// inside puts somebody into an app from their session, with a row as an opening writes it, changed by change.
func (b *ownersBench) inside(t *testing.T, app Registered, p ownersHuman, change ...func(*store.AppSessionRow)) identity.AppSession {
	t.Helper()
	row := store.AppSessionRow{AppSession: identity.AppSession{
		ID: identity.NewID(), ProjectID: b.project(), ClientID: app.Client.ID, UserID: p.id, SID: p.sid,
		TenantID: app.App.TenantID, AppRole: "Viewer", BeganAtMs: b.now(), ExpiresAtMs: b.now() + ownersHour,
	}}
	if app.App.SignOutURL != "" {
		row.Tell = &store.AppTelling{Kind: app.App.Kind, URL: app.App.SignOutURL}
	}
	for _, c := range change {
		c(&row)
	}
	require.NoError(t, b.d.Openings.Insert(b.ctx, row))
	return row.AppSession
}

// ownersUntil makes an app session one that runs out at a time.
func ownersUntil(atMs int64) func(*store.AppSessionRow) {
	return func(row *store.AppSessionRow) { row.ExpiresAtMs = atMs }
}

// ownersFrom makes an app session one of another session of the same person.
func ownersFrom(sid string) func(*store.AppSessionRow) {
	return func(row *store.AppSessionRow) { row.SID = sid }
}

// opening reads an app session that has to be there.
func (b *ownersBench) opening(t *testing.T, session identity.AppSession) store.AppSessionRow {
	t.Helper()
	row, err := b.d.Openings.Get(b.ctx, session.ID, session.ClientID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// stillInside says that an app session goes on.
func (b *ownersBench) stillInside(t *testing.T, sessions ...identity.AppSession) {
	t.Helper()
	for _, session := range sessions {
		assert.Zero(t, b.opening(t, session).EndedAtMs)
	}
}

// putOut says that an app session ended for a reason, and that its app is due to be told at an address.
func (b *ownersBench) putOut(t *testing.T, why, address string, sessions ...identity.AppSession) {
	t.Helper()
	for _, session := range sessions {
		row := b.opening(t, session)
		assert.NotZero(t, row.EndedAtMs)
		assert.Equal(t, why, row.EndedWhy)
		assert.NotZero(t, row.NextTellAtMs, "its app is due to be told")
		if assert.NotNil(t, row.Tell) {
			assert.Equal(t, address, row.Tell.URL)
		}
	}
}

// request writes a request of an app that somebody said yes to and that became an app session, changed by change.
func (b *ownersBench) request(t *testing.T, app Registered, session identity.AppSession, change ...func(*store.OIDCRequest)) store.OIDCRequest {
	t.Helper()
	now := b.now()
	row := store.OIDCRequest{
		ProjectID: b.project(), ID: identity.NewID(), ClientID: app.Client.ID, ClientRevision: app.Client.Revision,
		RedirectURI: app.Client.RedirectURIs[0], Scopes: app.Client.Scopes, MaxAgeSec: -1,
		CreatedAtMs: now, ExpiresAtMs: now + 10*ownersMinute, Status: store.RequestApproved, UserID: session.UserID,
		SessionID: session.SID, AMR: []string{"otp"}, AuthTimeSec: now / 1000, DecidedAtMs: now,
		RetainUntilMs: now + ownersDay, Revision: 2, AppSessionID: session.ID,
	}
	for _, c := range change {
		c(&row)
	}
	written, err := b.d.Requests.InsertWithin(b.ctx, row, b.d.Limits.Requests)
	require.NoError(t, err)
	require.True(t, written)
	return row
}

// reads gives an app an access token for somebody inside it, as a trade of a code does.
func (b *ownersBench) reads(t *testing.T, app Registered, session identity.AppSession) string {
	t.Helper()
	token := accessPrefix + rand.Text() + rand.Text()
	b.request(t, app, session, func(row *store.OIDCRequest) {
		row.CodeUsedAtMs, row.AccessTokenHash, row.AccessExpiresAtMs = b.now(), digest(token), session.ExpiresAtMs
	})
	return token
}

// renewsBy gives an app that renews an access token and a renewal token for somebody inside it, as a trade of a code does.
func (b *ownersBench) renewsBy(t *testing.T, app Registered, session identity.AppSession) (access, token string) {
	t.Helper()
	b.request(t, app, session, func(row *store.OIDCRequest) { row.CodeUsedAtMs = b.now() })
	access, token = accessPrefix+rand.Text()+rand.Text(), newRenewal(session.ID)
	require.NoError(t, b.keepRenewal(b.ctx, renewal{
		ID: session.ID, Next: token, Access: renewalDigest(access), AccessEndsAtMs: session.ExpiresAtMs, NowMs: b.now(),
	}))
	return access, token
}

// audited returns the lines of one type in the audit list of the project. Two of one millisecond have no order.
func (b *ownersBench) audited(t *testing.T, eventType string) []identity.AuditEvent {
	t.Helper()
	lines, err := store.NewAuditEvents(b.db).Page(b.ctx, store.ProjectAuditFilter{Type: eventType, Limit: 100})
	require.NoError(t, err)
	return lines
}

// did returns the one line of the audit list that says an owner did this to an app.
func (b *ownersBench) did(t *testing.T, clientID, what string) identity.AuditEvent {
	t.Helper()
	var did []identity.AuditEvent
	for _, line := range b.audited(t, "app_changed") {
		if line.Target == clientID && strings.Contains(string(line.Details), strconv.Quote(what)) {
			did = append(did, line)
		}
	}
	require.Len(t, did, 1, what)
	return did[0]
}

// ownersKept is how much the project holds that owners write: the clients, the apps, their lines, and the lines of the
// audit list.
type ownersKept struct{ clients, apps, lines, audited int }

func (b *ownersBench) kept(t *testing.T) ownersKept {
	t.Helper()
	var kept ownersKept
	require.NoError(t, b.db.QueryRow(b.ctx, `
		SELECT (SELECT count(*) FROM oidc_clients WHERE project_id = $1),
			(SELECT count(*) FROM apps WHERE project_id = $1),
			(SELECT count(*) FROM app_access WHERE project_id = $1),
			(SELECT count(*) FROM audit_events WHERE project_id = $1)`, b.project()).
		Scan(&kept.clients, &kept.apps, &kept.lines, &kept.audited))
	return kept
}

// stands reads an app that has to be there.
func (b *ownersBench) stands(t *testing.T, clientID string) Registered {
	t.Helper()
	app, err := b.registered(b.ctx, clientID)
	require.NoError(t, err)
	require.NotNil(t, app)
	return *app
}

// passes says whether a secret is taken as an app's.
func (b *ownersBench) passes(t *testing.T, clientID, secret string) bool {
	t.Helper()
	right, err := b.AppClient(b.ctx, clientID, secret)
	require.NoError(t, err)
	return right
}

// ownersRefused wants a refusal with a code and a reason, and returns it.
func ownersRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code, refused.Say)
	assert.Equal(t, reason, refused.Reason, refused.Say)
	return *refused
}

// ownersAtOnce runs these at the same moment, and returns the error of each.
func ownersAtOnce(do ...func() error) []error {
	errs := make([]error, len(do))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range do {
		wg.Go(func() {
			<-start
			errs[i] = do[i]()
		})
	}
	close(start)
	wg.Wait()
	return errs
}

type ownersSettings struct {
	provider Provider
	fault    error
}

func (s *ownersSettings) Provider(context.Context) (Provider, error) { return s.provider, s.fault }

// ownersServices are the services of every project here.
var ownersServices = ownersReach{
	"https://files.example.com": {Scopes: json.RawMessage(`[{"scope": "read"}, {"scope": "write"}]`), Places: identity.PlacesBoth},
	"https://desk.example.com":  {Scopes: json.RawMessage(`[{"scope": "read"}]`), Places: identity.PlacesTenants},
	"https://diary.example.com": {Scopes: json.RawMessage(`[{"scope": "read"}]`), Places: identity.PlacesOwnSpace},
	"https://empty.example.com": {Scopes: json.RawMessage(`[]`), Places: identity.PlacesBoth},
	"https://odd.example.com":   {Scopes: json.RawMessage(`{`), Places: identity.PlacesBoth},
}

// errOwnersReach is what the read of ownersBroken fails with.
var errOwnersReach = errors.New("the test broke this service")

type ownersReach map[string]identity.ResourceServer

func (r ownersReach) At(_ context.Context, resource string) (*identity.ResourceServer, error) {
	if resource == ownersBroken {
		return nil, errOwnersReach
	}
	service, there := r[resource]
	if !there {
		return nil, nil //nolint:nilnil // Nil is no such service.
	}
	return &service, nil
}

type ownersOrigins struct{}

func (ownersOrigins) Of(context.Context) (string, error) { return ownersOrigin, nil }

type ownersProjects struct{ identity.Projects }

func (ownersProjects) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

// With knows the project it was asked from, and one that a context was made for before.
func (ownersProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	project := identity.ProjectOf(ctx)
	project.ID = projectID
	return identity.WithProject(ctx, project), nil
}

// ownersRules gives every company the rule the project starts it with. Whoever holds one holds the company's row.
type ownersRules struct {
	identity.Rules
	tenants *store.Tenants
}

func (r ownersRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	if _, err := r.tenants.Lock(ctx, tenantID); err != nil {
		return identity.TenantRule{}, err
	}
	return door.Default(identity.ProjectOf(ctx).Ways, tenantID)
}

// ownersSessions notes nothing of a session that was used.
type ownersSessions struct{ identity.Sessions }

func (ownersSessions) Used(context.Context, string, string) error { return nil }

// ownersEnding ends a session with every app session it opened, in one transaction.
type ownersEnding struct {
	identity.Ending
	db   *store.DB
	now  func() int64
	apps *Service
}

func (e *ownersEnding) Session(ctx context.Context, sid string, end identity.End) error {
	return e.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := store.NewSessions(e.db).End(ctx, []string{sid}, end.Why, e.now()); err != nil {
			return err
		}
		_, err := e.apps.End(ctx, identity.Which{ProjectID: identity.ProjectOf(ctx).ID, SID: sid}, EndedSession)
		return err
	})
}

// ownersVisitors reads a session at a door from the tables, and fills in what no table holds.
type ownersVisitors struct {
	visitors *store.Visitors
	now      func() int64
}

func (v ownersVisitors) Visitor(ctx context.Context, sid, tenantID, network string) (identity.Visitor, error) {
	at, err := v.visitors.At(ctx, sid, tenantID)
	if err != nil {
		return identity.Visitor{}, err
	}
	if at == nil || at.Session.RevokedAtMs != 0 {
		return identity.Visitor{}, identity.Refuse(connect.CodeUnauthenticated, refusal.AppSessionEnded, "this session is over")
	}
	ways := identity.ProjectOf(ctx).Ways
	at.Project, at.NowMs, at.Kind, at.Network = ways, v.now(), identity.ClaimPerson, network
	if tenantID != "" {
		if at.Rule, err = door.Default(ways, tenantID); err != nil {
			return identity.Visitor{}, fmt.Errorf("the rule of a company: %w", err)
		}
	}
	return at.Visitor, nil
}

// ownersPeople reads accounts from the tables, or fails with fault.
type ownersPeople struct {
	users *store.Users
	fault error
}

func (p *ownersPeople) Account(ctx context.Context, userID string) (*identity.User, error) {
	if p.fault != nil {
		return nil, p.fault
	}
	return p.users.Get(ctx, userID)
}

func (p *ownersPeople) Standing(ctx context.Context, userID string) (identity.Claims, error) {
	account, err := p.Account(ctx, userID)
	if err != nil || account == nil {
		return identity.Claims{}, err
	}
	return identity.Claims{Kind: identity.ClaimPerson, Role: account.Role}, nil
}

// ownersLooks shows every company as one that is live.
type ownersLooks struct{}

func (ownersLooks) Shown(_ context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
	shown := make(map[string]identity.ShownTenant, len(tenantIDs))
	for _, id := range tenantIDs {
		shown[id] = identity.ShownTenant{TenantID: id, Name: id, Live: true}
	}
	return shown, nil
}

type ownersTries struct{ Limiter }

func (ownersTries) Allow(string, time.Time) bool { return true }

// ownersTeller tells nobody. Who is told of what staff did is the test of whoever tells.
type ownersTeller struct{ identity.Teller }

func (ownersTeller) Tell(context.Context, string, identity.Told) error { return nil }
