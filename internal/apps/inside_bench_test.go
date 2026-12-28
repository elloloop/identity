package apps

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	// insideAt is the moment these tests begin at.
	insideAt = int64(1_800_000_000_000)
	// The others are in the milliseconds the clock counts in.
	insideMinute = int64(60_000)
	insideHour   = 60 * insideMinute
	insideDay    = 24 * insideHour
	// insideReplay is how long the projects of these tests answer a renewal token again.
	insideReplay = int64(10_000)
	// insideNetwork is where the calls of these tests come from.
	insideNetwork = "192.0.2.7"
	// insideEnds is where the apps of these tests are told that a session ended.
	insideEnds = "https://wiki.example.com/ended"
)

// errInside is what a part that a test breaks fails with.
var errInside = errors.New("the test broke this")

// insideBench is the service on the real tables and the real door. The clock and the parts of other areas are fakes,
// each no bigger than what this part asks of it.
type insideBench struct {
	*Service
	db       *store.DB
	clock    *atomic.Int64
	events   *insideEvents
	sessions *insideSessions
	looks    *insideLooks
	logs     *observer.ObservedLogs
}

// newInsideBench returns the service, and a context with a project of its own on which nobody is signed in.
func newInsideBench(t *testing.T, change ...func(*pgxpool.Config)) (*insideBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zapcore.DebugLevel)
	b := &insideBench{
		db: db, clock: &atomic.Int64{}, sessions: &insideSessions{},
		looks: &insideLooks{looks: store.NewTenantLooks(db)}, logs: logs,
	}
	b.clock.Store(insideAt)
	b.events = &insideEvents{lines: store.NewAuditEvents(db), now: b.clock.Load}
	b.Service = New(Deps{
		DB:       db,
		Clients:  store.NewOIDCClients(db),
		Apps:     store.NewApps(db),
		Lines:    store.NewAppLines(db),
		Openings: store.NewAppSessions(db),
		Requests: store.NewOIDCAuthorizations(db),
		Consents: store.NewOIDCConsents(db),
		Projects: insideProjects{},
		Rules:    insideRules{tenants: store.NewTenants(db)},
		Sessions: b.sessions,
		Events:   b.events,
		Visitors: insideVisitors{visitors: store.NewVisitors(db), now: b.clock.Load},
		People:   insidePeople{users: store.NewUsers(db)},
		Groups:   store.NewGroups(db),
		Holds:    store.NewSessions(db),
		Places:   store.NewMemberships(db),
		Looks:    b.looks,
		Log:      zap.New(core),
	})
	b.now = b.clock.Load
	return b, identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{
		Allowed:         []string{identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayAuthenticator},
		AddressInTokens: true,
		Times:           identity.Times{RecentSeconds: 900, RecoveryHoldDays: 7, ReplaySeconds: insideReplay / 1000},
	}})
}

// insideMost lets a pool have this many connections at once.
func insideMost(n int32) func(*pgxpool.Config) {
	return func(c *pgxpool.Config) { c.MaxConns = n }
}

// insideProjects knows no project but the one of the call.
type insideProjects struct{ identity.Projects }

func (insideProjects) With(context.Context, string) (context.Context, error) {
	return nil, identity.Refuse(connect.CodeNotFound, refusal.AppUnknown, "no such project")
}

// insideEvents writes the lines of the audit list to its table.
type insideEvents struct {
	identity.Events
	lines *store.AuditEvents
	now   func() int64
	fault error
}

func (e *insideEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.fault != nil {
		return e.fault
	}
	rows := slices.Clone(lines)
	for i := range rows {
		rows[i].ID, rows[i].ProjectID, rows[i].OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, e.now()
	}
	return e.lines.Insert(ctx, rows)
}

// insideSessions keeps which sessions were used and where, or answers with fault.
type insideSessions struct {
	identity.Sessions
	fault error
	mu    sync.Mutex
	used  []insideUse
}

// insideUse is one session that was used, and the company it was used at.
type insideUse struct{ SID, TenantID string }

func (s *insideSessions) Used(_ context.Context, sid, tenantID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fault != nil {
		return s.fault
	}
	s.used = append(s.used, insideUse{SID: sid, TenantID: tenantID})
	return nil
}

// insideRules holds the row of a company, as whoever changes its rule does too.
type insideRules struct {
	identity.Rules
	tenants *store.Tenants
}

func (r insideRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	_, err := r.tenants.Lock(ctx, tenantID)
	return identity.TenantRule{TenantID: tenantID}, err
}

// insideVisitors reads a session at a door from the tables, and fills in what no table holds.
type insideVisitors struct {
	visitors *store.Visitors
	now      func() int64
}

func (v insideVisitors) Visitor(ctx context.Context, sid, tenantID, network string) (identity.Visitor, error) {
	at, err := v.visitors.At(ctx, sid, tenantID)
	if err != nil {
		return identity.Visitor{}, err
	}
	if at == nil || at.Session.RevokedAtMs != 0 {
		return identity.Visitor{}, identity.Refuse(connect.CodeUnauthenticated, refusal.SessionOver, "this session is over")
	}
	ways := identity.ProjectOf(ctx).Ways
	at.Project, at.Network, at.NowMs, at.Kind = ways, network, v.now(), identity.ClaimPerson
	if tenantID != "" && at.Rule.Version == 0 {
		if at.Rule, err = door.Default(ways, tenantID); err != nil {
			return identity.Visitor{}, err
		}
	}
	for id, rule := range at.ControllerRules {
		if rule.Version != 0 {
			continue
		}
		if at.ControllerRules[id], err = door.Default(ways, id); err != nil {
			return identity.Visitor{}, err
		}
	}
	if err := door.Check(at.Visitor); err != nil {
		return identity.Visitor{}, err
	}
	if network == "" {
		return door.Anywhere(at.Visitor), nil
	}
	return at.Visitor, nil
}

// insidePeople reads accounts from the tables.
type insidePeople struct {
	People
	users *store.Users
}

func (p insidePeople) Standing(ctx context.Context, userID string) (identity.Claims, error) {
	account, err := p.users.Get(ctx, userID)
	if err != nil {
		return identity.Claims{}, err
	}
	if account == nil || !identity.IsActiveStatus(account.Status) {
		return identity.Claims{}, identity.Refuse(connect.CodeNotFound, refusal.AccountUnknown, "no such account")
	}
	return identity.Claims{Kind: identity.ClaimPerson, Role: account.Role}, nil
}

// insideLooks reads how companies are shown from their table, or fails with fault.
type insideLooks struct {
	looks *store.TenantLooks
	fault error
}

func (l *insideLooks) Shown(ctx context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
	if l.fault != nil {
		return nil, l.fault
	}
	rows, err := l.looks.Shown(ctx, identity.ProjectOf(ctx).ID, tenantIDs)
	if err != nil {
		return nil, err
	}
	shown := make(map[string]identity.ShownTenant, len(rows))
	for _, row := range rows {
		shown[row.TenantID] = row
	}
	return shown, nil
}

func (b *insideBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// later moves the clock on.
func (b *insideBench) later(ms int64) { b.clock.Add(ms) }

// insideHuman is somebody with an account, and the id of the address that is their own.
type insideHuman struct{ id, home string }

// person adds somebody whose own address is name@example.com.
func (b *insideBench) person(ctx context.Context, t *testing.T, name string) insideHuman {
	t.Helper()
	p := insideHuman{id: identity.NewID()}
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, identity_kind, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, $5)`, p.id, identity.ProjectOf(ctx).ID, name, identity.UserKindHuman, insideAt-1)
	p.home = b.address(ctx, t, p.id, name+"@example.com", true)
	return p
}

// address adds an address that was proved to an account, and returns its id.
func (b *insideBench) address(ctx context.Context, t *testing.T, userID, address string, isMain bool) string {
	t.Helper()
	id := identity.NewID()
	_, domain, _ := strings.Cut(address, "@")
	added, err := store.NewIdentifiers(b.db).Insert(ctx, identity.Identifier{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: identity.KindEmail, Value: address,
		Address: address, Domain: domain, Use: identity.ForSignIn, State: identity.IdentifierActive, IsMain: isMain,
		AddedAtMs: insideAt - 1, ProvedAtMs: insideAt - 1,
	})
	require.NoError(t, err)
	require.True(t, added)
	return id
}

// passkey adds a passkey to an account, and returns the id a proof made with it names.
func (b *insideBench) passkey(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	credentialID := "credential-" + identity.NewID()
	added, err := store.NewPasskeys(b.db).Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID,
		CredentialID: credentialID, PublicKey: "key", CreatedAtMs: insideAt - 1,
	})
	require.NoError(t, err)
	require.True(t, added)
	return credentialID
}

// company adds a company that proved a domain an hour ago, and returns its id.
func (b *insideBench) company(ctx context.Context, t *testing.T, name, domain string) string {
	t.Helper()
	project, tenantID, verified := identity.ProjectOf(ctx).ID, identity.NewID(), insideAt-insideHour
	b.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'claimed', $5, $5)`, tenantID, project, name, domain, verified)
	b.exec(ctx, t, `INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', $5, $5, $5)`, identity.NewID(), project, tenantID, domain, verified)
	return tenantID
}

// insidePlace is somebody's place in a company, and the id of the address they belong to it by.
type insidePlace struct{ id, address string }

// joins gives somebody a place in a company by a new address of theirs.
func (b *insideBench) joins(ctx context.Context, t *testing.T, p insideHuman, tenantID, role, address string) insidePlace {
	t.Helper()
	place := insidePlace{id: identity.NewID(), address: b.address(ctx, t, p.id, address, false)}
	added, err := b.memberships().Insert(ctx, identity.TenantMembership{
		ID: place.id, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: p.id, IdentifierID: place.address,
		Source: identity.ByAdding, Role: role, Status: identity.PlaceActive, Duties: []string{},
		CreatedAtMs: insideAt - 1, UpdatedAtMs: insideAt - 1,
	})
	require.NoError(t, err)
	require.True(t, added)
	return place
}

func (b *insideBench) memberships() *store.Memberships { return store.NewMemberships(b.db) }

// pauses pauses a place, as whoever takes back the address it hangs on does.
func (b *insideBench) pauses(ctx context.Context, place insidePlace) error {
	_, err := b.db.Exec(ctx, `UPDATE tenant_memberships SET status = 'paused', paused_reason = 'address_suspended'
		WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, place.id)
	return err
}

// becomes gives the holder of a place another role there.
func (b *insideBench) becomes(ctx context.Context, t *testing.T, place insidePlace, role string) {
	t.Helper()
	b.exec(ctx, t, `UPDATE tenant_memberships SET role = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, place.id, role)
}

// rule saves what a company asks of everybody in it.
func (b *insideBench) rule(ctx context.Context, t *testing.T, tenantID, members string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms)
		VALUES ($1, $2, $3::jsonb, $3::jsonb, 1, 'an owner', $4)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET members = EXCLUDED.members, guests = EXCLUDED.guests,
			version = tenant_rules.version + 1`, identity.ProjectOf(ctx).ID, tenantID, members, b.now())
}

// group adds a group of a company, or of the project where tenantID is empty, with these people in it.
func (b *insideBench) group(ctx context.Context, t *testing.T, tenantID, name string, people ...insideHuman) string {
	t.Helper()
	groups, id := store.NewGroups(b.db), identity.NewID()
	added, err := groups.Add(ctx, store.Group{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Name: name,
		CreatedAtMs: insideAt - 1, UpdatedAtMs: insideAt - 1,
	})
	require.NoError(t, err)
	require.True(t, added)
	for _, p := range people {
		added, err := groups.Put(ctx, id, p.id, insideAt-1)
		require.NoError(t, err)
		require.True(t, added)
	}
	return id
}

// leaves takes somebody out of a group they are in.
func (b *insideBench) leaves(ctx context.Context, t *testing.T, p insideHuman, groupID string) {
	t.Helper()
	left, err := store.NewGroups(b.db).Drop(ctx, groupID, p.id)
	require.NoError(t, err)
	require.True(t, left)
}

// session signs somebody in now, with a code to each of the addresses named, and returns the session's id.
func (b *insideBench) session(ctx context.Context, t *testing.T, p insideHuman, addresses ...string) string {
	t.Helper()
	sid := identity.NewID()
	require.NoError(t, store.NewSessions(b.db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: sid, UserID: p.id, CreatedAtMs: b.now(),
	}))
	for _, id := range addresses {
		b.proves(ctx, t, sid, identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: id})
	}
	return sid
}

// proves adds a proof that is made now to a session.
func (b *insideBench) proves(ctx context.Context, t *testing.T, sid string, proof identity.SessionProof) {
	t.Helper()
	proof.ProjectID, proof.SID, proof.AttemptID, proof.ProvedAtMs = identity.ProjectOf(ctx).ID, sid, identity.NewID(), b.now()
	require.NoError(t, store.NewSessionProofs(b.db).Insert(ctx, []identity.SessionProof{proof}))
}

// signsOut ends a session, and nothing that hangs on it.
func (b *insideBench) signsOut(ctx context.Context, t *testing.T, sid string) {
	t.Helper()
	ended, err := store.NewSessions(b.db).End(ctx, []string{sid}, "signed_out", b.now())
	require.NoError(t, err)
	require.Len(t, ended, 1)
}

// app adds an app of a company, or of the project where tenantID is empty. Everybody may open it as Viewer, for an hour,
// and it is told when somebody is put out. Each change makes it another one.
func (b *insideBench) app(ctx context.Context, t *testing.T, tenantID string, change ...func(*Registered)) Registered {
	t.Helper()
	project, id := identity.ProjectOf(ctx).ID, clientPrefix+strings.ToLower(rand.Text())
	app := Registered{
		Client: store.OIDCClient{
			ProjectID: project, ID: id, Name: "Wiki", Type: store.ClientPublic,
			RedirectURIs: []string{"https://wiki.example.com/back"}, PostLogoutRedirectURIs: []string{},
			Scopes: []string{ScopeOpenID}, RequirePKCE: true, AccessTokenSeconds: 300, IDTokenSeconds: 300,
			Revision: 1, CreatedAtMs: insideAt - 1, UpdatedAtMs: insideAt - 1,
		},
		App: identity.App{
			ProjectID: project, ClientID: id, TenantID: tenantID, Kind: KindOIDC, SignOutURL: insideEnds,
			SessionSeconds: 3600, SAML: json.RawMessage(`{}`), UpdatedBy: "an admin", UpdatedAtMs: insideAt - 1,
		},
		Lines: []identity.AppAccess{{WhoKind: WhoEveryone, AppRole: "Viewer"}},
	}
	for _, c := range change {
		c(&app)
	}
	require.NoError(t, b.d.Clients.Insert(ctx, app.Client))
	b.saves(ctx, t, app)
	return app
}

// saves writes an app and its lines as they are given.
func (b *insideBench) saves(ctx context.Context, t *testing.T, app Registered) {
	t.Helper()
	written, err := b.d.Apps.Put(ctx, app.App)
	require.NoError(t, err)
	require.True(t, written)
	require.NoError(t, b.d.Lines.Replace(ctx, app.Client.ID, app.Lines))
}

// insideFor gives an app these lines and no other.
func insideFor(lines ...identity.AppAccess) func(*Registered) {
	return func(app *Registered) { app.Lines = lines }
}

// insideUntold makes an app one that is told nothing, so that it renews.
func insideUntold(app *Registered) { app.App.SignOutURL = "" }

// insideLasts gives an app another time that one opening of it lasts.
func insideLasts(seconds int32) func(*Registered) {
	return func(app *Registered) { app.App.SessionSeconds = seconds }
}

// calls returns the context of a call that somebody makes from a session of theirs.
func (b *insideBench) calls(ctx context.Context, p insideHuman, sid string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: p.id, SID: sid, Network: insideNetwork, Claims: identity.Claims{Kind: identity.ClaimPerson},
	})
}

// shown is what somebody is told of an app before they open it.
func (b *insideBench) shown(ctx context.Context, t *testing.T, app Registered, p insideHuman, sid string) identity.Opening {
	t.Helper()
	stands, err := b.registered(ctx, app.Client.ID)
	require.NoError(t, err)
	require.NotNil(t, stands)
	who, err := b.visitor(ctx, stands.App, p.id, sid, insideNetwork)
	require.NoError(t, err)
	return b.Open(stands.App, stands.Lines, who.Token, who.Visitor, who.Groups)
}

// opens has somebody open an app from a session of theirs, which must let them.
func (b *insideBench) opens(ctx context.Context, t *testing.T, app Registered, p insideHuman, sid string) identity.AppSession {
	t.Helper()
	o := b.shown(ctx, t, app, p, sid)
	require.True(t, o.MayOpen, "the door says %q and asks for %v", o.Door, o.Missing)
	session, err := b.Begin(b.calls(ctx, p, sid), app.App, app.Client.Revision, o, p.id, sid)
	require.NoError(t, err)
	return session
}

// puts writes an app session that began now and lasts an hour, unless it says otherwise, without asking any door.
func (b *insideBench) puts(ctx context.Context, t *testing.T, session identity.AppSession, tell *store.AppTelling) identity.AppSession {
	t.Helper()
	session.ID, session.ProjectID = identity.NewID(), identity.ProjectOf(ctx).ID
	if session.BeganAtMs == 0 {
		session.BeganAtMs = b.now()
	}
	if session.ExpiresAtMs == 0 {
		session.ExpiresAtMs = b.now() + insideHour
	}
	require.NoError(t, b.d.Openings.Insert(ctx, store.AppSessionRow{AppSession: session, Tell: tell}))
	return session
}

// putsMany writes n live app sessions of one app, each of another person and session, which end at a time.
func (b *insideBench) putsMany(ctx context.Context, t *testing.T, clientID string, n int, endsAtMs int64) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO app_sessions (id, project_id, client_id, user_id, sid, began_at_ms, expires_at_ms)
		SELECT md5($1::text || '|' || $2::text || '|' || n), $1, $2, 'person-' || n, 'session-' || n, $4::bigint, $5::bigint
		FROM generate_series(1, $3::integer) AS n`, identity.ProjectOf(ctx).ID, clientID, n, insideAt, endsAtMs)
}

// asked writes the request that an app session came from, with an access token of this digest, and returns its id. It is
// kept for a day.
func (b *insideBench) asked(ctx context.Context, t *testing.T, session identity.AppSession, accessHash string) string {
	t.Helper()
	row := store.OIDCRequest{
		ProjectID: session.ProjectID, ID: identity.NewID(), ClientID: session.ClientID, ClientRevision: 1,
		RedirectURI: "https://wiki.example.com/back", Scopes: []string{ScopeOpenID}, MaxAgeSec: -1,
		CreatedAtMs: b.now(), ExpiresAtMs: b.now() + insideMinute, Status: store.RequestApproved, UserID: session.UserID,
		SessionID: session.SID, AMR: []string{}, DecidedAtMs: b.now(), AccessTokenHash: accessHash,
		AccessExpiresAtMs: b.now() + insideMinute, RetainUntilMs: b.now() + insideDay, Revision: 2, AppSessionID: session.ID,
	}
	written, err := b.d.Requests.InsertWithin(ctx, row, store.RequestLimits{PerClient: 100, PerRequester: 100})
	require.NoError(t, err)
	require.True(t, written)
	return row.ID
}

// insideTell is how the apps of these tests are told.
func insideTell() *store.AppTelling { return &store.AppTelling{Kind: KindOIDC, URL: insideEnds} }

// kept is an app session as it is kept now. It has to be there.
func (b *insideBench) kept(ctx context.Context, t *testing.T, session identity.AppSession) store.AppSessionRow {
	t.Helper()
	row, err := b.d.Openings.Get(ctx, session.ID, session.ClientID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// endedWhy is why an app session ended, and empty for a live one.
func (b *insideBench) endedWhy(ctx context.Context, t *testing.T, session identity.AppSession) string {
	t.Helper()
	row := b.kept(ctx, t, session)
	require.Equal(t, row.EndedWhy != "", row.EndedAtMs != 0, "one that ended has a reason, and no other has")
	return row.EndedWhy
}

// live says how many app sessions of an app are live.
func (b *insideBench) live(ctx context.Context, t *testing.T, app Registered) int {
	t.Helper()
	live, err := b.d.Openings.Live(ctx, store.AppSessionsOf{ClientID: app.Client.ID}, b.now())
	require.NoError(t, err)
	return len(live)
}

// woken says whether the loop that tells apps was woken since this was last asked.
func (b *insideBench) woken() bool {
	select {
	case <-b.Due():
		return true
	default:
		return false
	}
}

// lines are the lines of one type in the audit list, the newest first.
func (b *insideBench) lines(ctx context.Context, t *testing.T, eventType string) []identity.AuditEvent {
	t.Helper()
	lines, err := store.NewAuditEvents(b.db).Page(ctx, store.ProjectAuditFilter{Type: eventType, Limit: 100})
	require.NoError(t, err)
	return lines
}

// logged is how often the log says something.
func (b *insideBench) logged(message string) int { return b.logs.FilterMessage(message).Len() }

// refusedAs says how many lines there are of refusals for a reason.
func (b *insideBench) refusedAs(reason refusal.Reason) int {
	return b.logs.FilterMessage(refusal.MsgRPC).FilterField(zap.String("reason", string(reason))).Len()
}

// insideSays reads the details of a line in the audit list.
func insideSays(t *testing.T, line identity.AuditEvent) map[string]string {
	t.Helper()
	var details map[string]string
	require.NoError(t, json.Unmarshal(line.Details, &details))
	return details
}

// insideRefused wants a refusal with a code and a reason, and returns it.
func insideRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code, refused.Say)
	assert.Equal(t, reason, refused.Reason, refused.Say)
	return *refused
}

// insideAtOnce runs these at the same moment and waits for all of them.
func insideAtOnce(do ...func()) {
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	for _, fn := range do {
		ready.Add(1)
		done.Go(func() {
			ready.Done()
			<-start
			fn()
		})
	}
	ready.Wait()
	close(start)
	done.Wait()
}

// Renew takes an app's renewal token and gives the next one. An app session that ended or ran out gets nothing.
//
// Two tabs of an app may renew with the same token at the same moment, and an answer may be lost. So one that was traded
// no longer ago than the project's Times.ReplaySeconds is answered again, with a token of its own, and both go on. One
// that was traded before that ends the session, as a copy of it is in somebody else's hands.
//
// It must not run inside a caller's transaction: a stolen token is refused with an error, and the end of its session
// stays.
func (s *Service) Renew(ctx context.Context, clientID, token string) (identity.AppSession, string, error) {
	return s.renewWith(ctx, clientID, token, nil, 0)
}
