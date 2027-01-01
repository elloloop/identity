package session

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	// enteringAt is the moment these tests begin at.
	enteringAt = int64(1_800_000_000_000)
	// enteringMinute and enteringHour are in the milliseconds the clock counts in.
	enteringMinute = int64(60_000)
	enteringHour   = 60 * enteringMinute
	// enteringReplay is for how long a refresh token that was used is still answered.
	enteringReplay = 90_000
	// enteringNetwork is where the calls of these tests come from.
	enteringNetwork = "192.0.2.7"
)

// errEntering is what a part that a test breaks fails with.
var errEntering = errors.New("the test broke this")

// enteringBench is the service over a real database. The clock, the other areas and the outside are fakes.
type enteringBench struct {
	*Service
	db     *store.DB
	clock  *atomic.Int64
	set    Settings
	gate   enteringGate
	access *enteringAccess
	events *enteringEvents
	people *enteringPeople
	signer *enteringSigner
	apps   *enteringApps
	cache  *enteringCache
	logs   *observer.ObservedLogs
}

// newEnteringBench returns the service, and a context with a project of its own on which nobody is signed in.
func newEnteringBench(t *testing.T, change ...func(*pgxpool.Config)) (*enteringBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zapcore.DebugLevel)
	b := &enteringBench{db: db, clock: &atomic.Int64{}, logs: logs}
	b.clock.Store(enteringAt)
	b.set = Settings{
		OwnTokenSeconds: 900, RenewSeconds: 30 * 24 * 3600, QRSeconds: 75, TenantTokens: true,
		Issuer: "https://auth.example.com", Audience: "app", DefaultTenantID: "none",
	}
	b.events = &enteringEvents{lines: store.NewAuditEvents(db), now: b.clock.Load}
	b.people = &enteringPeople{users: store.NewUsers(db), passwords: map[string]string{}}
	b.access, b.signer, b.apps, b.cache = &enteringAccess{}, &enteringSigner{}, &enteringApps{}, &enteringCache{}
	b.Service = New(Deps{
		DB:         db,
		Sessions:   store.NewSessions(db),
		Renewals:   store.NewRefreshTokens(db),
		Proofs:     store.NewSessionProofs(db),
		Visits:     store.NewTenantVisits(db),
		Handoffs:   store.NewQRLogins(db),
		Visitors:   store.NewVisitors(db),
		Places:     store.NewMemberships(db),
		Rules:      store.NewTenantRules(db),
		Looks:      words.New(words.Deps{Looks: store.NewTenantLooks(db)}),
		NonHumans:  store.NewNonHumanSessions(db),
		Events:     b.events,
		Apps:       b.apps,
		People:     b.people,
		Access:     b.access,
		PublicMail: enteringPublicMail{},
		Signer:     b.signer,
		Cache:      b.cache,
		Gates:      []Gate{enteringGate(func(n identity.NewSession) error { return b.gate.ask(n) })},
		Settings:   func(context.Context) (Settings, error) { return b.set, nil },
		StandsOver: enteringStandsOver,
		Now:        b.clock.Load,
		Log:        zap.New(core),
	})
	return b, enteringProject(ctx)
}

// enteringProject gives the project of ctx the ways these tests sign in with.
func enteringProject(ctx context.Context) context.Context {
	return identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{
		Allowed: []string{identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayAuthenticator},
		Times: identity.Times{
			RecentSeconds: 900, TenantTokenSeconds: 300, TenantAccountTokenSeconds: 60, RecoveryHoldDays: 7, BreakGlassSeconds: 600,
			ReplaySeconds: enteringReplay / 1000,
		},
	}})
}

// enteringEvents writes the lines of the audit list to its table, and keeps the events that were committed.
type enteringEvents struct {
	identity.Events
	lines *store.AuditEvents
	now   func() int64
	fault error
	mu    sync.Mutex
	sent  []identity.Event
}

func (e *enteringEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.fault != nil {
		return e.fault
	}
	rows := slices.Clone(lines)
	for i := range rows {
		rows[i].ID, rows[i].ProjectID, rows[i].OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, e.now()
		if rows[i].Actor == "" {
			rows[i].Actor = identity.CallerOf(ctx).By()
		}
		if rows[i].Details == nil {
			rows[i].Details = json.RawMessage(`{}`)
		}
	}
	return e.lines.Insert(ctx, rows)
}

func (e *enteringEvents) Write(ctx context.Context, events ...identity.Event) error {
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.sent = append(e.sent, events...)
	})
	return nil
}

func (e *enteringEvents) written() []identity.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.sent)
}

// enteringPeople reads the real accounts. Only the accounts in passwords have one.
type enteringPeople struct {
	People
	users     *store.Users
	passwords map[string]string
	fault     error
}

func (p *enteringPeople) User(ctx context.Context, userID string) (*identity.User, error) {
	if p.fault != nil {
		return nil, p.fault
	}
	return p.users.Get(ctx, userID)
}

func (p *enteringPeople) Seen(ctx context.Context, userID string, signIn bool, atMs int64) error {
	return p.users.Seen(ctx, userID, signIn, atMs)
}

func (p *enteringPeople) CheckPassword(_ context.Context, userID, password string) (bool, error) {
	kept, has := p.passwords[userID]
	if has && password != kept {
		return true, identity.Refuse(connect.CodePermissionDenied, refusal.PasswordWrong, "the password is wrong")
	}
	return has, nil
}

// enteringSigner signs with words. before is called first, for what happens while the key is waited for.
type enteringSigner struct {
	before func()
	fault  error
	mu     sync.Mutex
	signed []jwt.Claims
}

func (s *enteringSigner) SignAccessToken(_ context.Context, claims jwt.Claims, _ time.Duration) (string, error) {
	if s.before != nil {
		s.before()
	}
	if s.fault != nil {
		return "", s.fault
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signed = append(s.signed, claims)
	return "access token of " + claims.SID, nil
}

// once has do happen while the next token is signed, and no later one.
func (s *enteringSigner) once(do func()) {
	s.before = func() {
		s.before = nil
		do()
	}
}

// last are the claims of the newest token.
func (s *enteringSigner) last(t *testing.T) jwt.Claims {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.NotEmpty(t, s.signed)
	return s.signed[len(s.signed)-1]
}

func (s *enteringSigner) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.signed)
}

// enteringApps keeps what the apps part was told, once that is committed.
type enteringApps struct {
	identity.Apps
	fault error
	mu    sync.Mutex
	ended []enteringTold
	again []enteringTold
}

// enteringTold is one thing the apps part was told: whose app sessions, and why.
type enteringTold struct {
	Which identity.Which
	Why   string
}

func (a *enteringApps) End(ctx context.Context, which identity.Which, why string) (int, error) {
	return a.told(ctx, &a.ended, enteringTold{Which: which, Why: why})
}

func (a *enteringApps) Recheck(ctx context.Context, projectID, userID, why string) (int, error) {
	return a.told(ctx, &a.again, enteringTold{Which: identity.Which{ProjectID: projectID, UserID: userID}, Why: why})
}

func (a *enteringApps) told(ctx context.Context, list *[]enteringTold, one enteringTold) (int, error) {
	if a.fault != nil {
		return 0, a.fault
	}
	store.After(ctx, func(context.Context) {
		a.mu.Lock()
		defer a.mu.Unlock()
		*list = append(*list, one)
	})
	return 1, nil
}

func (a *enteringApps) endings() []enteringTold {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.ended)
}

func (a *enteringApps) rechecks() []enteringTold {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.again)
}

// enteringCache keeps which sessions it was told to read again.
type enteringCache struct {
	mu   sync.Mutex
	sids []string
}

func (c *enteringCache) Invalidate(sid string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sids = append(c.sids, sid)
}

func (c *enteringCache) invalidated() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.sids)
}

// enteringAccess is who may be in the project: everybody whose name is at no blocked domain, and somebody without a name
// unless onlyNamed.
type enteringAccess struct {
	blocked   []string
	onlyNamed bool
	fault     error
	mu        sync.Mutex
	names     []identity.Name
}

func (a *enteringAccess) SignIn(_ context.Context, n identity.Name) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.names = append(a.names, n)
	if a.fault != nil {
		return a.fault
	}
	if slices.Contains(a.blocked, n.Domain) || a.onlyNamed && n == (identity.Name{}) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProjectAccessDenied, "you cannot use this product with this name")
	}
	return nil
}

// asked are the values of the names it was asked about since the last time, in their order.
func (a *enteringAccess) asked() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	values := make([]string, len(a.names))
	for i, n := range a.names {
		values[i] = n.Value
	}
	a.names = nil
	return values
}

type enteringPublicMail struct{}

func (enteringPublicMail) IsPublicEmailDomain(string) bool { return false }

// enteringGate is what the project asks of an account. Nil asks nothing.
type enteringGate func(n identity.NewSession) error

func (g enteringGate) Enter(_ context.Context, _ *identity.User, n identity.NewSession) error {
	return g.ask(n)
}

func (g enteringGate) ask(n identity.NewSession) error {
	if g == nil {
		return nil
	}
	return g(n)
}

// enteringStandsOver lets an owner act on everybody, and an admin on whoever is no owner and has no duty the admin
// lacks. An admin with no duties named has all of them.
func enteringStandsOver(role string, duties []string, otherRole string, otherDuties []string) bool {
	switch {
	case role == identity.RoleOwner:
		return true
	case role != identity.RoleAdmin || otherRole == identity.RoleOwner:
		return false
	case otherRole != identity.RoleAdmin || len(duties) == 0:
		return true
	default:
		lacks := func(duty string) bool { return !slices.Contains(duties, duty) }
		return len(otherDuties) > 0 && !slices.ContainsFunc(otherDuties, lacks)
	}
}

func (b *enteringBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// later moves the clock on.
func (b *enteringBench) later(ms int64) { b.clock.Add(ms) }

// person adds somebody whose own address is name@example.com, and returns both ids.
func (b *enteringBench) person(ctx context.Context, t *testing.T, name string) (userID, addressID string) {
	t.Helper()
	userID = identity.NewID()
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $4)`, userID, identity.ProjectOf(ctx).ID, name, enteringAt-1)
	addressID = b.address(ctx, t, userID, name+"@example.com", identity.ForSignIn)
	b.exec(ctx, t, `UPDATE identifiers SET is_main = true WHERE id = $1`, addressID)
	return userID, addressID
}

// address adds an address that was proved to an account, and returns its id.
func (b *enteringBench) address(ctx context.Context, t *testing.T, userID, address, use string) string {
	t.Helper()
	id := identity.NewID()
	_, domain, _ := strings.Cut(address, "@")
	b.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, added_at_ms, proved_at_ms, hold_started_at_ms)
		VALUES ($1, $2, $3, 'email', $4, $4, $5, $6, 'active', $7, $7, CASE WHEN $6 = 'recovery' THEN $7::bigint ELSE 0 END)`,
		id, identity.ProjectOf(ctx).ID, userID, address, domain, use, enteringAt-1)
	return id
}

// passkey adds a passkey to an account, and returns the id a proof made with it names.
func (b *enteringBench) passkey(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	credentialID := "credential-" + identity.NewID()
	added, err := store.NewPasskeys(b.db).Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID,
		CredentialID: credentialID, PublicKey: "key", CreatedAtMs: enteringAt - 1,
	})
	require.NoError(t, err)
	require.True(t, added)
	return credentialID
}

// company adds a company that proved a domain an hour ago, and returns its id.
func (b *enteringBench) company(ctx context.Context, t *testing.T, name, domain string) string {
	t.Helper()
	project, tenantID, verified := identity.ProjectOf(ctx).ID, identity.NewID(), enteringAt-enteringHour
	b.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'claimed', $5, $5)`, tenantID, project, name, domain, verified)
	b.exec(ctx, t, `INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', $5, $5, $5)`, identity.NewID(), project, tenantID, domain, verified)
	return tenantID
}

// place gives somebody an active place in a company, which they belong to by an address, and returns its id.
func (b *enteringBench) place(ctx context.Context, t *testing.T, tenantID, userID, identifierID, role string, duties ...string) string {
	t.Helper()
	id := identity.NewID()
	b.exec(ctx, t, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, duties, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'domain', $6, 'active', $7, $8, $8)`,
		id, identity.ProjectOf(ctx).ID, tenantID, userID, identifierID, role, append([]string{}, duties...), enteringAt-1)
	return id
}

// rule saves what a company asks of its members, and who may come in past it.
func (b *enteringBench) rule(ctx context.Context, t *testing.T, tenantID, members string, pastRule ...string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, break_glass_user_ids, version, updated_by, updated_at_ms)
		VALUES ($1, $2, $3::jsonb, $3::jsonb, $4, 1, 'an owner', $5)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET members = EXCLUDED.members, guests = EXCLUDED.guests,
			break_glass_user_ids = EXCLUDED.break_glass_user_ids, version = tenant_rules.version + 1`,
		identity.ProjectOf(ctx).ID, tenantID, members, append([]string{}, pastRule...), b.now())
}

// enteringHuman is somebody with an address of their own and one at Acme, where they have a place.
type enteringHuman struct {
	id, own, work string
	acme, place   string
}

// alice adds Alice, a member of Acme by alice@acme.example.
func (b *enteringBench) alice(ctx context.Context, t *testing.T) enteringHuman {
	t.Helper()
	return b.member(ctx, t, "alice", b.company(ctx, t, "Acme", "acme.example"), identity.RoleMember)
}

// member adds somebody to Acme.
func (b *enteringBench) member(ctx context.Context, t *testing.T, name, acme, role string, duties ...string) enteringHuman {
	t.Helper()
	p := enteringHuman{acme: acme}
	p.id, p.own = b.person(ctx, t, name)
	p.work = b.address(ctx, t, p.id, name+"@acme.example", identity.ForSignIn)
	p.place = b.place(ctx, t, acme, p.id, p.work, role, duties...)
	return p
}

// beta adds a second company, and gives somebody a place in it by an address there.
func (b *enteringBench) beta(ctx context.Context, t *testing.T, userID, name string) (tenantID, identifierID string) {
	t.Helper()
	tenantID = b.company(ctx, t, "Beta", "beta.example")
	identifierID = b.address(ctx, t, userID, name+"@beta.example", identity.ForSignIn)
	b.place(ctx, t, tenantID, userID, identifierID, identity.RoleMember)
	return tenantID, identifierID
}

// enteringSession is a session as its app holds it.
type enteringSession struct{ userID, sid, token string }

// session signs somebody in now with a code to each of the addresses named, and gives the app a refresh token.
func (b *enteringBench) session(ctx context.Context, t *testing.T, userID string, identifierIDs ...string) enteringSession {
	t.Helper()
	s := enteringSession{userID: userID, sid: identity.NewID()}
	require.NoError(t, b.d.Sessions.Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: s.sid, UserID: userID, CreatedAtMs: b.now(),
	}))
	for _, id := range identifierIDs {
		b.proves(ctx, t, s.sid, identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: id})
	}
	s.token = b.token(ctx, t, store.RefreshTokenRow{UserID: userID, SID: s.sid, SessionStartedAtMs: b.now(), IssuedFor: new(string)})
	return s
}

// proves adds a proof that was made now to a session.
func (b *enteringBench) proves(ctx context.Context, t *testing.T, sid string, proof identity.SessionProof) {
	t.Helper()
	proof.ProjectID, proof.SID, proof.AttemptID, proof.ProvedAtMs = identity.ProjectOf(ctx).ID, sid, identity.NewID(), b.now()
	require.NoError(t, b.d.Proofs.Insert(ctx, []identity.SessionProof{proof}))
}

// token writes a refresh token that was given out now and returns it. What the row says already stays.
func (b *enteringBench) token(ctx context.Context, t *testing.T, row store.RefreshTokenRow) string {
	t.Helper()
	token := "refresh token " + identity.NewID()
	row.ID, row.ProjectID, row.TokenHash = identity.NewID(), identity.ProjectOf(ctx).ID, digestOf(token)
	if row.CreatedAtMs == 0 {
		row.CreatedAtMs = b.now()
	}
	row.LastUsedAtMs = row.CreatedAtMs
	if row.ExpiresAtMs == 0 {
		row.ExpiresAtMs = b.now() + b.set.RenewSeconds*1000
	}
	require.NoError(t, b.d.Renewals.Insert(ctx, row))
	return token
}

// calls returns the context of a call of a session.
func (b *enteringBench) calls(ctx context.Context, s enteringSession) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: s.userID, SID: s.sid, Network: enteringNetwork, UserAgent: "phone",
		Claims: identity.Claims{Kind: identity.ClaimPerson, Opens: identity.OpensAccount},
	})
}

// from returns the context of a call with no access token, from the network of these tests.
func (b *enteringBench) from(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Network: enteringNetwork, UserAgent: "phone"})
}

// enters has a session come into a company, which must let it.
func (b *enteringBench) enters(ctx context.Context, t *testing.T, s enteringSession, tenantID string) {
	t.Helper()
	_, err := b.Enter(b.calls(ctx, s), s.sid, tenantID)
	require.NoError(t, err)
}

// visit is what is kept of a session in a company, or nil.
func (b *enteringBench) visit(ctx context.Context, t *testing.T, sid, tenantID string) *identity.TenantVisit {
	t.Helper()
	visit, err := storetest.Visit(ctx, b.db, sid, tenantID)
	require.NoError(t, err)
	return visit
}

// inside says whether a session's visit to a company is one nobody ended.
func (b *enteringBench) inside(ctx context.Context, t *testing.T, sid, tenantID string) bool {
	t.Helper()
	visit := b.visit(ctx, t, sid, tenantID)
	return visit != nil && (visit.EnteredAtMs > 0 || visit.GlassBrokenAtMs > 0)
}

// row is a session as it is kept.
func (b *enteringBench) row(ctx context.Context, t *testing.T, sid string) store.SessionRow {
	t.Helper()
	row, err := b.d.Sessions.Get(ctx, sid)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// endedWhy is why a session ended, and empty for a live one.
func (b *enteringBench) endedWhy(ctx context.Context, t *testing.T, sid string) string {
	t.Helper()
	row := b.row(ctx, t, sid)
	require.Equal(t, row.EndedWhy != "", row.RevokedAtMs != 0, "a session that ended has a reason, and no other has")
	return row.EndedWhy
}

// lines are the lines of one type on the audit list about an account.
func (b *enteringBench) lines(ctx context.Context, t *testing.T, eventType, userID string) []identity.AuditEvent {
	t.Helper()
	lines, err := store.NewAuditEvents(b.db).Page(ctx, store.ProjectAuditFilter{Type: eventType, TargetID: userID, Limit: 100})
	require.NoError(t, err)
	return lines
}

// enteringSays are the values that the details of some lines have under a name.
func enteringSays(t *testing.T, name string, lines []identity.AuditEvent) []string {
	t.Helper()
	values := make([]string, 0, len(lines))
	for _, line := range lines {
		var details map[string]any
		require.NoError(t, json.Unmarshal(line.Details, &details))
		value, _ := details[name].(string)
		values = append(values, value)
	}
	return values
}

// enteringRefusedFor checks that a call was refused, with a code and a reason.
func enteringRefusedFor(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var why *identity.Refusal
	require.ErrorAs(t, err, &why)
	require.Equal(t, reason, why.Reason)
	require.Equal(t, code, why.Code)
}

// enteringAbout is whom a refusal says that it is about.
func enteringAbout(t *testing.T, err error) identity.Whom {
	t.Helper()
	var why *identity.Refusal
	require.ErrorAs(t, err, &why)
	return why.Whom
}

// enteringAtOnce runs these at the same moment and waits for all of them.
func enteringAtOnce(all ...func()) {
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	for _, fn := range all {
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

// enteringMost lets a pool have this many connections at once.
func enteringMost(n int32) func(*pgxpool.Config) {
	return func(c *pgxpool.Config) { c.MaxConns = n }
}

// enteringRound names one of many rounds of a test.
func enteringRound(n int) string { return "round " + strconv.Itoa(n) }
