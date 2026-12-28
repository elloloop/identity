package nonhuman

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	makingNow    = int64(1_800_000_000_000)
	makingHour   = int64(60 * 60 * 1000)
	makingIssuer = "https://id.example.com"
	// makingFrom is the address every call comes from, unless a test says another.
	makingFrom = "192.0.2.1"
)

// makingBench is the service on the real tables and with the real writer of events. The parts that hold places, rules
// and sessions stand beside it, each no bigger than what an identity asks of it.
type makingBench struct {
	*Service
	db       *store.DB
	places   *store.Memberships
	sessions *store.Sessions
	members  *makingMembers
	events   *makingEvents
	ending   *makingEnding
	tokens   *makingTokens
}

func newMakingBench(t *testing.T) *makingBench {
	t.Helper()
	db, _ := storetest.New(t)
	meters, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	b := &makingBench{db: db, places: store.NewMemberships(db), sessions: store.NewSessions(db)}
	b.members = &makingMembers{db: db, places: b.places, left: map[string][]makingLeft{}}
	b.ending = &makingEnding{db: db, ended: map[string]string{}}
	b.tokens = &makingTokens{sessions: b.sessions, claims: map[string]identity.Claims{}}
	b.events = &makingEvents{Events: event.New(event.Deps{
		DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
		Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Teller: makingTeller{}, Meters: meters, Log: zap.NewNop(),
	})}
	b.Service = New(Deps{
		DB: db, Accounts: store.NewNonHumanAccounts(db), Keys: store.NewNonHumanKeys(db), Sessions: store.NewNonHumanSessions(db),
		Assertions: store.NewNonHumanAssertions(db), Receipts: store.NewNonHumanReceipts(db), Doors: store.NewNonHumanDoors(db),
		Events: b.events, Teller: makingTeller{}, Rules: makingRules{}, Members: b.members, Ending: b.ending,
		Guardians: makingGuardians{ties: store.NewGuardians(db)}, Places: makingPlaces{db: db}, Policies: makingPolicies{},
		Limiter: makingLimiter{}, Tokens: b.tokens, Issuer: makingIssuer,
	})
	b.now = func() int64 { return makingNow }
	return b
}

// fresh is a project that has nobody yet, with the policy of makingPolicy changed by change.
func (b *makingBench) fresh(t *testing.T, change ...func(*Policy)) context.Context {
	t.Helper()
	return makingPolicy(storetest.Project(t, b.db), change...)
}

type makingPolicyKey struct{}

// makingPolicy is ctx with the policy of its project changed. One that has none yet lets everybody make identities and
// its console do everything with them.
func makingPolicy(ctx context.Context, change ...func(*Policy)) context.Context {
	p, there := ctx.Value(makingPolicyKey{}).(Policy)
	if !there {
		p = Policy{
			On: true, WhoMayCreate: createMembers, MaxPerOwner: 20, KeyLongestMs: 365 * 24 * makingHour, RotationOverlapMs: makingHour,
			SelfRotation: true, EnrolWithinMs: makingHour, ConsoleEnrolWithinMs: makingHour, TokenLastsSeconds: 300, AdminRoles: true,
		}
		for _, action := range []Action{
			ActionCreate, ActionUpdate, ActionDeactivate, ActionReactivate, ActionDelete, ActionTransfer, ActionAddKey,
			ActionRevokeKey, ActionRevokeSessions, ActionSetRole, ActionSetNetworks, ActionSuspendAll,
		} {
			p.OwnerActions = append(p.OwnerActions, string(action))
		}
	}
	for _, by := range change {
		by(&p)
	}
	return context.WithValue(ctx, makingPolicyKey{}, p)
}

// The changes of a policy the tests make.
func makingOff(p *Policy)            { p.On = false }
func makingByAdmins(p *Policy)       { p.WhoMayCreate = createAdmins }
func makingNoAdminRole(p *Policy)    { p.AdminRoles = false }
func makingOnlyReading(p *Policy)    { p.OwnerActions = nil }
func makingMost(n int) func(*Policy) { return func(p *Policy) { p.MaxPerOwner = n } }

// makingGuardians says that every account that has a guardian is in their care, whatever its age.
type makingGuardians struct {
	identity.Guardians
	ties *store.Guardians
}

func (g makingGuardians) Managed(ctx context.Context, userID string) (bool, error) {
	tied, err := g.ties.Among(ctx, userID)
	return len(tied) > 0, err
}

type makingPolicies struct{}

func (makingPolicies) NonHuman(ctx context.Context) (Policy, error) {
	p, there := ctx.Value(makingPolicyKey{}).(Policy)
	if !there {
		return Policy{}, errors.New("the test gave this project no policy")
	}
	return p, nil
}

// makingCaller is ctx for a call of a member of the project, changed by change.
func makingCaller(ctx context.Context, userID string, change ...func(*identity.Caller)) context.Context {
	c := identity.Caller{
		UserID: userID, SID: "session-of-" + userID, ProjectID: identity.ProjectOf(ctx).ID, Network: makingFrom,
		Claims: identity.Claims{Role: identity.RoleMember, Kind: identity.ClaimPerson},
	}
	for _, by := range change {
		by(&c)
	}
	return identity.WithCaller(ctx, c)
}

func makingAdmin(c *identity.Caller) { c.Claims.Role = identity.RoleAdmin }

// makingInside has a caller stand in a company as one of its owners.
func makingInside(tenantID string) func(*identity.Caller) {
	return func(c *identity.Caller) { c.Claims.Tenant, c.Claims.TenantRole = tenantID, identity.RoleOwner }
}

// makingConsole is ctx for a call of the project's console: its people have their accounts in another project.
func makingConsole(ctx context.Context, userID string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: "console", ProjectID: "the project of the console", Network: makingFrom,
	})
}

// makingOperator is ctx for a call of one of the server's operators, or with the server's own secret for no id.
func makingOperator(ctx context.Context, userID string) context.Context {
	c := identity.Caller{UserID: userID, Operator: true, Network: makingFrom}
	if userID == "" {
		c.Credential = "server"
	}
	return identity.WithCaller(ctx, c)
}

func (b *makingBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	tag, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected(), "a test changes one row at a time")
}

// person adds an active member of the project, and returns the id.
func (b *makingBench) person(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	id := projectID + "-" + name
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, identity_kind, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, $5)`, id, projectID, name, identity.UserKindHuman, makingNow-makingHour)
	return id
}

// becomes changes the row of an account, such as "status = 'deactivated'".
func (b *makingBench) becomes(ctx context.Context, t *testing.T, id, what string) {
	t.Helper()
	b.exec(ctx, t, `UPDATE users SET `+what+` WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id)
}

// company adds a company, and returns the id.
func (b *makingBench) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	id := projectID + "-" + name
	b.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', 'claimed', $4, $4)`, id, projectID, name, makingNow-makingHour)
	return id
}

// place gives an account an active place in a company.
func (b *makingBench) place(ctx context.Context, t *testing.T, tenantID, userID, role string) {
	t.Helper()
	_, err := b.members.Join(ctx, identity.NewPlace{
		TenantID: tenantID, UserID: userID, IdentifierID: makingNameOf(ctx, t, b.db, userID), Source: identity.ByCreating, Role: role,
	})
	require.NoError(t, err)
}

// makingNameOf is the name a place of an account hangs on: one of a person's, and none for an identity, which has no
// names.
func makingNameOf(ctx context.Context, t *testing.T, db *store.DB, userID string) string {
	t.Helper()
	var kind string
	require.NoError(t, db.QueryRow(ctx, `SELECT identity_kind FROM users WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, userID).Scan(&kind))
	if kind == identity.UserKindNonHuman {
		return ""
	}
	return userID + "-name"
}

// placesOf are the companies an account has an active place in, by their id, each with its role there.
func (b *makingBench) placesOf(ctx context.Context, t *testing.T, userID string) map[string]string {
	t.Helper()
	rows, err := b.db.Query(ctx, `SELECT tenant_id, role FROM tenant_memberships
		WHERE project_id = $1 AND user_id = $2 AND status = 'active'`, identity.ProjectOf(ctx).ID, userID)
	require.NoError(t, err)
	defer rows.Close()
	in := map[string]string{}
	for rows.Next() {
		var tenantID, role string
		require.NoError(t, rows.Scan(&tenantID, &role))
		in[tenantID] = role
	}
	require.NoError(t, rows.Err())
	return in
}

// existing adds an identity as if it had been made long ago, and returns its id. It is ownerID's, unless change gives it
// to somebody else.
func (b *makingBench) existing(ctx context.Context, t *testing.T, ownerID, name string, change ...func(*store.NonHumanAccount)) string {
	t.Helper()
	who := store.NonHumanAccount{
		ID: identity.NewID(), Kind: identity.UserKindNonHuman, Name: name, Role: identity.RoleMember, Status: identity.StatusActive,
		CreatedAtMs: makingNow - makingHour, UpdatedAtMs: makingNow - makingHour, OwnerUserID: ownerID,
		AllowedNetworks: json.RawMessage("[]"),
	}
	for _, by := range change {
		by(&who)
	}
	require.NoError(t, b.d.Accounts.Insert(ctx, identity.ProjectOf(ctx).ID, who))
	return who.ID
}

// makingOwnOf makes an identity a company's own.
func makingOwnOf(tenantID string) func(*store.NonHumanAccount) {
	return func(who *store.NonHumanAccount) { who.OwnerUserID, who.OwnerTenantID = "", tenantID }
}

func makingSuspended(who *store.NonHumanAccount) { who.Status = identity.StatusDeactivated }

// row is an account as the tables have it, or nil.
func (b *makingBench) row(ctx context.Context, t *testing.T, id string) *store.NonHumanAccount {
	t.Helper()
	found, err := b.d.Accounts.Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	return found
}

// identities says how many identities the project of ctx has.
func (b *makingBench) identities(ctx context.Context, t *testing.T) (n int) {
	t.Helper()
	require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM users WHERE project_id = $1 AND identity_kind = 'non_human'`,
		identity.ProjectOf(ctx).ID).Scan(&n))
	return n
}

// lines are the audit lines of one kind in the project of ctx, the newest first.
func (b *makingBench) lines(ctx context.Context, t *testing.T, kind audit.EventType) []identity.AuditEvent {
	t.Helper()
	found, err := store.NewAuditEvents(b.db).Page(ctx, store.ProjectAuditFilter{Type: string(kind), Limit: 100})
	require.NoError(t, err)
	return found
}

// heard are the types of the events about an account, in the order they were written.
func (b *makingBench) heard(ctx context.Context, userID string) []string {
	kinds := []string{}
	for _, one := range b.events.of(identity.ProjectOf(ctx).ID) {
		if one.UserID == userID {
			kinds = append(kinds, one.Type)
		}
	}
	return kinds
}

// makingKey is a key of an identity, with the private half its program holds.
type makingKey struct {
	id, identityID string
	public         []byte
	private        ed25519.PrivateKey
}

// key gives an identity a key that adderID added.
func (b *makingBench) key(ctx context.Context, t *testing.T, identityID, adderID string) makingKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	k := makingKey{id: identity.NewID(), identityID: identityID, private: private}
	k.public, err = x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	added, err := b.d.Keys.Insert(ctx, k.row(ctx, identityID, adderID))
	require.NoError(t, err)
	require.True(t, added)
	return k
}

// row is the key as its table has it, for an identity.
func (k makingKey) row(ctx context.Context, identityID, adderID string) identity.NonHumanKey {
	return identity.NonHumanKey{
		ProjectID: identity.ProjectOf(ctx).ID, ID: k.id, IdentityID: identityID, Name: "runtime", Algorithm: "eddsa", PublicKey: k.public,
		CreatedBy: adderID, FirstAddedBy: adderID, FirstAddedAtMs: makingNow - makingHour, CreatedAtMs: makingNow - makingHour,
		ExpiresAtMs: makingNow + 24*makingHour,
	}
}

// session opens a session of the identity of a key, in a company or in none, and returns its id.
func (b *makingBench) session(ctx context.Context, t *testing.T, k makingKey, tenantID string) string {
	t.Helper()
	var sid string
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		if sid, err = b.tokens.Begin(ctx, k.identityID, makingNow-1000); err != nil {
			return err
		}
		return b.d.Sessions.Insert(ctx, store.NonHumanSession{
			ProjectID: identity.ProjectOf(ctx).ID, SID: sid, IdentityID: k.identityID, KeyID: k.id, TenantID: tenantID,
			IPAddress: makingFrom, UserAgent: "test", CreatedAtMs: makingNow - 1000, RenewedAtMs: makingNow - 1000,
		})
	}))
	return sid
}

// open says how many of an identity's sessions are open.
func (b *makingBench) open(ctx context.Context, t *testing.T, identityID string) (n int) {
	t.Helper()
	require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE project_id = $1 AND user_id = $2 AND revoked_at_ms = 0`,
		identity.ProjectOf(ctx).ID, identityID).Scan(&n))
	return n
}

// renews has the program that holds a key renew a session, calling from an address.
func (b *makingBench) renews(ctx context.Context, k makingKey, sid, from string) error {
	jti, err := jwt.NewNonHumanIdentityJTI()
	if err != nil {
		return err
	}
	assertion, err := jwt.SignNonHumanIdentityAssertion(&jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: k.id, Issuer: k.identityID, Subject: k.identityID,
		Audience: jwt.NonHumanIdentityAudience(makingIssuer, identity.ProjectOf(ctx).ID),
		IssuedAt: makingNow / 1000, ExpiresAt: makingNow/1000 + 60, JWTID: jti, SessionID: sid,
	}, k.private)
	if err != nil {
		return err
	}
	_, err = b.Renew(identity.WithCaller(ctx, identity.Caller{Network: from}), assertion)
	return err
}

// makingAtOnce runs these at the same moment, and returns the error of each.
func makingAtOnce(do ...func() error) []error {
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

// makingRefused says that a call was refused, with this code and for this reason, and returns what the caller is told.
func makingRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) string {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.NotEmpty(t, refused.Say)
	return refused.Say
}

// makingEvents writes with the real writer, and remembers the events whose transaction was committed.
type makingEvents struct {
	identity.Events
	mu      sync.Mutex
	written []identity.Event
}

func (e *makingEvents) Write(ctx context.Context, events ...identity.Event) error {
	if err := e.Events.Write(ctx, events...); err != nil {
		return err
	}
	kept := slices.Clone(events)
	for i := range kept {
		kept[i].ProjectID = identity.ProjectOf(ctx).ID
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.written = append(e.written, kept...)
	})
	return nil
}

// of returns the events of one project.
func (e *makingEvents) of(projectID string) []identity.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	var events []identity.Event
	for _, one := range e.written {
		if one.ProjectID == projectID {
			events = append(events, one)
		}
	}
	return events
}

// makingTeller tells nobody anything.
type makingTeller struct{ identity.Teller }

func (makingTeller) Tell(context.Context, string, identity.Told) error { return nil }

// makingRules has companies that ask nothing of identities.
type makingRules struct{ identity.Rules }

func (makingRules) Of(_ context.Context, tenantID string) (identity.TenantRule, error) {
	return identity.TenantRule{TenantID: tenantID}, nil
}

// makingMembers gives and ends places, or fails with fault.
type makingMembers struct {
	identity.Members
	db     *store.DB
	places *store.Memberships
	fault  error
	mu     sync.Mutex
	left   map[string][]makingLeft
}

// makingLeft is a company somebody was taken out of, and the status their account had at that moment.
type makingLeft struct{ tenantID, status string }

func (m *makingMembers) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	if m.fault != nil {
		return identity.TenantMembership{}, m.fault
	}
	row := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: p.TenantID, UserID: p.UserID, IdentifierID: p.IdentifierID,
		Source: p.Source, Role: p.Role, Status: identity.PlaceActive, Duties: []string{},
		CreatedAtMs: makingNow, UpdatedAtMs: makingNow,
	}
	_, err := m.places.Insert(ctx, row)
	return row, err
}

func (m *makingMembers) End(ctx context.Context, tenantID, userID string) error {
	if m.fault != nil {
		return m.fault
	}
	projectID := identity.ProjectOf(ctx).ID
	place, err := m.places.Get(ctx, projectID, tenantID, userID)
	if err != nil || place == nil {
		return err
	}
	if _, err := m.places.Delete(ctx, projectID, place.ID); err != nil {
		return err
	}
	left := makingLeft{tenantID: tenantID}
	err = m.db.QueryRow(ctx, `SELECT status FROM users WHERE project_id = $1 AND id = $2`, projectID, userID).Scan(&left.status)
	if err != nil {
		return err
	}
	store.After(ctx, func(context.Context) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.left[userID] = append(m.left[userID], left)
	})
	return nil
}

// leftBy are the companies an account was taken out of, in that order.
func (m *makingMembers) leftBy(userID string) []makingLeft {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.left[userID])
}

// makingPlaces holds companies, and refuses one that is not there or is suspended.
type makingPlaces struct {
	Places
	db *store.DB
}

func (p makingPlaces) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	var status string
	err := p.db.QueryRow(ctx, `SELECT COALESCE((SELECT status FROM tenants WHERE project_id = $1 AND id = $2 FOR UPDATE), '')`,
		identity.ProjectOf(ctx).ID, tenantID).Scan(&status)
	switch {
	case err != nil:
		return identity.TenantRule{}, err
	case status == "":
		return identity.TenantRule{}, identity.Refuse(connect.CodeNotFound, refusal.TenantUnknown, "there is no such organisation")
	case status == "suspended":
		return identity.TenantRule{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.TenantSuspended, "the organisation is suspended")
	}
	return identity.TenantRule{TenantID: tenantID}, nil
}

type makingLimiter struct{}

func (makingLimiter) Allow(string, time.Time) bool { return true }

// makingEnding ends sessions in their table, and remembers why.
type makingEnding struct {
	identity.Ending
	db    *store.DB
	mu    sync.Mutex
	ended map[string]string
}

func (e *makingEnding) Session(ctx context.Context, sid string, end identity.End) error {
	_, err := e.db.Exec(ctx, `UPDATE sessions SET ended_why = $3, revoked_at_ms = $4 WHERE project_id = $1 AND sid = $2 AND revoked_at_ms = 0`,
		identity.ProjectOf(ctx).ID, sid, end.Why, makingNow)
	if err != nil {
		return err
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.ended[sid] = end.Why
	})
	return nil
}

// why says of each of these sessions why it ended. One that did not is left out.
func (e *makingEnding) why(sids ...string) map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	reasons := maps.Clone(e.ended)
	maps.DeleteFunc(reasons, func(sid, _ string) bool { return !slices.Contains(sids, sid) })
	return reasons
}

// makingTokens opens sessions in their table, and remembers what it signed into the last token of each.
type makingTokens struct {
	sessions *store.Sessions
	mu       sync.Mutex
	claims   map[string]identity.Claims
}

func (k *makingTokens) Begin(ctx context.Context, userID string, atMs int64) (string, error) {
	row := store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(), UserID: userID, CreatedAtMs: atMs,
	}
	return row.SID, k.sessions.Insert(ctx, row)
}

func (k *makingTokens) Sign(_ context.Context, _, sid string, claims identity.Claims, _ int64) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.claims[sid] = claims
	return "a token of " + sid, nil
}

func (k *makingTokens) Limits(context.Context, string) (idleMs, longestMs int64, err error) {
	return 0, 0, nil
}

// role is the role in the last token of a session.
func (k *makingTokens) role(sid string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.claims[sid].Role
}

// makingLong is a text of n characters.
func makingLong(n int) string { return strings.Repeat("a", n) }
