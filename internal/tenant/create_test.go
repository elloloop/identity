package tenant

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	identityv1 "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	makingNow  = int64(1_800_000_000_000)
	makingHour = int64(60 * 60 * 1000)
	// makingMost is how many companies one account makes in an hour here.
	makingMost = 3
	// makingWhy is the reason staff give here.
	makingWhy = "asked by phone"
)

var errMakingFault = errors.New("the database went away")

// makingBench is the service on the real tables, the real door and the real writer of events. The parts that hold
// accounts, places, sessions and apps stand beside it, each no bigger than what a company asks of it.
type makingBench struct {
	*Service
	db       *store.DB
	people   *makingPeople
	members  *makingMembers
	doors    *makingDoors
	projects *makingProjects
	machines *makingMachines
	teller   *makingTeller
	events   *makingEvents
	children map[string]bool
	logs     *observer.ObservedLogs

	// limitsFailed is why the host's limits cannot be read.
	limitsFailed error
}

func newMakingBench(t *testing.T, change ...func(*pgxpool.Config)) *makingBench {
	t.Helper()
	db, _ := storetest.New(t, change...)
	meters, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	places, names, users := store.NewMemberships(db), store.NewIdentifiers(db), store.NewUsers(db)
	core, logs := observer.New(zapcore.DebugLevel)
	b := &makingBench{
		db: db, logs: logs, projects: &makingProjects{}, machines: &makingMachines{}, teller: &makingTeller{places: places},
		people: &makingPeople{users: users, names: names}, doors: &makingDoors{visitors: store.NewVisitors(db)},
		children: map[string]bool{},
	}
	b.events = &makingEvents{Events: event.New(event.Deps{
		DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
		Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Teller: b.teller, Meters: meters, Log: zap.NewNop(),
	})}
	b.members = &makingMembers{places: places, events: b.events}
	b.Service = New(Deps{
		DB: db, Tenants: store.NewTenants(db), Rules: store.NewTenantRules(db), Domains: store.NewDomains(db), Places: places,
		Projects: b.projects, Sessions: b.doors, Members: b.members, Events: b.events, Visitors: b.doors, People: b.people,
		Passes: makingPasses{passwords: store.NewAppPasswords(db)}, Apps: makingApps{sessions: store.NewAppSessions(db)},
		Roles:     &makingRoles{db: db, places: places, users: users, names: names, events: b.events},
		NonHumans: b.machines,
		Names:     makingNames{t}, Guardians: rolesGuardians{children: b.children}, Log: zap.New(core),
		Limits: func(context.Context) (Limits, error) {
			return Limits{MadeMost: makingMost, MadeWindowMs: makingHour}, b.limitsFailed
		},
	})
	b.now = func() int64 { return makingNow }
	return b
}

// fresh is a project that has nothing yet and lets people make companies, with its settings changed by change.
func (b *makingBench) fresh(t *testing.T, change ...func(ways *identity.ProjectWays)) context.Context {
	t.Helper()
	ctx := storetest.Project(t, b.db)
	return makingChanged(identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{
		Companies: companiesByPeople,
		Allowed:   []string{identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayAuthenticator},
		Times:     identity.Times{RecentSeconds: 900, TenantTokenSeconds: 300},
	}}), change...)
}

// makingChanged is ctx with the settings of its project changed.
func makingChanged(ctx context.Context, change ...func(ways *identity.ProjectWays)) context.Context {
	project := identity.ProjectOf(ctx)
	for _, by := range change {
		by(&project.Ways)
	}
	return identity.WithProject(ctx, project)
}

// makingBy lets somebody make companies: "people", "staff" or "none".
func makingBy(who string) func(ways *identity.ProjectWays) {
	return func(ways *identity.ProjectWays) { ways.Companies = who }
}

// makingHuman is somebody who signed in with a code to an address of theirs.
type makingHuman struct{ id, identifierID, sid string }

// person adds somebody whose main address this is, changed by change, and a session that proved it.
func (b *makingBench) person(ctx context.Context, t *testing.T, address string, change ...func(*identity.Identifier)) makingHuman {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	name, _, _ := strings.Cut(address, "@")
	p := makingHuman{id: projectID + "-" + name, sid: projectID + "-" + name + "-session"}
	_, err := b.db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, identity_kind, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, $5)`, p.id, projectID, name, identity.UserKindHuman, makingNow)
	require.NoError(t, err)
	main := func(row *identity.Identifier) { row.IsMain = true }
	p.identifierID = b.address(ctx, t, p.id, address, slices.Concat([]func(*identity.Identifier){main}, change)...)
	require.NoError(t, store.NewSessions(b.db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: projectID, SID: p.sid, UserID: p.id, CreatedAtMs: makingNow,
	}))
	require.NoError(t, store.NewSessionProofs(b.db).Insert(ctx, []identity.SessionProof{{
		ProjectID: projectID, SID: p.sid, AttemptID: identity.NewID(), IdentifierID: p.identifierID,
		Way: identity.WayEmailCode, ProvedAtMs: makingNow,
	}}))
	return p
}

// address gives an account one more proved email address, changed by change, and returns its id.
func (b *makingBench) address(ctx context.Context, t *testing.T, userID, address string, change ...func(*identity.Identifier)) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	_, domain, _ := strings.Cut(address, "@")
	row := identity.Identifier{
		ID: projectID + "-" + address, ProjectID: projectID, UserID: userID, Kind: identity.KindEmail, Value: address,
		Address: address, Domain: domain, Use: identity.ForSignIn, State: identity.IdentifierActive,
		AddedAtMs: makingNow, ProvedAtMs: makingNow,
	}
	for _, by := range change {
		by(&row)
	}
	added, err := store.NewIdentifiers(b.db).Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row.ID
}

// makingCall is ctx as somebody calls with it in person.
func makingCall(ctx context.Context, p makingHuman) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		Procedure: "CreateTenant", UserID: p.id, SID: p.sid, ProjectID: identity.ProjectOf(ctx).ID,
		Claims: identity.Claims{Kind: identity.ClaimPerson}, Network: "192.0.2.1",
	})
}

// makingAsStaff is ctx as the three kinds of staff call with it: a credential of the project, somebody who runs the
// product, and somebody of the host's.
func makingAsStaff(ctx context.Context) (credential, admin, host context.Context) {
	by := func(c identity.Caller) context.Context {
		c.Procedure, c.ProjectID, c.Staff, c.Reason = "AdminCreateTenant", identity.ProjectOf(ctx).ID, true, makingWhy
		return identity.WithCaller(ctx, c)
	}
	return by(identity.Caller{Credential: "back office"}),
		by(identity.Caller{UserID: "carol", SID: "carol-session"}),
		by(identity.Caller{UserID: "harriet", SID: "harriet-session", Operator: true})
}

// makingAsk is a company somebody asks for, as CreateTenant sends it.
func makingAsk(name, identifierID, requestID string) Creating {
	return Creating{
		Name: name, IdentifierID: identifierID, RequestID: requestID,
		Request: &identityv1.CreateTenantRequest{Name: name, IdentifierId: identifierID, ClientRequestId: requestID},
	}
}

// makingStaffAsk is a company the staff ask for, as AdminCreateTenant sends it.
func makingStaffAsk(ctx context.Context, name, domain, requestID string) StaffCreating {
	return StaffCreating{
		Name: name, PrimaryDomain: domain, RequestID: requestID,
		Request: &identityv1.AdminCreateTenantRequest{
			ProjectId: identity.ProjectOf(ctx).ID, Name: name, PrimaryDomain: domain, ClientRequestId: requestID,
		},
	}
}

// makingLeft counts what a project holds: its companies, their places, the lines of its audit list, and the events
// that were written in a transaction that was kept.
type makingLeft struct{ companies, places, lines, events int }

func (b *makingBench) left(ctx context.Context, t *testing.T) makingLeft {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	left := makingLeft{events: len(b.events.of(projectID))}
	require.NoError(t, b.db.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM tenants WHERE project_id = $1),
			(SELECT count(*) FROM tenant_memberships WHERE project_id = $1),
			(SELECT count(*) FROM audit_events WHERE project_id = $1)`, projectID).
		Scan(&left.companies, &left.places, &left.lines))
	return left
}

// lines returns the lines of one type in the audit list of a project, the newest first.
func (b *makingBench) lines(ctx context.Context, t *testing.T, eventType string) []identity.AuditEvent {
	t.Helper()
	lines, err := store.NewAuditEvents(b.db).Page(ctx, store.ProjectAuditFilter{Type: eventType, Limit: 100})
	require.NoError(t, err)
	return lines
}

// placesIn returns every place in a company.
func (b *makingBench) placesIn(ctx context.Context, t *testing.T, tenantID string) []store.Member {
	t.Helper()
	places, err := b.d.Places.List(ctx, identity.ProjectOf(ctx).ID, tenantID, "")
	require.NoError(t, err)
	return places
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

// makingPeople reads the accounts and names a test put into the tables, or fails with fault.
type makingPeople struct {
	People
	users *store.Users
	names *store.Identifiers
	fault error
}

func (p *makingPeople) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if p.fault != nil {
		return nil, p.fault
	}
	return p.users.Lock(ctx, userIDs...)
}

func (p *makingPeople) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	return p.names.Of(ctx, userID)
}

// makingMembers gives a place and the news of it, or refuses with refuse.
type makingMembers struct {
	identity.Members
	places *store.Memberships
	events identity.Events
	refuse error
}

func (m *makingMembers) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	if m.refuse != nil {
		return identity.TenantMembership{}, m.refuse
	}
	row := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: p.TenantID, UserID: p.UserID,
		IdentifierID: p.IdentifierID, Source: p.Source, Role: p.Role, Status: identity.PlaceActive, Duties: []string{},
		CreatedAtMs: makingNow, UpdatedAtMs: makingNow,
	}
	if _, err := m.places.Insert(ctx, row); err != nil {
		return identity.TenantMembership{}, err
	}
	return row, m.events.Write(ctx, identity.Event{Type: "member.joined", TenantID: p.TenantID, UserID: p.UserID, Role: p.Role})
}

// makingRoles reads a place, and appoints as the part that keeps places does: only where nobody can govern, and
// nothing twice.
type makingRoles struct {
	Roles
	db     *store.DB
	places *store.Memberships
	users  *store.Users
	names  *store.Identifiers
	events identity.Events
}

func (r *makingRoles) Member(ctx context.Context, tenantID, userID string) (store.Member, error) {
	found, err := r.places.List(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	if err != nil {
		return store.Member{}, err
	}
	if len(found) != 1 {
		return store.Member{}, fmt.Errorf("%s has %d places in %s", userID, len(found), tenantID)
	}
	return found[0], nil
}

func (r *makingRoles) AppointOwner(ctx context.Context, tenantID, userID, reason string, with func(context.Context) error,
) (owner store.Member, err error) {
	err = r.db.InTx(ctx, func(ctx context.Context) error {
		if owner, err = r.appoint(ctx, tenantID, userID, identity.RoleOwner, reason); err != nil {
			return err
		}
		return with(ctx)
	})
	return owner, err
}

func (r *makingRoles) appoint(ctx context.Context, tenantID, userID, role, reason string) (store.Member, error) {
	projectID := identity.ProjectOf(ctx).ID
	accounts, err := r.users.Lock(ctx, userID)
	if err != nil {
		return store.Member{}, err
	}
	if len(accounts) == 0 {
		return store.Member{}, identity.Refuse(connect.CodeNotFound, refusal.StaffTargetUnknown, "there is no such account or company")
	}
	place, err := r.places.Get(ctx, projectID, tenantID, userID)
	if err != nil {
		return store.Member{}, err
	}
	governors, err := r.places.Governors(ctx, projectID, tenantID, makingNow)
	if err != nil {
		return store.Member{}, err
	}
	if place != nil && place.Role == role && slices.Contains(governors, userID) {
		return r.Member(ctx, tenantID, userID)
	}
	if len(governors) > 0 {
		return store.Member{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.StaffTenantGoverned,
			"somebody can still govern this company")
	}
	if err := r.give(ctx, place, tenantID, userID, role); err != nil {
		return store.Member{}, err
	}
	details := fmt.Sprintf(`{"what":"owner_appointed","role":%q,"reason":%q}`, role, reason)
	if err := r.events.Audit(ctx, identity.AuditEvent{
		EventType: "owner_appointed", TenantID: tenantID, Target: userID, Success: true, Details: ruleRaw(details),
	}); err != nil {
		return store.Member{}, err
	}
	return r.Member(ctx, tenantID, userID)
}

// give makes the place somebody has an active one with the role, or gives them one by their first proved address.
func (r *makingRoles) give(ctx context.Context, place *identity.TenantMembership, tenantID, userID, role string) error {
	if place != nil {
		was := place.Status
		place.Status, place.Role, place.UpdatedAtMs = identity.PlaceActive, role, makingNow
		_, err := r.places.Update(ctx, *place, was)
		return err
	}
	names, err := r.names.Of(ctx, userID)
	if err != nil {
		return err
	}
	at := slices.IndexFunc(names, func(name identity.Identifier) bool {
		return name.Kind == identity.KindEmail && name.Use == identity.ForSignIn && name.Stands("")
	})
	if at < 0 {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.StaffTargetUnsuited, "this account cannot own a company")
	}
	_, err = r.places.Insert(ctx, identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID,
		IdentifierID: names[at].ID, Source: identity.ByAdding, Role: role, Status: identity.PlaceActive, Duties: []string{},
		CreatedAtMs: makingNow, UpdatedAtMs: makingNow,
	})
	return err
}

// makingMachines writes down which companies it was told are suspended. With fault it fails.
type makingMachines struct {
	identity.NonHumans
	suspended []string
	fault     error
}

func (m *makingMachines) TenantSuspended(_ context.Context, tenantID string) error {
	if m.fault != nil {
		return m.fault
	}
	m.suspended = append(m.suspended, tenantID)
	return nil
}

// makingDoors lets a session into a company as the real door says, and counts how often. It signs nothing: a token
// names the session and the company it is of. With fault it fails once somebody is at a door.
type makingDoors struct {
	identity.Sessions
	Visitors
	visitors *store.Visitors
	entered  atomic.Int64
	fault    error
}

// at reads a session at a door, and fills in what no table holds.
func (d *makingDoors) at(ctx context.Context, sid, tenantID string) (*store.Visiting, error) {
	v, err := d.visitors.At(ctx, sid, tenantID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, fmt.Errorf("there is no session %s", sid)
	}
	ways := identity.ProjectOf(ctx).Ways
	v.Project, v.NowMs, v.Kind = ways, makingNow, identity.ClaimPerson
	if v.Tenant.ID != "" && v.Rule.Version == 0 {
		if v.Rule, err = door.Default(ways, tenantID); err != nil {
			return nil, err
		}
	}
	for id, rule := range v.ControllerRules {
		if rule.Version > 0 {
			continue
		}
		if v.ControllerRules[id], err = door.Default(ways, id); err != nil {
			return nil, err
		}
	}
	return v, nil
}

func (d *makingDoors) Visitor(ctx context.Context, sid, tenantID, network string) (identity.Visitor, error) {
	v, err := d.at(ctx, sid, tenantID)
	if err != nil {
		return identity.Visitor{}, err
	}
	v.Network = network
	return v.Visitor, nil
}

func (d *makingDoors) Enter(ctx context.Context, sid, tenantID string) (identity.Token, error) {
	if d.fault != nil {
		return identity.Token{}, d.fault
	}
	v, err := d.at(ctx, sid, tenantID)
	if err != nil {
		return identity.Token{}, err
	}
	if v.Tenant.Status != stateClaimed || v.Membership.Status != identity.PlaceActive {
		return identity.Token{}, identity.Refuse(connect.CodePermissionDenied, refusal.TenantNotMember, "you are not in this company")
	}
	if missing := door.New().Company(v.Visitor); len(missing) > 0 {
		return identity.Token{}, &identity.Refusal{
			Code: connect.CodeFailedPrecondition, Reason: refusal.EntryMoreProof, Say: "prove more", Missing: missing,
		}
	}
	d.entered.Add(1)
	return makingToken(sid, tenantID), nil
}

// makingToken is the token a session gets for a company.
func makingToken(sid, tenantID string) identity.Token {
	return identity.Token{AccessToken: "token of " + sid, ExpiresIn: 300, TenantID: tenantID, Opens: identity.OpensAccount}
}

// makingApps ends app sessions.
type makingApps struct {
	identity.Apps
	sessions *store.AppSessions
}

func (a makingApps) End(ctx context.Context, which identity.Which, why string) (int, error) {
	ended, err := a.sessions.End(ctx, store.AppSessionsOf{
		TenantID: which.TenantID, UserID: which.UserID, SID: which.SID,
	}, why, makingNow)
	return len(ended), err
}

// makingPasses ends app passwords.
type makingPasses struct {
	identity.AppPasswords
	passwords *store.AppPasswords
}

func (p makingPasses) EndIn(ctx context.Context, tenantID string) (int, error) {
	return p.passwords.EndOn(ctx, tenantID, makingNow)
}

// makingTold is one thing people were told, and who governed the company at that moment, as it goes to them.
type makingTold struct {
	kind  string
	about identity.Told
	to    []string
}

// makingTeller keeps what it was asked to tell in transactions that were kept.
type makingTeller struct {
	identity.Teller
	places *store.Memberships
	mu     sync.Mutex
	told   []makingTold
}

func (t *makingTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	governors, err := t.places.Governors(ctx, about.ProjectID, about.TenantID, makingNow)
	if err != nil {
		return err
	}
	store.After(ctx, func(context.Context) {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.told = append(t.told, makingTold{kind: kind, about: about, to: governors})
	})
	return nil
}

// of returns what was told of one company.
func (t *makingTeller) of(tenantID string) []makingTold {
	t.mu.Lock()
	defer t.mu.Unlock()
	var told []makingTold
	for _, one := range t.told {
		if one.about.TenantID == tenantID {
			told = append(told, one)
		}
	}
	return told
}

// makingProjects holds the settings the context has, or those somebody saved meanwhile, or fails with fault.
type makingProjects struct {
	identity.Projects
	meanwhile func(ways *identity.ProjectWays)
	fault     error
}

func (p *makingProjects) Hold(ctx context.Context) (context.Context, error) {
	if p.fault != nil {
		return ctx, p.fault
	}
	if p.meanwhile != nil {
		return makingChanged(ctx, p.meanwhile), nil
	}
	return ctx, nil
}

// makingEvents is the real writer, which also keeps the events of transactions that were kept.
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

// makingTwoSteps is a project whose companies ask two steps of everybody, until they save a rule of their own.
func makingTwoSteps(ways *identity.ProjectWays) {
	ways.DefaultRule = ruleRaw(`{"members":{"two_steps":true}}`)
}

func TestServiceCreate(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	one := makingLeft{companies: 1, places: 1, lines: 1, events: 1}

	t.Run("made and entered", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example")
		made, err := b.Create(makingCall(ctx, fay), makingAsk("  Fay Ltd ", "", ""))
		require.NoError(t, err)
		assert.Equal(t, identity.Tenant{
			ID: made.Tenant.ID, ProjectID: identity.ProjectOf(ctx).ID, Name: "Fay Ltd", Status: "claimed",
			CreatedBy: fay.id, CreatedAtMs: makingNow, UpdatedAtMs: makingNow,
		}, made.Tenant)
		assert.Equal(t, fay.id, made.Membership.UserID)
		assert.Equal(t, fay.identifierID, made.Membership.IdentifierID)
		assert.Equal(t, "fay@mail.example", made.Membership.Through)
		assert.Equal(t, identity.RoleOwner, made.Membership.Role)
		assert.Equal(t, "created", made.Membership.Source)
		assert.Equal(t, makingToken(fay.sid, made.Tenant.ID), made.Token)
		assert.Equal(t, one, b.left(ctx, t))
	})

	t.Run("the rule it starts with asks for two steps", func(t *testing.T) {
		ctx := b.fresh(t, makingTwoSteps)
		fay := b.person(ctx, t, "fay@mail.example")
		made, err := b.Create(makingCall(ctx, fay), makingAsk("Fay Ltd", "", ""))
		require.NoError(t, err)
		assert.NotEmpty(t, made.Tenant.ID)
		assert.Equal(t, identity.RoleOwner, made.Membership.Role)
		assert.Zero(t, made.Token)
		assert.Equal(t, one, b.left(ctx, t))
	})

	t.Run("sent twice", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example")
		before := b.doors.entered.Load()
		first, err := b.Create(makingCall(ctx, fay), makingAsk("Fay Ltd", "", "one"))
		require.NoError(t, err)
		second, err := b.Create(makingCall(ctx, fay), makingAsk("Fay Ltd", "", "one"))
		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Equal(t, before+2, b.doors.entered.Load())
		assert.Equal(t, one, b.left(ctx, t))
	})

	t.Run("the same id for another name", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example")
		_, err := b.Create(makingCall(ctx, fay), makingAsk("Fay Ltd", "", "one"))
		require.NoError(t, err)
		_, err = b.Create(makingCall(ctx, fay), makingAsk("Beta", "", "one"))
		makingRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
		assert.Equal(t, one, b.left(ctx, t))
	})

	for _, who := range []string{"staff", "none"} {
		t.Run("a project where companies are made by "+who, func(t *testing.T) {
			ctx := b.fresh(t, makingBy(who))
			made, err := b.Create(makingCall(ctx, b.person(ctx, t, "fay@mail.example")), makingAsk("Fay Ltd", "", ""))
			makingRefused(t, err, connect.CodePermissionDenied, refusal.TenantNotMadeHere)
			assert.Zero(t, made)
			assert.Zero(t, b.left(ctx, t))
		})
	}

	t.Run("a fault while entering, and the call again", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example")
		b.doors.fault = errMakingFault
		made, err := b.Create(makingCall(ctx, fay), makingAsk("Fay Ltd", "", "one"))
		b.doors.fault = nil
		require.ErrorIs(t, err, errMakingFault)
		assert.Zero(t, made)
		assert.Equal(t, one, b.left(ctx, t))

		made, err = b.Create(makingCall(ctx, fay), makingAsk("Fay Ltd", "", "one"))
		require.NoError(t, err)
		assert.Equal(t, makingToken(fay.sid, made.Tenant.ID), made.Token)
		assert.Equal(t, one, b.left(ctx, t))
	})

	t.Run("a name that is none", func(t *testing.T) {
		ctx := b.fresh(t)
		_, err := b.Create(makingCall(ctx, b.person(ctx, t, "fay@mail.example")), makingAsk("acme.example/sign-in", "", ""))
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.TypedAddress)
		assert.Zero(t, b.left(ctx, t))
	})
}

func TestServiceMakeFor(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	makeFor := func(ctx context.Context, name, identifierID string) (tenantID string, err error) {
		err = b.db.InTx(ctx, func(ctx context.Context) (err error) {
			tenantID, err = b.makeFor(ctx, name, identifierID)
			return err
		})
		return tenantID, err
	}

	t.Run("the place of whoever makes it", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example")
		other := b.address(ctx, t, fay.id, "fay@beta.example")
		tenantID, err := makeFor(makingCall(ctx, fay), "Fay Ltd", other)
		require.NoError(t, err)
		places := b.placesIn(ctx, t, tenantID)
		require.Len(t, places, 1)
		assert.Equal(t, fay.id, places[0].UserID)
		assert.Equal(t, other, places[0].IdentifierID)
		assert.Equal(t, identity.ByCreating, places[0].Source)
		assert.Equal(t, identity.RoleOwner, places[0].Role)
		assert.Equal(t, identity.PlaceActive, places[0].Status)

		lines := b.lines(ctx, t, "tenant_created")
		require.Len(t, lines, 1)
		assert.Equal(t, tenantID, lines[0].TenantID)
		assert.Equal(t, tenantID, lines[0].Target)
		assert.Equal(t, fay.id, lines[0].Actor)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"made_by":"person"}`, string(lines[0].Details))
	})

	t.Run("one more than the limit", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example")
		call := makingCall(ctx, fay)
		for n := range makingMost {
			_, err := makeFor(call, fmt.Sprintf("Fay %d", n), "")
			require.NoError(t, err, "company %d", n)
		}
		full := b.left(ctx, t)
		b.logs.TakeAll()
		_, err := makeFor(call, "One more", "")
		makingRefused(t, err, connect.CodeResourceExhausted, refusal.TenantTooManyMade)
		assert.Equal(t, full, b.left(ctx, t))
		said := b.logs.FilterMessage("tenant_limit_reached").All()
		require.Len(t, said, 1)
		assert.Equal(t, fay.id, said[0].ContextMap()["user_id"])
		assert.Equal(t, identity.ProjectOf(ctx).ID, said[0].ContextMap()["project_id"])
		assert.EqualValues(t, makingMost, said[0].ContextMap()["made"])

		defer func() { b.now = func() int64 { return makingNow } }()
		b.now = func() int64 { return makingNow + makingHour }
		_, err = makeFor(call, "One more", "")
		makingRefused(t, err, connect.CodeResourceExhausted, refusal.TenantTooManyMade)
		b.now = func() int64 { return makingNow + makingHour + 1 }
		_, err = makeFor(call, "One more", "")
		require.NoError(t, err)
	})

	t.Run("two at once with one left", func(t *testing.T) {
		ctx := b.fresh(t)
		call := makingCall(ctx, b.person(ctx, t, "fay@mail.example"))
		for n := range makingMost - 1 {
			_, err := makeFor(call, fmt.Sprintf("Fay %d", n), "")
			require.NoError(t, err)
		}
		try := func() error {
			_, err := makeFor(call, "The last", "")
			return err
		}
		errs := makingAtOnce(try, try)
		if errs[0] != nil {
			errs[0], errs[1] = errs[1], errs[0]
		}
		require.NoError(t, errs[0])
		makingRefused(t, errs[1], connect.CodeResourceExhausted, refusal.TenantTooManyMade)
		assert.Equal(t, makingMost, b.left(ctx, t).companies)
	})

	t.Run("an account a company made", func(t *testing.T) {
		ctx := b.fresh(t)
		kim := b.person(ctx, t, "kim@acme.example")
		_, err := b.db.Exec(ctx, `UPDATE users SET managed_by_tenant_id = 'acme' WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, kim.id)
		require.NoError(t, err)
		_, err = makeFor(makingCall(ctx, kim), "Kim Ltd", "")
		makingRefused(t, err, connect.CodePermissionDenied, refusal.TenantNotMadeHere)
		assert.Zero(t, b.left(ctx, t))
	})

	t.Run("a child in a guardian's care", func(t *testing.T) {
		ctx := b.fresh(t)
		lou := b.person(ctx, t, "lou@mail.example")
		b.children[lou.id] = true
		_, err := makeFor(makingCall(ctx, lou), "Lou Ltd", "")
		makingRefused(t, err, connect.CodePermissionDenied, refusal.TenantNotMadeHere)
		assert.Zero(t, b.left(ctx, t))
	})

	t.Run("the host's limits cannot be read", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example")
		b.limitsFailed = errMakingFault
		defer func() { b.limitsFailed = nil }()
		_, err := makeFor(makingCall(ctx, fay), "Fay Ltd", "")
		require.ErrorIs(t, err, errMakingFault)
		assert.Zero(t, b.left(ctx, t))
	})

	t.Run("no proved address", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example", func(row *identity.Identifier) {
			row.State, row.ProvedAtMs = identity.IdentifierUnproved, 0
		})
		for name, identifierID := range map[string]string{"none named": "", "that one named": fay.identifierID} {
			_, err := makeFor(makingCall(ctx, fay), "Fay Ltd", identifierID)
			makingRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantMakerNeedsAddress)
			assert.Zero(t, b.left(ctx, t), name)
		}
	})

	t.Run("an address of a company that lets it be used nowhere else", func(t *testing.T) {
		ctx := b.fresh(t)
		b.members.refuse = identity.Refuse(connect.CodeFailedPrecondition, refusal.GuestsNotLetElsewhere,
			"this address belongs to a company that lets it be used only there")
		defer func() { b.members.refuse = nil }()
		_, err := makeFor(makingCall(ctx, b.person(ctx, t, "alice@acme.example")), "Alice Ltd", "")
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.GuestsNotLetElsewhere)
		assert.Zero(t, b.left(ctx, t))
	})

	t.Run("whoever made it may come in past the rule", func(t *testing.T) {
		ctx := b.fresh(t, makingTwoSteps)
		fay := b.person(ctx, t, "fay@mail.example")
		tenantID, err := makeFor(makingCall(ctx, fay), "Fay Ltd", "")
		require.NoError(t, err)
		rule, err := b.Of(ctx, tenantID)
		require.NoError(t, err)
		assert.Zero(t, rule.Version)
		assert.Equal(t, []string{fay.id}, rule.BreakGlassUserIDs)
	})

	t.Run("the project stopped letting people make them meanwhile", func(t *testing.T) {
		ctx := b.fresh(t)
		fay := b.person(ctx, t, "fay@mail.example")
		b.projects.meanwhile = makingBy("staff")
		defer func() { b.projects.meanwhile = nil }()
		_, err := makeFor(makingCall(ctx, fay), "Fay Ltd", "")
		makingRefused(t, err, connect.CodePermissionDenied, refusal.TenantNotMadeHere)
		assert.Zero(t, b.left(ctx, t))
	})

	for name, fault := range map[string]*error{"the account": &b.people.fault, "the settings": &b.projects.fault} {
		t.Run("a fault while holding "+name, func(t *testing.T) {
			ctx := b.fresh(t)
			fay := b.person(ctx, t, "fay@mail.example")
			*fault = errMakingFault
			defer func() { *fault = nil }()
			_, err := makeFor(makingCall(ctx, fay), "Fay Ltd", "")
			require.ErrorIs(t, err, errMakingFault)
			assert.Zero(t, b.left(ctx, t))
		})
	}
}

func TestChosenAddress(t *testing.T) {
	t.Parallel()
	address := func(id string, change ...func(*identity.Identifier)) identity.Identifier {
		row := identity.Identifier{
			ID: id, Kind: identity.KindEmail, Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: 1,
		}
		for _, by := range change {
			by(&row)
		}
		return row
	}
	names := []identity.Identifier{
		address("work"),
		address("main", func(row *identity.Identifier) { row.IsMain = true }),
		address("old"),
	}
	proved := func(identifierID string, atMs int64) identity.SessionProof {
		return identity.SessionProof{IdentifierID: identifierID, ProvedAtMs: atMs}
	}
	for name, test := range map[string]struct {
		names  []identity.Identifier
		proofs []identity.SessionProof
		named  string
		want   string // empty where it is refused
	}{
		"the one named":                             {names, []identity.SessionProof{proved("old", 9)}, "work", "work"},
		"the one the session proved":                {names, []identity.SessionProof{proved("work", 9)}, "", "work"},
		"the later of two it proved":                {names, []identity.SessionProof{proved("work", 8), proved("old", 9)}, "", "old"},
		"one proved twice counts by the later time": {names, []identity.SessionProof{proved("work", 9), proved("old", 8), proved("work", 7)}, "", "work"},
		"a passkey alone":                           {names, []identity.SessionProof{proved("", 9)}, "", "main"},
		"the session proved a phone":                {names, []identity.SessionProof{proved("phone", 9)}, "", "main"},
		"no proof at all":                           {names, nil, "", "main"},
		"one that is not among them":                {names, nil, "phone", ""},
		"none that is main or was proved here":      {names[2:], []identity.SessionProof{proved("phone", 9)}, "", ""},
		"no name at all":                            {nil, []identity.SessionProof{proved("", 9)}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := chosenAddress(test.names, test.proofs, test.named)
			if test.want == "" {
				makingRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantMakerNeedsAddress)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, got.ID)
		})
	}
}

func TestServiceStaffCreate(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("there with nobody in it", func(t *testing.T) {
		ctx := b.fresh(t, makingBy("staff"))
		credential, admin, host := makingAsStaff(ctx)
		for _, test := range []struct {
			name, kind string
			ctx        context.Context
		}{
			{"Acme", "tenant_operator", credential},
			{"Beta", "tenant_operator", admin},
			{"Gamma", "admin_secret", host},
		} {
			company, err := b.StaffCreate(test.ctx, makingStaffAsk(ctx, " "+test.name, "ACME.example.", ""))
			require.NoError(t, err, test.name)
			assert.Equal(t, identity.Tenant{
				ID: company.ID, ProjectID: identity.ProjectOf(ctx).ID, Name: test.name, PrimaryDomain: "acme.example",
				Status: "claimed", CreatorOperatorKind: test.kind, CreatedAtMs: makingNow, UpdatedAtMs: makingNow,
			}, company)
			assert.Empty(t, b.placesIn(ctx, t, company.ID), test.name)
			lines := b.lines(ctx, t, "tenant_created")
			at := slices.IndexFunc(lines, func(line identity.AuditEvent) bool { return line.TenantID == company.ID })
			require.GreaterOrEqual(t, at, 0, test.name)
			assert.JSONEq(t, `{"made_by":"`+test.kind+`","primary_domain":"acme.example","reason":"asked by phone"}`,
				string(lines[at].Details))
		}
		assert.Equal(t, makingLeft{companies: 3, lines: 3}, b.left(ctx, t))
	})

	t.Run("no domain", func(t *testing.T) {
		ctx := b.fresh(t, makingBy("staff"))
		credential, _, _ := makingAsStaff(ctx)
		company, err := b.StaffCreate(credential, makingStaffAsk(ctx, "Acme", "", ""))
		require.NoError(t, err)
		assert.Empty(t, company.PrimaryDomain)
	})

	t.Run("sent twice", func(t *testing.T) {
		ctx := b.fresh(t, makingBy("staff"))
		credential, _, _ := makingAsStaff(ctx)
		first, err := b.StaffCreate(credential, makingStaffAsk(ctx, "Acme", "acme.example", "one"))
		require.NoError(t, err)
		second, err := b.StaffCreate(credential, makingStaffAsk(ctx, "Acme", "acme.example", "one"))
		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Equal(t, makingLeft{companies: 1, lines: 1}, b.left(ctx, t))
	})

	for name, test := range map[string]struct {
		who, tenant, domain string
		code                connect.Code
		reason              refusal.Reason
	}{
		"a domain that is none": {"staff", "Acme", "acme", connect.CodeInvalidArgument, refusal.DomainInvalid},
		"a blank name":          {"staff", " ", "", connect.CodeInvalidArgument, refusal.TenantNameInvalid},
		"a project without any": {"none", "Acme", "acme.example", connect.CodePermissionDenied, refusal.TenantNotMadeHere},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := b.fresh(t, makingBy(test.who))
			credential, _, _ := makingAsStaff(ctx)
			company, err := b.StaffCreate(credential, makingStaffAsk(ctx, test.tenant, test.domain, ""))
			makingRefused(t, err, test.code, test.reason)
			assert.Zero(t, company)
			assert.Zero(t, b.left(ctx, t))
		})
	}

	t.Run("a fault while holding the settings", func(t *testing.T) {
		ctx := b.fresh(t, makingBy("staff"))
		credential, _, _ := makingAsStaff(ctx)
		b.projects.fault = errMakingFault
		defer func() { b.projects.fault = nil }()
		_, err := b.StaffCreate(credential, makingStaffAsk(ctx, "Acme", "", ""))
		require.ErrorIs(t, err, errMakingFault)
		assert.Zero(t, b.left(ctx, t))
	})
}
