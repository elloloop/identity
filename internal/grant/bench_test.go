package grant

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

const (
	// benchAt is the moment these tests begin at.
	benchAt = int64(1_800_000_000_000)
	// benchMinute is a minute in the milliseconds the clock counts in.
	benchMinute = int64(60_000)
	// benchNetwork is where the calls of these tests come from.
	benchNetwork = "192.0.2.7"
	// benchOrigin is where the pages of the project are.
	benchOrigin = "https://login.example.com"
	// benchHere is where the answer goes for every program that known adds.
	benchHere = "http://127.0.0.1/callback"
)

// bench is the programs of one project: the Service on the real tables, with the real door. The areas beside it, the
// hosts of the programs' documents, the relay and the clock are fakes, each no bigger than what this package asks of it,
// and each fails when a test says so.
//
// Every test of the package that reads or writes begins with newBench and puts its people, places and programs there
// with the methods below. They write the rows as the areas that own them would, and take no short way through the
// Service under test.
type bench struct {
	*Service
	db    *store.DB
	clock *atomic.Int64
	logs  *observer.ObservedLogs

	sessions *benchSessions
	wrote    *benchWrote
	hosts    *benchHosts
	apps     *benchApps
}

// benchSessions is what the area of sessions says of the caller: what their own space still asks for. It is what the
// proofs of the session say, until a test sets missing.
type benchSessions struct {
	identity.Sessions
	missing identity.Missing
	fault   error
}

// Own says what is missing for the person's own space.
func (s *benchSessions) Own(ctx context.Context, sid string, recent bool) (identity.Missing, error) {
	switch {
	case s.fault != nil:
		return nil, s.fault
	case s.missing != nil:
		return s.missing, nil
	}
	return s.Sessions.Own(ctx, sid, recent)
}

// Places says what the session opens.
func (s *benchSessions) Places(ctx context.Context, sid string) ([]identity.Place, identity.Missing, error) {
	if s.fault != nil {
		return nil, nil, s.fault
	}
	places, own, err := s.Sessions.Places(ctx, sid)
	if err == nil && s.missing != nil {
		own = s.missing
	}
	return places, own, err
}

// benchWrote keeps the events, lines and mails that were written, in the order they came, and those alone whose
// transaction was kept. A fault fails the next one, and with it whatever wrote it.
type benchWrote struct {
	identity.Events
	events []identity.Event
	lines  []identity.AuditEvent
	mails  []benchMail
	fault  error

	mu  sync.Mutex
	now func() int64
}

// Write keeps events for the project's listeners.
func (w *benchWrote) Write(ctx context.Context, events ...identity.Event) error {
	if err := w.failed(); err != nil {
		return err
	}
	rows := slices.Clone(events)
	for i := range rows {
		if rows[i].ID == "" {
			rows[i].ID = identity.NewID()
		}
		if rows[i].ProjectID == "" {
			rows[i].ProjectID = identity.ProjectOf(ctx).ID
		}
		if rows[i].AtMs == 0 {
			rows[i].AtMs = w.now()
		}
	}
	w.kept(ctx, func() { w.events = append(w.events, rows...) })
	return nil
}

// Audit keeps lines of the audit list, with who did it and from where, as the caller of ctx says.
func (w *benchWrote) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if err := w.failed(); err != nil {
		return err
	}
	rows, caller := slices.Clone(lines), identity.CallerOf(ctx)
	for i := range rows {
		if rows[i].ID == "" {
			rows[i].ID = identity.NewID()
		}
		if rows[i].ProjectID == "" {
			rows[i].ProjectID = identity.ProjectOf(ctx).ID
		}
		if rows[i].Actor == "" {
			rows[i].Actor = caller.By()
		}
		if rows[i].IPAddress == "" {
			rows[i].IPAddress = caller.Network
		}
		if rows[i].OccurredAtMs == 0 {
			rows[i].OccurredAtMs = w.now()
		}
	}
	w.kept(ctx, func() { w.lines = append(w.lines, rows...) })
	return nil
}

// failed returns the fault once.
func (w *benchWrote) failed() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	fault := w.fault
	w.fault = nil
	return fault
}

// kept runs do once the transaction of ctx is committed, one at a time.
func (w *benchWrote) kept(ctx context.Context, do func()) {
	store.After(ctx, func(context.Context) {
		w.mu.Lock()
		defer w.mu.Unlock()
		do()
	})
}

// benchMail is a mail that Teller was asked for: its kind, and what it tells.
type benchMail struct {
	Kind  string
	About identity.Told
}

// same says whether two are one mail, as whoever sends them makes one row for each event and address.
func (m benchMail) same(other benchMail) bool {
	return m.About.EventID != "" && m.Kind == other.Kind && m.About.EventID == other.About.EventID &&
		m.About.TenantID == other.About.TenantID &&
		(m.About.UserID == other.About.UserID || identity.Kinds[m.Kind].GoesTo == identity.ToAdmins)
}

// benchTeller puts the mails among what was written.
type benchTeller struct {
	identity.Teller
	wrote *benchWrote
}

// Tell keeps a mail. A kind that is not among identity.Kinds fails, as it does where mails are written.
func (b benchTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	if err := b.wrote.failed(); err != nil {
		return err
	}
	if _, ok := identity.Kinds[kind]; !ok {
		return errors.New("bench: a mail of a kind there is none of: " + kind)
	}
	mail := benchMail{Kind: kind, About: about}
	b.wrote.kept(ctx, func() {
		if !slices.ContainsFunc(b.wrote.mails, mail.same) {
			b.wrote.mails = append(b.wrote.mails, mail)
		}
	})
	return nil
}

// benchHosts are the hosts of documents, by the address of each. One that is not there is silent. It counts what was
// asked of it.
type benchHosts struct {
	documents map[string]document.Document
	asked     atomic.Int64
	silent    atomic.Bool
}

// benchGood is for how many milliseconds a document of these hosts is good.
const benchGood = 60 * benchMinute

// Document returns what the host has at an address. Keys that it keeps at another address are not in it.
func (h *benchHosts) Document(_ context.Context, address document.Address) (document.Document, int64, error) {
	h.asked.Add(1)
	found, ok := h.documents[address.URL]
	if !ok || h.silent.Load() {
		return document.Document{}, 0, document.ErrSilent
	}
	if found.KeysURL != "" {
		found.Keys = nil
	}
	return found, benchGood, nil
}

// Keys returns the keys of the document of an address, where at is what it names for them.
func (h *benchHosts) Keys(_ context.Context, address document.Address, at string) (json.RawMessage, error) {
	h.asked.Add(1)
	found, ok := h.documents[address.URL]
	if !ok || found.KeysURL != at || h.silent.Load() {
		return nil, document.ErrSilent
	}
	return found.Keys, nil
}

// benchApps says of each app whom it lets in. One that is not there lets everybody in.
type benchApps struct{ shut map[string]bool }

// Fit says whether an app lets somebody in.
func (a *benchApps) Fit(_ context.Context, clientID string, _ identity.Visitor, _ []string) (bool, error) {
	return !a.shut[clientID], nil
}

// benchAsked is a request that waits for an answer, with what its program alone knows.
type benchAsked struct {
	RequestID string
	ClientID  string
	Resource  string
	Redirect  string
	Verifier  string
	State     string
}

// benchProjects are the projects of the database. Each has the settings of the bench's own, but for the one of the call,
// which has those of its context.
type benchProjects struct {
	db  *store.DB
	own identity.Project
}

// Each runs do for the project of ctx, or for the bench's own.
func (p benchProjects) Each(ctx context.Context, do func(ctx context.Context) error) error {
	if identity.ProjectOf(ctx).ID == "" {
		ctx = identity.WithProject(ctx, p.own)
	}
	return do(ctx)
}

// With returns the context for one project.
func (p benchProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == identity.ProjectOf(ctx).ID {
		return ctx, nil
	}
	other := p.own
	other.ID = projectID
	in := identity.WithProject(ctx, other)
	var there bool
	if err := p.db.QueryRow(in, `SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)`, projectID).Scan(&there); err != nil {
		return nil, err
	}
	if !there {
		return nil, errors.New("bench: there is no such project")
	}
	return in, nil
}

// Hold returns the project as it is.
func (p benchProjects) Hold(ctx context.Context) (context.Context, error) {
	if !store.Inside(ctx) {
		return nil, errors.New("bench: a project is held in a transaction")
	}
	return ctx, nil
}

// benchRules reads the rules of companies.
type benchRules struct {
	identity.Rules
	rules   *store.TenantRules
	tenants *store.Tenants
}

// Of returns a company's rule, or the one it starts with where it has set none.
func (r benchRules) Of(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	rule, err := r.rules.Of(ctx, tenantID)
	if err != nil || rule != nil {
		return benchOr(rule), err
	}
	return door.Default(identity.ProjectOf(ctx).Ways, tenantID)
}

// Hold returns the rule with the company's row locked.
func (r benchRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	if _, err := r.tenants.Lock(ctx, tenantID); err != nil {
		return identity.TenantRule{}, err
	}
	return r.Of(ctx, tenantID)
}

// benchOr is what p points to, or the zero value.
func benchOr[T any](p *T) T {
	if p == nil {
		var none T
		return none
	}
	return *p
}

// benchLooks is what a page shows of the project and its companies.
type benchLooks struct {
	identity.Looks
	looks *store.TenantLooks
}

// Shown returns companies by their id.
func (l benchLooks) Shown(ctx context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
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

// Look returns the look of the project, with the company where one is named.
func (l benchLooks) Look(ctx context.Context, tenantID string) (identity.Look, error) {
	look := identity.Look{Name: "Acme", Languages: []string{identity.ProjectOf(ctx).Look.DefaultLanguage}}
	if tenantID == "" {
		return look, nil
	}
	shown, err := l.Shown(ctx, tenantID)
	if err != nil {
		return identity.Look{}, err
	}
	if tenant, ok := shown[tenantID]; ok {
		look.Tenant = &tenant
	}
	return look, nil
}

// benchPeople reads accounts.
type benchPeople struct{ users *store.Users }

// Account returns an account, or nil.
func (p benchPeople) Account(ctx context.Context, userID string) (*identity.User, error) {
	return p.users.Get(ctx, userID)
}

// benchMailboxes says that no domain of these tests is one where anybody has a mailbox.
type benchMailboxes struct{}

// IsPublicEmailDomain says that it is none.
func (benchMailboxes) IsPublicEmailDomain(string) bool { return false }

// benchPages says where the project's pages are.
type benchPages struct{}

// Of returns the project's origin.
func (benchPages) Of(context.Context) (string, error) { return benchOrigin, nil }

// benchLets is a limit that nobody reaches.
type benchLets struct{}

// Allow lets every try through.
func (benchLets) Allow(string, time.Time) bool { return true }

// newBench returns the service, and a context with a project of its own in which programs are on and nobody is signed in.
//
// Every fake reads one clock, which begins at benchAt. The log is kept, so that a test can look for what must not be in
// it. The two limits let everything through until a test puts another one there.
func newBench(t *testing.T, change ...func(*pgxpool.Config)) (*bench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)

	project := identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: settings.DefaultWays(), Look: settings.DefaultLook()}
	project.Ways.Programs.On = true
	project.Look.DefaultLanguage = "en"

	meters, err := NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	core, logs := observer.New(zapcore.DebugLevel)
	b := &bench{
		db: db, clock: &atomic.Int64{}, logs: logs,
		hosts: &benchHosts{documents: map[string]document.Document{}},
		apps:  &benchApps{shut: map[string]bool{}},
	}
	b.clock.Store(benchAt)
	b.wrote = &benchWrote{now: b.clock.Load}
	sessions := session.New(session.Deps{
		DB:         db,
		Sessions:   store.NewSessions(db),
		Proofs:     store.NewSessionProofs(db),
		Visits:     store.NewTenantVisits(db),
		Visitors:   store.NewVisitors(db),
		Places:     store.NewMemberships(db),
		Rules:      store.NewTenantRules(db),
		Looks:      words.New(words.Deps{Looks: store.NewTenantLooks(db)}),
		PublicMail: benchMailboxes{},
		Settings:   func(context.Context) (session.Settings, error) { return session.Settings{TenantTokens: true}, nil },
		Now:        b.clock.Load,
		Log:        zap.NewNop(),
	})
	b.sessions = &benchSessions{Sessions: sessions}
	b.Service = New(Deps{
		DB:         db,
		Programs:   store.NewPrograms(db),
		Words:      store.NewProgramWords(db),
		Asks:       store.NewProgramAsks(db),
		Requests:   store.NewProgramRequests(db),
		Grants:     store.NewProgramGrants(db),
		Tokens:     store.NewProgramTokens(db),
		Assertions: store.NewProgramAssertions(db),
		Services:   store.NewResourceServers(db),
		Clients:    store.NewOIDCClients(db),
		Apps:       store.NewApps(db),

		Projects: benchProjects{db: db, own: project},
		Rules:    benchRules{rules: store.NewTenantRules(db), tenants: store.NewTenants(db)},
		Sessions: b.sessions,
		Events:   b.wrote,
		Teller:   benchTeller{wrote: b.wrote},
		Looks:    benchLooks{looks: store.NewTenantLooks(db)},

		Visitors:      sessions,
		People:        benchPeople{users: store.NewUsers(db)},
		NonHumans:     store.NewNonHumanAccounts(db),
		NonHumanDoors: store.NewNonHumanDoors(db),
		Groups:        store.NewGroups(db),
		Holds:         store.NewSessions(db),
		Places:        store.NewMemberships(db),
		AppLines:      b.apps,
		Documents:     b.hosts,
		Origins:       benchPages{},
		Signer: jwttest.NewSigner(t, "key-"+identity.NewID(), jwttest.Options{
			Now: func() time.Time { return time.UnixMilli(b.clock.Load()) },
		}),
		Network: benchLets{},
		Asked:   benchLets{},
		Typed:   benchLets{},
		Meters:  meters,

		Limits: Limits{Services: 64, Waiting: 32, Unused: 1000},
		Now:    b.clock.Load,
		Log:    zap.New(core),
	})
	return b, identity.WithProject(ctx, project)
}

// second returns another server on the same database and clock: it shares no memory with the first.
func (b *bench) second() *Service {
	return New(b.d)
}

// ways returns ctx with other settings of the project. The one of ctx stays as it was.
func (b *bench) ways(ctx context.Context, change func(ways *identity.ProjectWays)) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways.Allowed = slices.Clone(project.Ways.Allowed)
	project.Ways.AdminsMayChange = slices.Clone(project.Ways.AdminsMayChange)
	project.Ways.DefaultRule = slices.Clone(project.Ways.DefaultRule)
	project.Ways.Programs.KnownBy = slices.Clone(project.Ways.Programs.KnownBy)
	change(&project.Ways)
	return identity.WithProject(ctx, project)
}

// exec runs one statement that a test needs and no store has.
func (b *bench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// text reads the one text a statement gives, and is empty where it gives no row.
func (b *bench) text(ctx context.Context, t *testing.T, sql string, args ...any) string {
	t.Helper()
	var found string
	err := b.db.QueryRow(ctx, sql, args...).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return ""
	}
	require.NoError(t, err)
	return found
}

// address is the id of the main address of an account, and empty for one that has none.
func (b *bench) address(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	return b.text(ctx, t, `SELECT id FROM identifiers WHERE project_id = $1 AND user_id = $2 AND is_main`,
		identity.ProjectOf(ctx).ID, userID)
}

// person adds an account with a proved address and a password, <name>@acme.example, and returns its id.
func (b *bench) person(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	now := b.now()
	user := identity.User{
		ID: identity.NewID(), Name: name, Role: identity.RoleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		PasswordHash: "a digest", CreatedAt: time.UnixMilli(now), UpdatedAt: time.UnixMilli(now),
	}
	require.NoError(t, store.NewUsers(b.db).Insert(ctx, user))
	storetest.Address(ctx, t, b.db, user.ID, name+"@acme.example", now)
	return user.ID
}

// signedIn returns ctx as the call of a person whose session has these proofs, with tenantID open, or their own space.
// With no proof it is their password, a minute ago. A proof that has no time is of that moment too, and a code in the
// mail that names no address is of their main one.
func (b *bench) signedIn(ctx context.Context, t *testing.T, userID, tenantID string, proofs ...identity.SessionProof) context.Context {
	t.Helper()
	projectID, sid, now := identity.ProjectOf(ctx).ID, identity.NewID(), b.now()
	rows := slices.Clone(proofs)
	if len(rows) == 0 {
		rows = []identity.SessionProof{{Way: identity.WayPassword}}
	}
	claims := identity.Claims{Kind: identity.ClaimPerson, Opens: identity.OpensAccount}
	for i := range rows {
		rows[i].ProjectID, rows[i].SID = projectID, sid
		if rows[i].AttemptID == "" {
			rows[i].AttemptID = identity.NewID()
		}
		if rows[i].ProvedAtMs == 0 {
			rows[i].ProvedAtMs = now - benchMinute
		}
		if rows[i].Way == identity.WayEmailCode && rows[i].IdentifierID == "" {
			rows[i].IdentifierID = b.address(ctx, t, userID)
		}
		claims.AuthTime = max(claims.AuthTime, rows[i].ProvedAtMs/1000)
	}
	require.NoError(t, store.NewSessions(b.db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: projectID, SID: sid, UserID: userID, CreatedAtMs: now - benchMinute,
	}))
	require.NoError(t, store.NewSessionProofs(b.db).Insert(ctx, rows))

	if tenantID != "" {
		place, err := store.NewMemberships(b.db).Get(ctx, projectID, tenantID, userID)
		require.NoError(t, err)
		require.NotNil(t, place, "whoever has a company open has a place in it")
		visit := identity.TenantVisit{
			ProjectID: projectID, SID: sid, TenantID: tenantID, MembershipID: place.ID,
			EnteredAtMs: now - benchMinute, LastUsedAtMs: now,
		}
		written, err := store.NewTenantVisits(b.db).Write(ctx, visit, identity.TenantVisit{})
		require.NoError(t, err)
		require.True(t, written)
		claims.Tenant, claims.TenantRole, claims.TenantDuties = tenantID, place.Role, place.Duties
	}
	caller := identity.Caller{UserID: userID, SID: sid, ProjectID: projectID, Network: benchNetwork}
	own, err := b.sessions.Sessions.Own(identity.WithCaller(ctx, caller), sid, false)
	require.NoError(t, err)
	if len(own) > 0 {
		claims.Opens = identity.OpensTenants
	}
	caller.Claims = claims
	return identity.WithCaller(ctx, caller)
}

// company adds a company with a rule, changed from the one a new company starts with, and returns its id. A second call
// for the same name changes the rule that is there, and writes it as the next version. change may be nil.
func (b *bench) company(ctx context.Context, t *testing.T, name string, change func(rule *identity.TenantRule)) string {
	t.Helper()
	project, now := identity.ProjectOf(ctx), b.now()
	rules := store.NewTenantRules(b.db)
	id := b.text(ctx, t, `SELECT id FROM tenants WHERE project_id = $1 AND name = $2`, project.ID, name)
	var rule identity.TenantRule
	if id == "" {
		id = identity.NewID()
		require.NoError(t, store.NewTenants(b.db).Add(ctx, identity.Tenant{
			ID: id, ProjectID: project.ID, Name: name, Status: "claimed", CreatedAtMs: now, UpdatedAtMs: now,
		}))
		start, err := door.Default(project.Ways, id)
		require.NoError(t, err)
		rule = start
	} else {
		found, err := rules.Of(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, found, "every company of a bench has a rule of its own")
		rule = *found
	}
	was := rule.Version
	if change != nil {
		change(&rule)
	}
	rule.ProjectID, rule.TenantID, rule.Version, rule.UpdatedAtMs = project.ID, id, was+1, now
	written, err := rules.Save(ctx, rule, was)
	require.NoError(t, err)
	require.True(t, written)
	return id
}

// place gives somebody a place in a company with a role, or changes the one they have. status is one of identity's, and
// an empty role leaves the role as it was.
func (b *bench) place(ctx context.Context, t *testing.T, tenantID, userID, role, status string) {
	t.Helper()
	projectID, now := identity.ProjectOf(ctx).ID, b.now()
	places := store.NewMemberships(b.db)
	place, err := places.Get(ctx, projectID, tenantID, userID)
	require.NoError(t, err)
	if place == nil {
		require.NotEmpty(t, role, "a new place has a role")
		added, err := places.Insert(ctx, identity.TenantMembership{
			ID: identity.NewID(), ProjectID: projectID, TenantID: tenantID, UserID: userID,
			IdentifierID: b.address(ctx, t, userID), Source: identity.ByAdding, Role: role, Status: status, Duties: []string{},
			CreatedAtMs: now, UpdatedAtMs: now,
		})
		require.NoError(t, err)
		require.True(t, added)
		return
	}
	was := place.Status
	place.Status, place.UpdatedAtMs, place.PausedReason = status, now, ""
	if role != "" {
		place.Role = role
	}
	if status == identity.PlacePaused {
		place.PausedReason = identity.PausedEnded
	}
	changed, err := places.Update(ctx, *place, was)
	require.NoError(t, err)
	require.True(t, changed)
}

// nonHuman adds a non-human identity that somebody owns, with a place in the company, or in none, and returns its id.
func (b *bench) nonHuman(ctx context.Context, t *testing.T, ownerID, tenantID string) string {
	t.Helper()
	id, now := identity.NewID(), b.now()
	require.NoError(t, store.NewNonHumanAccounts(b.db).Insert(ctx, identity.ProjectOf(ctx).ID, store.NonHumanAccount{
		ID: id, Name: "Builder " + id[:6], Role: identity.RoleMember, Status: identity.StatusActive, OwnerUserID: ownerID,
		CreatedAtMs: now, UpdatedAtMs: now,
	}))
	if tenantID != "" {
		b.place(ctx, t, tenantID, id, identity.RoleMember, identity.PlaceActive)
	}
	return id
}

// serves registers a service of the project at https://<name>.example.com with these scopes, and returns it with its
// secret. A scope that ends in ":write" changes something, and the first one is given to a program that names none. A
// second call for the same name gives the service other scopes; its secret stays.
func (b *bench) serves(ctx context.Context, t *testing.T, name string, scopes ...string) (at identity.ResourceServer, secret string) {
	t.Helper()
	project, now := identity.ProjectOf(ctx), b.now()
	has := make([]identity.ServiceScope, 0, len(scopes))
	for i, scope := range scopes {
		has = append(has, identity.ServiceScope{
			Scope:   scope,
			Labels:  map[string]string{project.Look.DefaultLanguage: "Label of " + scope},
			Changes: strings.HasSuffix(scope, ":write"), ByDefault: i == 0,
		})
	}
	raw, err := json.Marshal(has)
	require.NoError(t, err)

	// The secret comes of the project and the name, so that the second call knows it: the table has its digest alone.
	made := sha256.Sum256([]byte("the secret of " + name + " in " + project.ID))
	secret = hex.EncodeToString(made[:])
	resource := "https://" + name + ".example.com"
	b.exec(ctx, t, `
		INSERT INTO project_resource_servers (project_id, id, resource, secret_sha256, created_at_ms, secret_set_at_ms,
			name, scopes, places, non_human, revision, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, $5, $6, $7, 'both', true, 1, $5)
		ON CONFLICT (project_id, resource) DO UPDATE SET scopes = EXCLUDED.scopes, updated_at_ms = EXCLUDED.updated_at_ms,
			revision = project_resource_servers.revision + 1`,
		project.ID, identity.NewID(), resource, benchDigest(secret), now, name, raw)
	return b.service(ctx, t, resource), secret
}

// service reads a service from its table.
func (b *bench) service(ctx context.Context, t *testing.T, resource string) identity.ResourceServer {
	t.Helper()
	rows, err := b.db.Query(ctx, `
		SELECT project_id, id, resource, secret_sha256, created_at_ms, secret_set_at_ms, name, scopes, places, non_human,
			revision, updated_by, updated_at_ms
		FROM project_resource_servers WHERE project_id = $1 AND resource = $2`, identity.ProjectOf(ctx).ID, resource)
	require.NoError(t, err)
	row, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[identity.ResourceServer])
	require.NoError(t, err)
	return row
}

// benchDigest is what a table keeps of a secret.
func benchDigest(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// known adds a program that is known in one of the three ways, and returns its client id. Its answer goes to benchHere,
// and for one known by an address and for an app also to https://<name>.example.com/callback.
//
// One known by an address is at https://<name>.example.com/program.json. Its host answers for it, and it was read a
// moment ago. An app is one of the project, and acts at every service there is at this moment.
func (b *bench) known(ctx context.Context, t *testing.T, name, knownBy string) string {
	t.Helper()
	projectID, now := identity.ProjectOf(ctx).ID, b.now()
	host := name + ".example.com"
	both := []string{benchHere, "https://" + host + "/callback"}
	switch knownBy {
	case identity.ProgramByAddress:
		id := "https://" + host + "/program.json"
		b.hosts.documents[id] = document.Document{Name: name, Host: host, RedirectURIs: both, AuthMethod: AuthNone}
		b.exec(ctx, t, `
			INSERT INTO programs (project_id, client_id, known_by, name, host, redirect_uris, read_at_ms, good_until_ms, first_seen_at_ms, first_seen_from)
			VALUES ($1, $2, 'address', $3, $4, $5, $6, $7, $6, $8)`, projectID, id, name, host, both, now, now+benchGood, benchNetwork)
		return id
	case identity.ProgramByRegistration:
		id := "reg_" + identity.NewID()
		b.exec(ctx, t, `
			INSERT INTO programs (project_id, client_id, known_by, name, redirect_uris, read_at_ms, first_seen_at_ms, first_seen_from)
			VALUES ($1, $2, 'registration', $3, $4, $5, $5, $6)`, projectID, id, name, []string{benchHere}, now, benchNetwork)
		return id
	case identity.ProgramByApp:
		id := identity.NewID()
		require.NoError(t, store.NewOIDCClients(b.db).Insert(ctx, store.OIDCClient{
			ProjectID: projectID, ID: id, Name: name, Type: store.ClientPublic, RedirectURIs: both,
			PostLogoutRedirectURIs: []string{}, Scopes: []string{openID}, RequirePKCE: true,
			AccessTokenSeconds: 300, IDTokenSeconds: 300, Revision: 1, CreatedAtMs: now, UpdatedAtMs: now,
		}))
		written, err := store.NewApps(b.db).Put(ctx, identity.App{
			ProjectID: projectID, ClientID: id, Kind: "oidc", SessionSeconds: 3600, ActsAt: b.everywhere(ctx, t), UpdatedAtMs: now,
		})
		require.NoError(t, err)
		require.True(t, written)
		return id
	}
	require.FailNow(t, "a program is known in none of these ways", knownBy)
	return ""
}

// everywhere is what an app has in acts_at that may do everything at every service of now.
func (b *bench) everywhere(ctx context.Context, t *testing.T) json.RawMessage {
	t.Helper()
	rows, err := b.db.Query(ctx, `SELECT resource FROM project_resource_servers WHERE project_id = $1 ORDER BY resource`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	resources, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	reach := make([]identity.ProgramReach, 0, len(resources))
	for _, resource := range resources {
		reach = append(reach, identity.ProgramReach{Resource: resource})
	}
	raw, err := json.Marshal(reach)
	require.NoError(t, err)
	return raw
}

// begins sends a request as the program would, and returns it.
func (b *bench) begins(ctx context.Context, t *testing.T, clientID, resource string, scopes ...string) benchAsked {
	t.Helper()
	asked := benchAsked{
		ClientID: clientID, Resource: resource, Redirect: benchHere,
		Verifier: rand.Text() + rand.Text(), State: rand.Text(),
	}
	challenge := sha256.Sum256([]byte(asked.Verifier))
	page, err := b.Authorize(ctx, Ask{
		ResponseType: "code", ClientID: clientID, RedirectURI: asked.Redirect, Scope: strings.Join(scopes, " "),
		State: asked.State, Challenge: base64.RawURLEncoding.EncodeToString(challenge[:]), Method: "S256",
		Resources: []string{resource}, Network: benchNetwork,
	})
	require.NoError(t, err)
	at, err := url.Parse(page)
	require.NoError(t, err)
	asked.RequestID = at.Query().Get("request_id")
	require.NotEmpty(t, asked.RequestID, "the browser goes to the page that asks, and not to %s", page)
	return asked
}

// acts writes a grant that is live, and its tokens, as an answer and a trade leave them, and returns both. change may make
// it one of another day, of another company or of a non-human identity.
//
// It is for the caller of ctx, in the company they have open, for all scopes of the service, with the proofs of their
// session. Where clientID is empty, or change empties it, it is a token that they made by hand: Tokens has it as Access,
// and there is no Refresh.
//
// The rows go straight into the tables, so that what is tested of a grant does not hang on Answer and Trade. The access
// token is of now, and ends with the grant; where that has ended already it is good all the same, so that a test sees
// that the grant is asked.
func (b *bench) acts(ctx context.Context, t *testing.T, clientID, resource string, change ...func(grant *identity.ProgramGrant)) (identity.ProgramGrant, Tokens) {
	t.Helper()
	caller, project, now := identity.CallerOf(ctx), identity.ProjectOf(ctx), b.now()
	require.NotEmpty(t, caller.SID, "somebody is signed in, and lets the program act")
	var has []identity.ServiceScope
	require.NoError(t, json.Unmarshal(b.service(ctx, t, resource).Scopes, &has))
	scopes := make([]string, 0, len(has))
	for _, scope := range has {
		scopes = append(scopes, scope.Scope)
	}
	g := identity.ProgramGrant{
		ID: identity.NewID(), ProjectID: project.ID, UserID: caller.UserID, TenantID: caller.Claims.Tenant, ClientID: clientID,
		Resource: resource, Scopes: scopes, Proofs: b.proofs(ctx, t, caller.SID), MadeAtMs: now, MadeFrom: caller.Network,
	}
	for _, apply := range change {
		apply(&g)
	}
	if g.ClientID == "" && g.Name == "" {
		g.Name = "Build machine"
	}
	if g.ClientID == "" && g.EndsAtMs == 0 {
		g.EndsAtMs = g.MadeAtMs + byHandUsualMs
	}
	require.NoError(t, store.NewProgramGrants(b.db).Insert(ctx, g))

	kind, beginning := identity.ProgramRefresh, identity.ProgramRefreshPrefix
	if g.ClientID == "" {
		kind, beginning = identity.ProgramByHand, identity.ProgramTokenPrefix
	}
	secret := beginning + benchSecret()
	require.NoError(t, store.NewProgramTokens(b.db).Insert(ctx, identity.ProgramToken{
		SHA256: benchDigest(secret), ProjectID: project.ID, GrantID: g.ID, Kind: kind, MadeAtMs: g.MadeAtMs, ExpiresAtMs: g.EndsAtMs,
	}))
	if g.ClientID == "" {
		return g, Tokens{Access: secret, Seconds: int((g.EndsAtMs - now) / 1000), Scopes: g.Scopes}
	}
	access, seconds := b.access(ctx, t, g)
	return g, Tokens{Access: access, Seconds: seconds, Refresh: secret, Scopes: g.Scopes}
}

// benchSecret is what stands behind the beginning of a token: 256 random bits.
func benchSecret() string {
	var bits [32]byte
	_, _ = rand.Read(bits[:]) // never fails: it ends the process when the system has no randomness
	return base64.RawURLEncoding.EncodeToString(bits[:])
}

// proofs are the proofs of a session as a grant keeps them.
func (b *bench) proofs(ctx context.Context, t *testing.T, sid string) json.RawMessage {
	t.Helper()
	proved, err := store.NewSessionProofs(b.db).Of(ctx, sid)
	require.NoError(t, err)
	require.NotEmpty(t, proved, "nobody says yes who proved nothing")
	kept := make([]proof, 0, len(proved))
	for _, p := range proved {
		kept = append(kept, proof{
			IdentifierID: p.IdentifierID, CredentialID: p.CredentialID, Way: p.Way, Source: p.Source,
			TwoSteps: p.TwoSteps, ProvedAtMs: p.ProvedAtMs,
		})
	}
	raw, err := json.Marshal(kept)
	require.NoError(t, err)
	return raw
}

// access signs an access token of a grant for whoever the program acts as, with their role of now.
func (b *bench) access(ctx context.Context, t *testing.T, g identity.ProgramGrant) (token string, seconds int) {
	t.Helper()
	now := b.now()
	says := facts{Grant: g, Subject: g.UserID, Kind: identity.ClaimPerson, Scopes: g.Scopes, EndsAtMs: g.EndsAtMs}
	if g.ActsAsUserID != "" {
		says.Subject, says.Kind = g.ActsAsUserID, identity.ClaimNonHuman
	}
	if g.TenantID != "" {
		place, err := store.NewMemberships(b.db).Get(ctx, g.ProjectID, g.TenantID, says.Subject)
		require.NoError(t, err)
		if place != nil {
			says.Role, says.Duties = place.Role, place.Duties
		}
	}
	seconds = identity.ProjectOf(ctx).Ways.Programs.TokenSeconds
	if left := (g.EndsAtMs - now) / 1000; left > 0 {
		seconds = min(seconds, int(left))
	}
	token, err := b.d.Signer.SignProgramToken(ctx, accessClaims(benchOrigin, identity.NewID(), says, seconds, now))
	require.NoError(t, err)
	return token, seconds
}

// alive returns the ids of what still lives of a person's programs: grants, tokens, and requests that could be answered
// or traded. It reads the tables with one statement each, and not by the stores under test. Empty is that everything
// ended.
//
// A token lives no longer than its grant, whatever its own row still says. The id of a token is its digest in hex.
func (b *bench) alive(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	projectID, now, ids := identity.ProjectOf(ctx).ID, b.now(), []string{}
	for _, sql := range []string{
		`SELECT id FROM program_grants
		 WHERE project_id = $1 AND (user_id = $2 OR acts_as_user_id = $2) AND ended_at_ms = 0
			AND (ends_at_ms = 0 OR ends_at_ms > $3)
		 ORDER BY id`,
		`SELECT encode(token.sha256, 'hex') FROM program_tokens AS token
		 JOIN program_grants AS held ON held.id = token.grant_id AND held.project_id = token.project_id
		 WHERE token.project_id = $1 AND (held.user_id = $2 OR held.acts_as_user_id = $2) AND held.ended_at_ms = 0
			AND (token.expires_at_ms = 0 OR token.expires_at_ms > $3)
		 ORDER BY token.sha256`,
		`SELECT id FROM program_requests
		 WHERE project_id = $1 AND (user_id = $2 OR acts_as_user_id = $2) AND expires_at_ms > $3
			AND (answer = '' OR (answer = 'yes' AND traded_at_ms = 0))
		 ORDER BY id`,
	} {
		rows, err := b.db.Query(ctx, sql, projectID, userID, now)
		require.NoError(t, err)
		found, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		ids = append(ids, found...)
	}
	return ids
}

// together runs do n times at the same moment and returns the errors in their order. After a minute it fails the test,
// with what every goroutine waits for.
func together(t *testing.T, n int, do func(i int) error) []error {
	t.Helper()
	errs := make([]error, n)
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(n)
	for i := range n {
		done.Go(func() {
			ready.Done()
			<-start
			errs[i] = do(i)
		})
	}
	ready.Wait()
	close(start)

	all := make(chan struct{})
	go func() {
		done.Wait()
		close(all)
	}()
	select {
	case <-all:
	case <-time.After(time.Minute):
		stacks := make([]byte, 1<<20)
		require.FailNow(t, "they wait for each other", "%s", stacks[:runtime.Stack(stacks, true)])
	}
	return errs
}

// benchRefused fails the test unless err is a refusal with this code and reason, and returns it.
func benchRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	require.Equal(t, reason, refused.Reason)
	require.Equal(t, code, refused.Code)
	return *refused
}
