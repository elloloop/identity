package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

var errRuleFault = errors.New("the database went away")

// ruleConns is for a test that has several calls at once: each has a connection of its own.
func ruleConns(c *pgxpool.Config) { c.MaxConns = 6 }

// ruleBench is the service on the real tables, with the parts of other areas beside it. Those change the real rows
// too, so a call that is undone undoes what they did.
type ruleBench struct {
	*Service
	db       *store.DB
	names    *store.Identifiers
	clock    *atomic.Int64
	faults   *ruleFaults
	events   *ruleEvents
	teller   *ruleTeller
	apps     *ruleApps
	people   *rulePeople
	projects *ruleProjects
	children map[string]bool
	machines *rolesAdminRoles
	logs     *observer.ObservedLogs
}

// newRuleBench makes the service in a project of its own, where admins may change every field of a rule.
func newRuleBench(t *testing.T, change ...func(*pgxpool.Config)) (*ruleBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zapcore.WarnLevel)
	faults, clock, places := &ruleFaults{}, &atomic.Int64{}, store.NewMemberships(db)
	clock.Store(ruleNow)
	b := &ruleBench{
		db: db, names: store.NewIdentifiers(db), clock: clock, faults: faults, logs: logs,
		events:   &ruleEvents{lines: store.NewAuditEvents(db), faults: faults, now: clock.Load},
		teller:   &ruleTeller{faults: faults},
		apps:     &ruleApps{faults: faults},
		people:   &rulePeople{users: store.NewUsers(db), names: store.NewIdentifiers(db)},
		projects: &ruleProjects{},
		children: map[string]bool{},
		machines: &rolesAdminRoles{},
	}
	b.Service = New(Deps{
		DB: db, Tenants: store.NewTenants(db), Rules: store.NewTenantRules(db), Domains: store.NewDomains(db),
		Addresses: store.NewTenantAddresses(db), Audit: store.NewTenantAudit(db), Places: places,
		Projects: b.projects, Members: ruleMoves{db: db, faults: faults}, Passes: rulePasses{db: db, faults: faults, now: clock.Load},
		Apps: b.apps, Connections: ruleConnections{rows: store.NewSignInConnections(db)}, Events: b.events, Teller: b.teller,
		Attached: ruleAttached{logins: store.NewAttachedLogins(db), faults: faults},
		Visitors: ruleVisitors{rows: store.NewVisitors(db), now: clock.Load},
		People:   b.people, RepairsOnly: gate.RepairsOnly,
		Roles: ruleRoles{
			places: places, events: b.events, faults: faults, now: clock.Load,
			leaves: func(ctx context.Context, tenantID, userID string) error { return b.Leaves(ctx, tenantID, userID) },
		},
		Groups: store.NewGroups(db), Passwords: rulePasswords{}, Providers: ruleProviders{"google"}, Guardians: rolesGuardians{children: b.children}, AdminRoles: b.machines,
		Log: zap.New(core),
	})
	b.now = clock.Load
	return b, ruleProject(ctx)
}

// ruleProject returns ctx for the same project, with the settings of these tests and those that change them.
func ruleProject(ctx context.Context, change ...func(*identity.ProjectWays)) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways = ruleWays(func(ways *identity.ProjectWays) {
		ways.RuleTriesADay, ways.AttachedUnusedDays, ways.AdminsMayChange = 100, 90, ruleFields()
	})
	for _, by := range change {
		by(&project.Ways)
	}
	return identity.WithProject(ctx, project)
}

// ruleHuman is an account with one address and a session.
type ruleHuman struct {
	ID      string
	SID     string
	Address identity.Identifier
}

// ruleBy returns ctx for a call of one person from their session, and ruleStaff for one of the project's staff.
func ruleBy(ctx context.Context, who ruleHuman) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: who.ID, SID: who.SID, Claims: identity.Claims{Kind: identity.ClaimPerson},
	})
}

func ruleStaff(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: "staff", Staff: true, Reason: "they called us"})
}

// ruleAtOnce makes calls at the same moment and returns what each answered.
func ruleAtOnce(calls ...func() error) []error {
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

// meanwhile makes a change in a transaction, and a call while that is open. Once the call waits for it the transaction
// does what then says, and ends. It returns what the call answered.
func (b *ruleBench) meanwhile(ctx context.Context, t *testing.T, change, call func(ctx context.Context) error, then ...func(ctx context.Context) error) error {
	t.Helper()
	answered := make(chan error, 1)
	require.NoError(t, b.db.InTx(ctx, func(inside context.Context) error {
		if err := change(inside); err != nil {
			return err
		}
		var pid int32
		if err := b.db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { answered <- call(ctx) }()
		for len(answered) == 0 {
			var waits bool
			err := b.db.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
			if err != nil {
				return err
			}
			if !waits {
				continue
			}
			for _, next := range then {
				if err := next(inside); err != nil {
					return err
				}
			}
			return nil
		}
		assert.Fail(t, "the call did not wait for the change")
		return nil
	}))
	return <-answered
}

// ruleSet changes the rule a saving sends, and ruleTry makes it a try.
func ruleSet(change ...func(*identity.TenantRule)) func(*Saving) {
	return func(saving *Saving) {
		for _, by := range change {
			by(&saving.Rule)
		}
	}
}

func ruleTry(saving *Saving) { saving.TryOnly = true }

// wants is a saving of the rule a company has now, as somebody sends it who has just read it, changed by change.
func (b *ruleBench) wants(ctx context.Context, t *testing.T, tenantID string, change ...func(*Saving)) Saving {
	t.Helper()
	rule, err := b.Of(ctx, tenantID)
	require.NoError(t, err)
	saving := Saving{TenantID: tenantID, Rule: rule, ExpectedVersion: rule.Version}
	for _, by := range change {
		by(&saving)
	}
	return saving
}

// does runs a statement that a test needs and no store has.
func (b *ruleBench) does(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// company adds a company with these domains, verified 30 days ago, and returns its id. The ids are in the order of the
// names.
func (b *ruleBench) company(ctx context.Context, t *testing.T, name string, domains ...string) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	id := projectID + "-" + name
	require.NoError(t, b.d.Tenants.Add(ctx, identity.Tenant{
		ID: id, ProjectID: projectID, Name: name, Status: stateClaimed, CreatedAtMs: 1, UpdatedAtMs: 1,
	}))
	for _, domain := range domains {
		b.verified(ctx, t, id, domain)
	}
	return id
}

// verified gives a company a domain that it verified 30 days ago, changed by change.
func (b *ruleBench) verified(ctx context.Context, t *testing.T, tenantID, name string, change ...func(*identity.Domain)) identity.Domain {
	t.Helper()
	row := identity.Domain{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: name,
		VerificationMethod: byDNS, Status: domainVerified, VerifiedAtMs: ruleNow - 30*ruleDay, CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	for _, by := range change {
		by(&row)
	}
	added, err := b.d.Domains.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "the company has %s already", name)
	return row
}

// ruleGroup is a group of a company, or of the project where it is of none. Its id has the project's in it, as other
// tests have a group of that name at the same moment.
func ruleGroup(ctx context.Context, name, tenantID string) store.Group {
	projectID := identity.ProjectOf(ctx).ID
	return store.Group{
		ID: projectID + "-" + name, ProjectID: projectID, TenantID: tenantID, Name: name, CreatedAtMs: ruleNow, UpdatedAtMs: ruleNow,
	}
}

// human adds an account with a session, with an address or, where none is given, a username, and with credentials, each
// by its kind.
func (b *ruleBench) human(ctx context.Context, t *testing.T, name, address string, has ...string) ruleHuman {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	who := ruleHuman{ID: projectID + "-" + name, SID: projectID + "-" + name + "-session"}
	b.does(ctx, t, `
		INSERT INTO users (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, 'active', 1, 1)`, who.ID, projectID, name)
	if address == "" {
		username := func(row *identity.Identifier) {
			row.Kind, row.Address, row.Domain, row.ProvedAtMs = identity.KindUsername, "", "", 0
		}
		who.Address = b.address(ctx, t, who, name, username)
	} else {
		who.Address = b.address(ctx, t, who, address)
	}
	require.NoError(t, store.NewSessions(b.db).Insert(ctx, store.SessionRow{
		ID: who.SID, ProjectID: projectID, SID: who.SID, UserID: who.ID, CreatedAtMs: ruleNow - ruleDay,
	}))
	for _, kind := range has {
		b.has(ctx, t, who, kind)
	}
	return who
}

// address gives an account an address that it proved yesterday and signs in with, changed by change.
func (b *ruleBench) address(ctx context.Context, t *testing.T, who ruleHuman, address string, change ...func(*identity.Identifier)) identity.Identifier {
	t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	row := ruleAddress(identity.NewID(), address, domain)
	row.ProjectID, row.UserID, row.AddedAtMs = identity.ProjectOf(ctx).ID, who.ID, ruleNow-ruleDay
	for _, by := range change {
		by(&row)
	}
	added, err := b.names.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "somebody has %s already", address)
	return row
}

// has gives an account a credential.
func (b *ruleBench) has(ctx context.Context, t *testing.T, who ruleHuman, kind string) {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	switch kind {
	case door.HeldPassword:
		b.does(ctx, t, `UPDATE users SET password_hash = 'hash' WHERE project_id = $1 AND id = $2`, projectID, who.ID)
	case door.HeldPasskey:
		added, err := store.NewPasskeys(b.db).Insert(ctx, store.Passkey{
			ID: identity.NewID(), ProjectID: projectID, CredentialID: who.ID + "-key", UserID: who.ID, PublicKey: "key", CreatedAtMs: 1,
		})
		require.NoError(t, err)
		require.True(t, added)
	case door.HeldAuthenticator:
		b.does(ctx, t, `
			INSERT INTO totp_secrets (id, project_id, user_id, secret_encrypted, verified, created_at_ms)
			VALUES ($1, $2, $3, 'secret', true, 1)`, identity.NewID(), projectID, who.ID)
	default:
		require.Fail(t, "no test gives anybody this", kind)
	}
}

// proves writes that somebody proved ways in their session a second ago.
func (b *ruleBench) proves(ctx context.Context, t *testing.T, who ruleHuman, ways ...string) {
	t.Helper()
	proofs := make([]identity.SessionProof, 0, len(ways))
	for _, way := range ways {
		proof := identity.SessionProof{
			ProjectID: identity.ProjectOf(ctx).ID, SID: who.SID, AttemptID: identity.NewID(), Way: way, ProvedAtMs: b.now() - 1000,
		}
		switch way {
		case identity.WayPasskey:
			proof.CredentialID, proof.TwoSteps = who.ID+"-key", true
		case identity.WayEmailCode, identity.WayCompany:
			proof.IdentifierID = who.Address.ID
		}
		proofs = append(proofs, proof)
	}
	require.NoError(t, store.NewSessionProofs(b.db).Insert(ctx, proofs))
}

// joins gives somebody a place that hangs on their address, changed by change.
func (b *ruleBench) joins(ctx context.Context, t *testing.T, tenantID string, who ruleHuman, role string, change ...func(*identity.TenantMembership)) {
	t.Helper()
	require.NoError(t, b.joinsNow(ctx, tenantID, who, role, change...))
}

// joinsNow is joins for a place that is added beside another call, whose error the test reads itself.
func (b *ruleBench) joinsNow(ctx context.Context, tenantID string, who ruleHuman, role string, change ...func(*identity.TenantMembership)) error {
	row := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: who.ID,
		IdentifierID: who.Address.ID, Source: identity.ByAdding, Role: role, Status: identity.PlaceActive,
		CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	for _, by := range change {
		by(&row)
	}
	added, err := b.d.Places.Insert(ctx, row)
	if err == nil && !added {
		return errors.New("they have a place in the company already")
	}
	return err
}

// belongs adds somebody with an address at Acme and a place there.
func (b *ruleBench) belongs(ctx context.Context, t *testing.T, tenantID, name, role string, has ...string) ruleHuman {
	t.Helper()
	who := b.human(ctx, t, name, name+"@acme.example", has...)
	b.joins(ctx, t, tenantID, who, role)
	return who
}

// acme adds a company with one domain, and alice, who owns it and proved their address in this session. It returns ctx
// for their calls.
func (b *ruleBench) acme(ctx context.Context, t *testing.T, has ...string) (byAlice context.Context, tenantID string, alice ruleHuman) {
	t.Helper()
	tenantID = b.company(ctx, t, "acme", "acme.example")
	alice = b.belongs(ctx, t, tenantID, "alice", identity.RoleOwner, has...)
	b.proves(ctx, t, alice, identity.WayEmailCode)
	return ruleBy(ctx, alice), tenantID, alice
}

// place returns somebody's place in a company as it is now. It has to be there.
func (b *ruleBench) place(ctx context.Context, t *testing.T, tenantID string, who ruleHuman) identity.TenantMembership {
	t.Helper()
	row, err := b.d.Places.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, who.ID)
	require.NoError(t, err)
	require.NotNil(t, row, "the place is gone")
	return *row
}

// changes writes a place in another way, whatever a rule says.
func (b *ruleBench) changes(ctx context.Context, t *testing.T, tenantID string, who ruleHuman, change func(*identity.TenantMembership)) {
	t.Helper()
	row := b.place(ctx, t, tenantID, who)
	was := row.Status
	change(&row)
	written, err := b.d.Places.Update(ctx, row, was)
	require.NoError(t, err)
	require.True(t, written)
}

func ruleStands(status string) func(*identity.TenantMembership) {
	return func(row *identity.TenantMembership) { row.Status = status }
}

func ruleRole(role string) func(*identity.TenantMembership) {
	return func(row *identity.TenantMembership) { row.Role = role }
}

// keeps gives a company a rule of its own at version 1, that lets admins change every field.
func (b *ruleBench) keeps(ctx context.Context, t *testing.T, tenantID string, change ...func(*identity.TenantRule)) {
	t.Helper()
	rule := ruleOf(change...)
	rule.ProjectID, rule.TenantID, rule.Version = identity.ProjectOf(ctx).ID, tenantID, 1
	rule.UpdatedBy, rule.UpdatedAtMs = "somebody", ruleNow-ruleDay
	if rule.AdminsMayChange == nil {
		rule.AdminsMayChange = ruleFields()
	}
	written, err := b.d.Rules.Save(ctx, rule, 0)
	require.NoError(t, err)
	require.True(t, written, "the company has a rule already")
}

func rulePast(who ...ruleHuman) func(*identity.TenantRule) {
	return func(rule *identity.TenantRule) { rule.BreakGlassUserIDs = ruleIDs(who...) }
}

func ruleIDs(who ...ruleHuman) []string {
	ids := make([]string, len(who))
	for i, human := range who {
		ids[i] = human.ID
	}
	return ids
}

// signsIn gives a company a sign-in of its own in some state, for one domain or, where that is empty, for all others.
func (b *ruleBench) signsIn(ctx context.Context, t *testing.T, tenantID, state, domainID string) identity.SignInConnection {
	t.Helper()
	row := identity.SignInConnection{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Name: "Sign-in", Protocol: "oidc",
		Settings: ruleRaw(`{}`), State: state, DomainID: domainID, Version: 1, CreatedBy: "somebody", CreatedAtMs: 1,
	}
	added, err := store.NewSignInConnections(b.db).Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row
}

// attaches gives an account a phone or an address of their own that signs in to it for a company.
func (b *ruleBench) attaches(ctx context.Context, t *testing.T, tenantID string, who ruleHuman, kind, value string) {
	t.Helper()
	added, err := store.NewAttachedLogins(b.db).Insert(ctx, identity.AttachedLogin{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: who.ID,
		Kind: kind, Value: value, AddedAtMs: ruleNow - ruleDay, LastUsedAtMs: ruleNow - ruleDay,
	})
	require.NoError(t, err)
	require.True(t, added)
}

// attached returns the phones and addresses that sign in for a company, in their order.
func (b *ruleBench) attached(ctx context.Context, t *testing.T, tenantID string) []string {
	t.Helper()
	return b.reads(ctx, t, `SELECT value FROM attached_logins WHERE project_id = $1 AND tenant_id = $2 ORDER BY value`, tenantID)
}

// hasAppPassword gives an address a password for an app, and appPasswords returns the names of those that still work.
func (b *ruleBench) hasAppPassword(ctx context.Context, t *testing.T, by identity.Identifier, name string) {
	t.Helper()
	b.does(ctx, t, `
		INSERT INTO app_passwords (id, project_id, user_id, identifier_id, name, resource, secret_sha256, created_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'mail', '\x01', 1)`, identity.NewID(), by.ProjectID, by.UserID, by.ID, name)
}

func (b *ruleBench) appPasswords(ctx context.Context, t *testing.T) []string {
	t.Helper()
	return b.reads(ctx, t, `SELECT name FROM app_passwords WHERE project_id = $1 AND ended_at_ms = 0 ORDER BY name`)
}

// reads returns texts of the project's rows. $1 is the project.
func (b *ruleBench) reads(ctx context.Context, t *testing.T, sql string, args ...any) []string {
	t.Helper()
	rows, err := b.db.Query(ctx, sql, slices.Concat([]any{identity.ProjectOf(ctx).ID}, args)...)
	require.NoError(t, err)
	texts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return texts
}

// everything returns every row that a saved rule could change, so that a test can say none did.
func (b *ruleBench) everything(ctx context.Context, t *testing.T) []string {
	t.Helper()
	return b.reads(ctx, t, `
		SELECT 'company ' || r::text AS found FROM tenants AS r WHERE r.project_id = $1
		UNION ALL SELECT 'rule ' || r::text FROM tenant_rules AS r WHERE r.project_id = $1
		UNION ALL SELECT 'place ' || r::text FROM tenant_memberships AS r WHERE r.project_id = $1
		UNION ALL SELECT 'attached ' || r::text FROM attached_logins AS r WHERE r.project_id = $1
		UNION ALL SELECT 'app password ' || r::text FROM app_passwords AS r WHERE r.project_id = $1
		UNION ALL SELECT 'connection ' || r::text FROM sign_in_connections AS r WHERE r.project_id = $1
		UNION ALL SELECT 'account ' || r::text FROM users AS r WHERE r.project_id = $1
		UNION ALL SELECT 'session ' || r::text FROM sessions AS r WHERE r.project_id = $1
		UNION ALL SELECT 'line ' || r::text FROM audit_events AS r WHERE r.project_id = $1
		ORDER BY found`)
}

// quiet asserts that a call told nobody anything and wrote no line.
func (b *ruleBench) quiet(t *testing.T) {
	t.Helper()
	events, lines := b.events.taken()
	assert.Empty(t, events)
	assert.Empty(t, lines)
	assert.Empty(t, b.teller.taken())
	assert.Empty(t, b.apps.taken())
}

// ruleFaults makes one step of another part fail: an event or a line by its type, anything else by the word its part
// asks for.
type ruleFaults struct{ at string }

func (f *ruleFaults) of(step string) error {
	if f.at == step {
		return errRuleFault
	}
	return nil
}

// ruleWrote is a line of the audit list without its id, its project and its time.
type ruleWrote struct{ What, TenantID, By, Target, Details string }

// ruleEvents keeps what is told and written down, once the call that did it is kept. The lines are in the table too.
type ruleEvents struct {
	identity.Events
	lines  *store.AuditEvents
	faults *ruleFaults
	now    func() int64

	mu    sync.Mutex
	told  []identity.Event
	wrote []ruleWrote
}

func (e *ruleEvents) Write(ctx context.Context, events ...identity.Event) error {
	if !store.Inside(ctx) {
		return errors.New("an event outside the transaction of its change")
	}
	for _, event := range events {
		if err := e.faults.of(event.Type); err != nil {
			return err
		}
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.told = append(e.told, events...)
	})
	return nil
}

func (e *ruleEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if !store.Inside(ctx) {
		return errors.New("a line outside the transaction of its change")
	}
	rows, wrote := slices.Clone(lines), make([]ruleWrote, len(lines))
	for i := range rows {
		row := &rows[i]
		if err := e.faults.of(row.EventType); err != nil {
			return err
		}
		if !row.Success {
			return errors.New("a line that says nothing was done")
		}
		if row.Details == nil {
			row.Details = json.RawMessage(`{}`)
		}
		row.ID, row.ProjectID, row.OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, e.now()
		row.Actor = identity.CallerOf(ctx).By()
		wrote[i] = ruleWrote{row.EventType, row.TenantID, row.Actor, row.Target, string(row.Details)}
	}
	if err := e.lines.Insert(ctx, rows); err != nil {
		return err
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.wrote = append(e.wrote, wrote...)
	})
	return nil
}

// taken returns what was told and written down since it was last asked.
func (e *ruleEvents) taken() (told []identity.Event, wrote []ruleWrote) {
	e.mu.Lock()
	defer e.mu.Unlock()
	told, wrote = e.told, e.wrote
	e.told, e.wrote = nil, nil
	return told, wrote
}

// ruleLetter is a message to one person.
type ruleLetter struct {
	Kind  string
	About identity.Told
}

// ruleTeller keeps the messages of the calls that are kept.
type ruleTeller struct {
	identity.Teller
	faults *ruleFaults

	mu      sync.Mutex
	letters []ruleLetter
}

func (r *ruleTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	if !store.Inside(ctx) {
		return errors.New("a message outside the transaction of its change")
	}
	store.After(ctx, func(context.Context) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.letters = append(r.letters, ruleLetter{kind, about})
	})
	return r.faults.of(kind)
}

func (r *ruleTeller) taken() []ruleLetter {
	r.mu.Lock()
	defer r.mu.Unlock()
	letters := r.letters
	r.letters = nil
	return letters
}

// ruleEnded is a question to end app sessions, and why.
type ruleEnded struct {
	Which identity.Which
	Why   string
}

// ruleApps keeps which app sessions the calls that are kept ended.
type ruleApps struct {
	identity.Apps
	faults *ruleFaults

	mu    sync.Mutex
	ended []ruleEnded
}

func (r *ruleApps) End(ctx context.Context, which identity.Which, why string) (int, error) {
	store.After(ctx, func(context.Context) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.ended = append(r.ended, ruleEnded{which, why})
	})
	return 1, r.faults.of("end_apps")
}

func (r *ruleApps) taken() []ruleEnded {
	r.mu.Lock()
	defer r.mu.Unlock()
	ended := r.ended
	r.ended = nil
	return ended
}

// ruleMoves pauses places and brings them back in the real rows. It leaves the last owner of a company, as the
// members' part does.
type ruleMoves struct {
	identity.Members
	db     *store.DB
	faults *ruleFaults
}

func (r ruleMoves) Pause(ctx context.Context, which identity.Places, why string) (int, error) {
	if err := r.faults.of("pause"); err != nil {
		return 0, err
	}
	tag, err := r.db.Exec(ctx, `
		UPDATE tenant_memberships AS m SET status = 'paused', paused_reason = $5
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.user_id = $3 AND m.identifier_id = $4 AND m.status = 'active'
			AND (m.role <> 'owner' OR EXISTS (
				SELECT 1 FROM tenant_memberships AS other
				WHERE other.project_id = $1 AND other.tenant_id = $2 AND other.user_id <> $3
					AND other.role = 'owner' AND other.status = 'active'))`,
		identity.ProjectOf(ctx).ID, which.TenantID, which.UserID, which.IdentifierID, why)
	return int(tag.RowsAffected()), err
}

func (r ruleMoves) Restore(ctx context.Context, which identity.Places, why string) (int, error) {
	if err := r.faults.of("restore"); err != nil {
		return 0, err
	}
	tag, err := r.db.Exec(ctx, `
		UPDATE tenant_memberships SET status = 'active', paused_reason = ''
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3 AND identifier_id = $4
			AND status = 'paused' AND paused_reason = $5`,
		identity.ProjectOf(ctx).ID, which.TenantID, which.UserID, which.IdentifierID, why)
	return int(tag.RowsAffected()), err
}

// rulePasses ends the app passwords of the addresses on a company's domains.
type rulePasses struct {
	identity.AppPasswords
	db     *store.DB
	faults *ruleFaults
	now    func() int64
}

func (r rulePasses) EndIn(ctx context.Context, tenantID string) (int, error) {
	if err := r.faults.of("end_passwords"); err != nil {
		return 0, err
	}
	tag, err := r.db.Exec(ctx, `
		UPDATE app_passwords AS p SET ended_at_ms = $3
		FROM identifiers AS i, domains AS d
		WHERE p.project_id = $1 AND p.ended_at_ms = 0 AND i.project_id = $1 AND i.id = p.identifier_id
			AND d.project_id = $1 AND d.tenant_id = $2 AND d.domain = i.domain AND d.status = 'verified'`,
		identity.ProjectOf(ctx).ID, tenantID, r.now())
	return int(tag.RowsAffected()), err
}

// ruleAttached counts and deletes the phones and addresses that sign in for a company.
type ruleAttached struct {
	Attached
	logins *store.AttachedLogins
	faults *ruleFaults
}

func (r ruleAttached) Count(ctx context.Context, which identity.Dropped) (int, error) {
	return r.logins.Count(ctx, which, 0)
}

func (r ruleAttached) Drop(ctx context.Context, which identity.Dropped) (int, error) {
	if err := r.faults.of("drop"); err != nil {
		return 0, err
	}
	gone, err := r.logins.Delete(ctx, which, 0)
	return len(gone), err
}

// ruleConnections reads a company's own sign-ins.
type ruleConnections struct {
	identity.Connections
	rows *store.SignInConnections
}

func (r ruleConnections) Of(ctx context.Context, tenantID string) ([]identity.SignInConnection, error) {
	return r.rows.Of(ctx, tenantID)
}

// ruleVisitors reads people at a company's door from the real rows, and fills in what no table holds.
type ruleVisitors struct {
	Visitors
	rows *store.Visitors
	now  func() int64
}

func (r ruleVisitors) OfTenant(ctx context.Context, tenantID string, on []identity.SignInConnection) ([]identity.Visitor, error) {
	rows, err := r.rows.InTenant(ctx, tenantID, "", 1000)
	if err != nil {
		return nil, err
	}
	return r.whole(ctx, rows, func(v *store.Visiting) {
		v.Connections = maps.Clone(v.Connections)
		for _, name := range v.Identifiers {
			if v.ControlledBy[name.ID] != tenantID {
				continue
			}
			delete(v.Connections, name.ID)
			for _, connection := range on {
				if connection.DomainID == "" || connection.DomainID == v.DomainIDs[name.ID] {
					v.Connections[name.ID] = connection.ID
				}
			}
		}
	})
}

func (r ruleVisitors) OfPlaces(ctx context.Context, membershipIDs ...string) ([]identity.Visitor, error) {
	rows, err := r.rows.AtPlaces(ctx, membershipIDs)
	if err != nil {
		return nil, err
	}
	return r.whole(ctx, rows, func(*store.Visiting) {})
}

func (r ruleVisitors) OfSession(ctx context.Context, sid, tenantID string) (*identity.Visitor, error) {
	row, err := r.rows.At(ctx, sid, tenantID)
	if err != nil || row == nil || row.Membership.ID == "" {
		return nil, err
	}
	visitors, err := r.whole(ctx, []store.Visiting{*row}, func(*store.Visiting) {})
	if err != nil {
		return nil, err
	}
	return &visitors[0], nil
}

func (r ruleVisitors) whole(ctx context.Context, rows []store.Visiting, change func(*store.Visiting)) ([]identity.Visitor, error) {
	ways, visitors := identity.ProjectOf(ctx).Ways, make([]identity.Visitor, 0, len(rows))
	for _, v := range rows {
		change(&v)
		v.Project, v.Network, v.NowMs = ways, identity.CallerOf(ctx).Network, r.now()
		v.Kind = identity.ClaimPerson
		if v.Account.Kind == identity.UserKindNonHuman {
			v.Kind = identity.ClaimNonHuman
		}
		var err error
		if v.Rule.Version == 0 {
			if v.Rule, err = door.Default(ways, v.Tenant.ID); err != nil {
				return nil, err
			}
		}
		controllers := make(map[string]identity.TenantRule, len(v.ControllerRules))
		for tenantID, rule := range v.ControllerRules {
			if rule.Version == 0 {
				if rule, err = door.Default(ways, tenantID); err != nil {
					return nil, err
				}
			}
			controllers[tenantID] = rule
		}
		v.ControllerRules = controllers
		if err := door.Check(v.Visitor); err != nil {
			return nil, err
		}
		visitors = append(visitors, v.Visitor)
	}
	return visitors, nil
}

// ruleRoles gives roles in the real rows as the members' part does: it keeps an owner in every company, and says when
// somebody is one no more.
type ruleRoles struct {
	Roles
	places *store.Memberships
	events *ruleEvents
	leaves func(ctx context.Context, tenantID, userID string) error
	faults *ruleFaults
	now    func() int64
}

func (r ruleRoles) SetRole(ctx context.Context, tenantID, userID, role string, duties []string) (identity.TenantMembership, error) {
	projectID := identity.ProjectOf(ctx).ID
	rows, err := r.places.Lock(ctx, projectID, identity.Places{TenantID: tenantID, UserID: userID})
	if err != nil {
		return identity.TenantMembership{}, err
	}
	if len(rows) == 0 {
		return identity.TenantMembership{}, identity.Refuse(connect.CodeNotFound, refusal.MemberUnknown, "nobody has this place")
	}
	row := rows[0]
	if row.Role == role && slices.Equal(row.Duties, duties) {
		return row, nil
	}
	wasOwner := row.Role == identity.RoleOwner
	if wasOwner {
		owners, err := r.places.Owners(ctx, projectID, tenantID, r.now())
		if err != nil {
			return identity.TenantMembership{}, err
		}
		if slices.Equal(owners, []string{userID}) {
			return identity.TenantMembership{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.MemberLastOwner, "they are the last owner")
		}
	}
	row.Role, row.Duties, row.RoleGrantedBy, row.UpdatedAtMs = role, duties, identity.CallerOf(ctx).By(), r.now()
	if _, err := r.places.Update(ctx, row, row.Status); err != nil {
		return identity.TenantMembership{}, err
	}
	if wasOwner {
		if err := r.leaves(ctx, tenantID, userID); err != nil {
			return identity.TenantMembership{}, err
		}
	}
	return row, r.events.Audit(ctx, identity.AuditEvent{
		EventType: "member_changed", TenantID: tenantID, Target: userID, Success: true,
	})
}

func (r ruleRoles) Member(ctx context.Context, tenantID, userID string) (store.Member, error) {
	members, err := r.places.List(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	if err != nil {
		return store.Member{}, err
	}
	if len(members) == 0 {
		return store.Member{}, identity.Refuse(connect.CodeNotFound, refusal.MemberUnknown, "nobody has this place")
	}
	return members[0], nil
}

func (r ruleRoles) GuestsEnd(ctx context.Context, tenantID string, days int32) (int, error) {
	if err := r.faults.of("guests_end"); err != nil {
		return 0, err
	}
	return r.places.SetGuestEnds(ctx, identity.ProjectOf(ctx).ID, tenantID, days, r.now())
}

// rulePeople reads and locks the real accounts. meanwhile is called once, when accounts are about to be locked.
type rulePeople struct {
	People
	users     *store.Users
	names     *store.Identifiers
	meanwhile func() error
}

func (r *rulePeople) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if call := r.meanwhile; call != nil {
		r.meanwhile = nil
		if err := call(); err != nil {
			return nil, err
		}
	}
	return r.users.Lock(ctx, userIDs...)
}

func (r *rulePeople) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	return r.names.Of(ctx, userID)
}

// ruleProjects holds the settings of a project. Where change is set they were changed since the call began.
type ruleProjects struct {
	identity.Projects
	change func(*identity.ProjectWays)
}

func (r *ruleProjects) Hold(ctx context.Context) (context.Context, error) {
	if r.change == nil {
		return ctx, nil
	}
	project := identity.ProjectOf(ctx)
	r.change(&project.Ways)
	return identity.WithProject(ctx, project), nil
}

type rulePasswords struct{}

func (rulePasswords) MinLength(context.Context) (int32, error) { return ruleFloor, nil }

type ruleProviders []string

func (r ruleProviders) Offered(context.Context) ([]string, error) { return r, nil }

// rolesGuardians says who is a child in somebody's care.
type rolesGuardians struct {
	identity.Guardians
	children map[string]bool
}

func (r rolesGuardians) Managed(_ context.Context, userID string) (bool, error) {
	return r.children[userID], nil
}

// rolesAdminRoles says whether the project lets a non-human identity be an admin.
type rolesAdminRoles struct{ nonHumans bool }

func (r *rolesAdminRoles) NonHumans(context.Context) (bool, error) { return r.nonHumans, nil }
