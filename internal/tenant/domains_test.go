package tenant

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// domainsNow is the time in the tests of domains.
const domainsNow = int64(1_800_000_000_000)

var (
	errDomainsFault     = errors.New("the database went away")
	errDomainsNotTheirs = errors.New("the address is not the company's")
)

// domainsConns is for a test that has several calls at once: each has a connection of its own.
func domainsConns(c *pgxpool.Config) { c.MaxConns = 6 }

// domainsBench is the service on the real tables, with a name server of its own and the parts of other areas beside it.
// Those change the real rows too, so a call that is undone undoes what they did.
type domainsBench struct {
	*Service
	db          *store.DB
	people      *domainsPeople
	events      *domainsEvents
	records     *domainsRecords
	connections *domainsConnections
	attached    *domainsAttached
	leaving     *domainsLeaving
	projects    *domainsProjects
	children    map[string]bool
	logs        *observer.ObservedLogs

	// limits are the host's, and limitsFailed is why they cannot be read.
	limits       Limits
	limitsFailed error
}

// newDomainsBench makes the service in a project of its own, where companies prove their domains themselves, and one
// that more than two people outside it use waits for staff. alice makes the calls.
func newDomainsBench(t *testing.T, change ...func(*pgxpool.Config)) (*domainsBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zapcore.WarnLevel)
	domains := store.NewDomains(db)
	b := &domainsBench{
		db: db, logs: logs, records: newDomainsRecords(),
		people:      &domainsPeople{db: db, users: store.NewUsers(db), names: store.NewIdentifiers(db)},
		events:      &domainsEvents{lines: store.NewAuditEvents(db)},
		connections: &domainsConnections{domains: domains},
		attached:    &domainsAttached{domains: domains},
		leaving:     &domainsLeaving{db: db, domains: domains},
		projects:    &domainsProjects{rows: store.NewProjects(db)},
		children:    map[string]bool{},
		limits:      Limits{AttemptsMost: 1000, AttemptsWindowMs: 86_400_000, LookupMs: 60_000},
	}
	b.Service = New(Deps{
		DB: db, Tenants: store.NewTenants(db), Rules: store.NewTenantRules(db), Domains: domains,
		Attempts: store.NewDomainAttempts(db), Addresses: store.NewTenantAddresses(db), Audit: store.NewTenantAudit(db),
		Places: store.NewMemberships(db), Invitations: store.NewTenantInvitations(db), Members: &domainsMembers{db: db},
		Projects: b.projects,
		Leaving:  b.leaving, Connections: b.connections, Guardians: rolesGuardians{children: b.children},
		Events: b.events, Attached: b.attached, People: b.people, Records: b.records, PublicMail: domainsMail{"mail.example"},
		Limits: func(context.Context) (Limits, error) { return b.limits, b.limitsFailed }, Log: zap.New(core),
	})
	b.now = func() int64 { return domainsNow }
	ctx = domainsWays(ctx, func(ways *identity.ProjectWays) {
		ways.DomainsVerifiedBy, ways.DomainAddressesBeforeStaff = "companies", 2
	})
	return b, domainsBy(ctx, b.account(ctx, t, "alice"))
}

// domainsWays returns ctx for the same project with other settings.
func domainsWays(ctx context.Context, change func(*identity.ProjectWays)) context.Context {
	project := identity.ProjectOf(ctx)
	change(&project.Ways)
	return identity.WithProject(ctx, project)
}

// domainsBy returns ctx for a call of one person, and domainsStaff for one of the project's staff.
func domainsBy(ctx context.Context, userID string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, Claims: identity.Claims{Kind: identity.ClaimPerson}})
}

func domainsStaff(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: "staff", Staff: true, Reason: "they called us"})
}

// domainsAtOnce makes calls at the same moment and returns what each answered.
func domainsAtOnce(calls ...func() error) []error {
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

// domainsRefused checks that a call was refused in this way and returns the refusal.
func domainsRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	return *refused
}

// meanwhile makes a change in a transaction, and a call while that is open. The transaction ends once the call waits
// for it. It returns what the call answered.
func (b *domainsBench) meanwhile(ctx context.Context, t *testing.T, change, call func(ctx context.Context) error) error {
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
			if err != nil || waits {
				return err
			}
		}
		assert.Fail(t, "the call did not wait for the change")
		return nil
	}))
	return <-answered
}

// company adds a company that somebody claimed, and companyIn one in another state. Both return its id.
func (b *domainsBench) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	return b.companyIn(ctx, t, name, stateClaimed)
}

func (b *domainsBench) companyIn(ctx context.Context, t *testing.T, name, status string) string {
	t.Helper()
	id := identity.NewID()
	_, err := b.db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', $4, 1, 1)`, id, identity.ProjectOf(ctx).ID, name, status)
	require.NoError(t, err)
	return id
}

// has gives a company a domain in some state, added at 1000 and changed by change.
func (b *domainsBench) has(ctx context.Context, t *testing.T, tenantID, name, status string, change ...func(*identity.Domain)) identity.Domain {
	t.Helper()
	row := identity.Domain{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: name,
		VerificationMethod: byDNS, Status: status, CreatedAtMs: 1000, UpdatedAtMs: 1000,
	}
	if status == domainVerified {
		row.VerifiedAtMs = 2000
	}
	for _, c := range change {
		c(&row)
	}
	added, err := b.d.Domains.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "the company has %s already", name)
	return row
}

func domainsAliasOf(main identity.Domain) func(*identity.Domain) {
	return func(row *identity.Domain) { row.AliasOfDomainID = main.ID }
}

func domainsMethod(method string) func(*identity.Domain) {
	return func(row *identity.Domain) { row.VerificationMethod = method }
}

// row returns a domain as it is now. It has to be there.
func (b *domainsBench) row(ctx context.Context, t *testing.T, id string) identity.Domain {
	t.Helper()
	row, err := b.d.Domains.ByID(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, row, "the domain is gone")
	return *row
}

// publishes makes the owner of a domain's name publish the record that names the company of d.
func (b *domainsBench) publishes(d identity.Domain) {
	b.records.publish(recordOf(d.ProjectID, d.TenantID, d.Domain))
}

// account adds an account of the project and returns its id.
func (b *domainsBench) account(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	id := projectID + "-" + name
	_, err := b.db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, 'active', 1, 1)`, id, projectID, name)
	require.NoError(t, err)
	return id
}

// address gives an account an address it proved and signs in with, changed by change.
func (b *domainsBench) address(ctx context.Context, t *testing.T, userID, address string, change ...func(*identity.Identifier)) identity.Identifier {
	t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: identity.KindEmail,
		Value: address, Address: address, Domain: domain, Use: identity.ForSignIn, State: identity.IdentifierActive,
		AddedAtMs: 1, ProvedAtMs: 1,
	}
	for _, c := range change {
		c(&row)
	}
	added, err := b.people.names.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "somebody has %s already", address)
	return row
}

// domainsKept makes an identifier one that is kept under another value than the address that was typed.
func domainsKept(value string) func(*identity.Identifier) {
	return func(row *identity.Identifier) { row.Value = value }
}

// person adds an account with one address.
func (b *domainsBench) person(ctx context.Context, t *testing.T, name, address string) (userID string, by identity.Identifier) {
	t.Helper()
	userID = b.account(ctx, t, name)
	return userID, b.address(ctx, t, userID, address)
}

// place gives an account a place that hangs on one of its identifiers.
func (b *domainsBench) place(ctx context.Context, t *testing.T, tenantID string, by identity.Identifier, role, status string) {
	t.Helper()
	_, err := b.db.Exec(ctx, `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'added', $6, $7, 1, 1)`,
		identity.NewID(), identity.ProjectOf(ctx).ID, tenantID, by.UserID, by.ID, role, status)
	require.NoError(t, err)
}

// placeOf returns the role, the state and the identifier of a place, one after the other, or nothing where there is
// none.
func (b *domainsBench) placeOf(ctx context.Context, t *testing.T, tenantID, userID string) string {
	t.Helper()
	var place string
	err := b.db.QueryRow(ctx, `
		SELECT role || ' ' || status || ' ' || identifier_id FROM tenant_memberships
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID).Scan(&place)
	if !errors.Is(err, pgx.ErrNoRows) {
		require.NoError(t, err)
	}
	return place
}

// names returns the live names of an account, each as the value it is kept by, with the address that was typed where
// that is another.
func (b *domainsBench) names(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	rows, err := b.people.names.Of(ctx, userID)
	require.NoError(t, err)
	names := make([]string, len(rows))
	for i, row := range rows {
		names[i] = row.Value
		if row.Address != row.Value {
			names[i] += " typed " + row.Address
		}
	}
	slices.Sort(names)
	return names
}

func (b *domainsBench) attempts(ctx context.Context, t *testing.T, tenantID string) int {
	t.Helper()
	var n int
	require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM domain_attempts WHERE project_id = $1 AND tenant_id = $2`,
		identity.ProjectOf(ctx).ID, tenantID).Scan(&n))
	return n
}

// domainsTold is an event about a domain as domainsEvents.taken returns it, domainsWrote a line about one, and
// domainsStaffDid the line that has a company told that staff did it.
func domainsTold(eventType string, d identity.Domain) string {
	return eventType + " " + d.TenantID + " " + d.Domain
}

func domainsWrote(d identity.Domain, details string) string {
	return "domain_changed " + d.TenantID + " " + d.ID + " " + details
}

func domainsStaffDid(d identity.Domain) string {
	return "staff_change " + d.TenantID + " " + d.ID + ` {"what":"domain_changed","reason":"they called us"}`
}

// domainsEvents keeps what is told and written down, once the call that did it is kept. The lines are in the audit list
// too. With err set it keeps nothing.
type domainsEvents struct {
	identity.Events
	lines *store.AuditEvents

	mu    sync.Mutex
	count int
	said  []string
	by    []identity.Caller // who was calling at each of said
	moved []string          // what the lines say was changed, which said leaves out
	err   error
}

func (e *domainsEvents) Write(ctx context.Context, events ...identity.Event) error {
	if e.err != nil {
		return e.err
	}
	if !store.Inside(ctx) {
		return errors.New("an event outside the transaction of its change")
	}
	for _, event := range events {
		e.keep(ctx, strings.TrimSpace(event.Type+" "+event.TenantID+" "+event.Address+" "+event.UserID))
	}
	return nil
}

func (e *domainsEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.err != nil {
		return e.err
	}
	rows := slices.Clone(lines)
	for i := range rows {
		if !rows[i].Success {
			return errors.New("a line that says it did not happen")
		}
		rows[i].ProjectID, rows[i].OccurredAtMs = identity.ProjectOf(ctx).ID, domainsNow
		rows[i].ID = rows[i].ProjectID + "-line-" + strconv.Itoa(e.next())
	}
	if err := e.lines.Insert(ctx, rows); err != nil {
		return err
	}
	for _, row := range rows {
		details, moved, err := domainsApart(row.Details)
		if err != nil {
			return err
		}
		e.keep(ctx, row.EventType+" "+row.TenantID+" "+row.Target+" "+details)
		store.After(ctx, func(context.Context) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.moved = append(e.moved, moved...)
		})
	}
	return nil
}

// domainsApart takes the changes out of the details of a line, each as "field: was -> now". A line that holds something
// else than settings has none.
func domainsApart(details json.RawMessage) (rest string, moved []string, err error) {
	if !strings.HasPrefix(string(details), "{") {
		return string(details), nil, nil
	}
	var line struct {
		Changes []identity.AuditChange `json:"changes"`
	}
	if err := json.Unmarshal(details, &line); err != nil {
		return "", nil, err
	}
	for _, c := range line.Changes {
		moved = append(moved, c.Field+": "+string(c.Was)+" -> "+string(c.Now))
	}
	rest, _, cut := strings.Cut(string(details), `,"changes":`)
	if cut {
		rest += "}" // They are the last of a line.
	}
	return rest, moved, nil
}

// changes returns what the lines since it was last asked say was changed.
func (e *domainsEvents) changes() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	moved := e.moved
	e.moved = nil
	return moved
}

// next counts from a number that is long enough for its texts to be in its order.
func (e *domainsEvents) next() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.count++
	return 1_000_000 + e.count
}

func (e *domainsEvents) keep(ctx context.Context, said string) {
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.said, e.by = append(e.said, said), append(e.by, identity.CallerOf(ctx))
	})
}

// taken returns what was told and written since it was last asked, in its order.
func (e *domainsEvents) taken() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	said := e.said
	e.said, e.by = nil, nil
	return said
}

// callers returns who was calling at each thing that taken returns.
func (e *domainsEvents) callers() []identity.Caller {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.by)
}

// domainsProjects holds a project's row as its settings are held, and hands out the settings the call came with. Where
// change is set they were changed since the call began.
type domainsProjects struct {
	identity.Projects
	rows   *store.Projects
	change func(*identity.ProjectWays)
	err    error
}

func (p *domainsProjects) Hold(ctx context.Context) (context.Context, error) {
	if p.err != nil {
		return nil, p.err
	}
	if _, err := p.rows.Share(ctx, identity.ProjectOf(ctx).ID); err != nil {
		return nil, err
	}
	if p.change == nil {
		return ctx, nil
	}
	return domainsWays(ctx, p.change), nil
}

// domainsPeople is the accounts on the real tables. With err set it answers nothing.
type domainsPeople struct {
	People
	db    *store.DB
	users *store.Users
	names *store.Identifiers
	err   error
}

func (p *domainsPeople) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.users.Lock(ctx, userIDs...)
}

func (p *domainsPeople) Some(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	return p.users.Some(ctx, userIDs)
}

func (p *domainsPeople) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	return p.names.Of(ctx, userID)
}

// KeepElsewhere moves the rows of what a company keeps for nobody, and KeepNone deletes them.
func (p *domainsPeople) KeepElsewhere(ctx context.Context, tenantID, from, to string, stay bool) error {
	_, err := p.db.Exec(ctx, `
		INSERT INTO kept_addresses (project_id, tenant_id, value, address, domain, note, kept_by, created_at_ms, updated_at_ms)
		SELECT project_id, tenant_id, split_part(address, '@', 1) || '@' || $4, split_part(address, '@', 1) || '@' || $4, $4,
			note, kept_by, created_at_ms, updated_at_ms
		FROM kept_addresses WHERE project_id = $1 AND tenant_id = $2 AND domain = $3
		ON CONFLICT DO NOTHING`, identity.ProjectOf(ctx).ID, tenantID, from, to)
	if err != nil || stay {
		return err
	}
	return p.KeepNone(ctx, tenantID, from)
}

func (p *domainsPeople) KeepNone(ctx context.Context, tenantID, domain string) error {
	_, err := p.db.Exec(ctx, `DELETE FROM kept_addresses WHERE project_id = $1 AND tenant_id = $2 AND domain = $3`,
		identity.ProjectOf(ctx).ID, tenantID, domain)
	return err
}

func (p *domainsPeople) Rename(ctx context.Context, names []Renaming) (joined int, err error) {
	if !store.Inside(ctx) {
		return 0, errors.New("names are given outside the transaction of their change")
	}
	for _, name := range names {
		one, err := p.rename(ctx, name)
		if err != nil {
			return 0, err
		}
		if one {
			joined++
		}
	}
	return joined, nil
}

func (p *domainsPeople) rename(ctx context.Context, name Renaming) (joined bool, err error) {
	projectID := identity.ProjectOf(ctx).ID
	var other, holder string
	var placed bool
	err = p.db.QueryRow(ctx, `
		SELECT other.id, other.user_id,
			EXISTS (SELECT 1 FROM tenant_memberships WHERE project_id = $1 AND identifier_id = other.id)
		FROM identifiers AS one JOIN identifiers AS other
			ON other.project_id = one.project_id AND other.kind = one.kind AND other.source = one.source
			AND other.id <> one.id AND other.value = $3 AND other.state <> 'taken_back'
		WHERE one.project_id = $1 AND one.id = $2`, projectID, name.IdentifierID, name.Value).Scan(&other, &holder, &placed)
	stays, goes := name.IdentifierID, other
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		_, err = p.db.Exec(ctx, `UPDATE identifiers SET value = $3 WHERE project_id = $1 AND id = $2`, projectID, stays, name.Value)
		return false, err
	case err != nil:
		return false, err
	case holder != name.UserID:
		return false, errors.New("another account has the value")
	case placed:
		stays, goes = goes, stays
	}
	_, err = p.db.Exec(ctx, `UPDATE tenant_memberships SET identifier_id = $2 WHERE project_id = $1 AND identifier_id = $3`,
		projectID, stays, goes)
	if err != nil {
		return false, err
	}
	if _, err = p.db.Exec(ctx, `DELETE FROM identifiers WHERE project_id = $1 AND id = $2`, projectID, goes); err != nil {
		return false, err
	}
	_, err = p.db.Exec(ctx, `UPDATE identifiers SET value = $3 WHERE project_id = $1 AND id = $2`, projectID, stays, name.Value)
	return true, err
}

// domainsMembers gives places in the real table. Joining never lowers a role.
type domainsMembers struct {
	identity.Members
	db *store.DB
}

func (m *domainsMembers) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	_, err := m.db.Exec(ctx, `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $8)
		ON CONFLICT (project_id, tenant_id, user_id) DO UPDATE SET role = excluded.role`,
		identity.NewID(), identity.ProjectOf(ctx).ID, p.TenantID, p.UserID, p.IdentifierID, p.Source, p.Role, domainsNow)
	return identity.TenantMembership{}, err
}

// domainsLeaving takes addresses back in the real table: every live name that is the address, or that remembers it.
type domainsLeaving struct {
	identity.Leaving
	db      *store.DB
	domains *store.Domains

	mu     sync.Mutex
	asked  []string
	failed error
	before func() // Called each time names are to be taken back, where a test sets it.
}

func (l *domainsLeaving) Address(ctx context.Context, tenantID, address, reason, by string) (identity.Taken, error) {
	mailbox, domain, _ := strings.Cut(address, "@")
	control, err := l.domains.Control(ctx, domain)
	if err != nil {
		return identity.Taken{}, err
	}
	if control == nil {
		return identity.Taken{}, errDomainsNotTheirs
	}
	return l.Names(ctx, tenantID, reason, by, identity.Name{
		Kind: identity.KindEmail, Value: mailbox + "@" + control.Domain.Domain, Address: address, Domain: domain,
	})
}

// Names takes each of the names back once, in the order of their values.
func (l *domainsLeaving) Names(ctx context.Context, tenantID, reason, by string, names ...identity.Name) (identity.Taken, error) {
	if l.failed != nil {
		return identity.Taken{}, l.failed
	}
	if l.before != nil {
		l.before()
	}
	each := map[string]identity.Name{}
	for _, name := range names {
		each[name.Value] = name
	}
	var taken identity.Taken
	for _, value := range slices.Sorted(maps.Keys(each)) {
		name := each[value]
		control, err := l.domains.Control(ctx, name.Domain)
		if err != nil {
			return identity.Taken{}, err
		}
		if control == nil || control.TenantID != tenantID {
			return identity.Taken{}, errDomainsNotTheirs
		}
		done, err := l.db.Exec(ctx, `
			UPDATE identifiers SET state = 'taken_back', is_main = false, taken_back_at_ms = $4, taken_back_by_tenant_id = $5, taken_back_reason = $6
			WHERE project_id = $1 AND state <> 'taken_back' AND (kind = 'email' AND value = $2 OR kind = 'provider' AND address = $3)`,
			identity.ProjectOf(ctx).ID, value, name.Address, domainsNow, tenantID, reason)
		if err != nil {
			return identity.Taken{}, err
		}
		taken.Addresses += min(1, int(done.RowsAffected()))
		l.mu.Lock()
		l.asked = append(l.asked, cmp.Or(name.Address, value)+" "+reason+" "+by)
		l.mu.Unlock()
	}
	return taken, nil
}

// domainsConnections is the companies' own sign-ins. It ends one only while the domain is as it was.
type domainsConnections struct {
	identity.Connections
	domains *store.Domains

	mu     sync.Mutex
	all    []identity.SignInConnection
	failed error
}

func (c *domainsConnections) Of(_ context.Context, tenantID string) ([]identity.SignInConnection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed != nil {
		return nil, c.failed
	}
	var ours []identity.SignInConnection
	for _, one := range c.all {
		if one.TenantID == tenantID {
			ours = append(ours, one)
		}
	}
	return ours, nil
}

func (c *domainsConnections) Dropped(ctx context.Context, tenantID, domainID string) error {
	row, err := c.domains.ByID(ctx, domainID)
	if err != nil {
		return err
	}
	if row == nil || row.TenantID != tenantID || row.Status != domainVerified {
		return errors.New("the domain changed before its sign-in was ended")
	}
	store.After(ctx, func(context.Context) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.all = slices.DeleteFunc(c.all, func(one identity.SignInConnection) bool { return one.DomainID == domainID })
	})
	return nil
}

// signsIn gives a company a sign-in for one of its domains, and signIns names the domains that have one.
func (c *domainsConnections) signsIn(d identity.Domain) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.all = append(c.all, identity.SignInConnection{ID: d.ID + "-sign-in", TenantID: d.TenantID, DomainID: d.ID})
}

func (c *domainsConnections) signIns() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	domains := make([]string, len(c.all))
	for i, one := range c.all {
		domains[i] = one.DomainID
	}
	return domains
}

// domainsAttached keeps what was dropped, which is only what is on a domain that is a company's by then.
type domainsAttached struct {
	Attached
	domains *store.Domains

	mu      sync.Mutex
	dropped []identity.Dropped
	failed  error
}

func (a *domainsAttached) Drop(ctx context.Context, which identity.Dropped) (int, error) {
	if a.failed != nil {
		return 0, a.failed
	}
	row, err := a.domains.Verified(ctx, which.Domain)
	if err != nil {
		return 0, err
	}
	if row == nil {
		return 0, errors.New("the domain is no company's yet")
	}
	store.After(ctx, func(context.Context) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.dropped = append(a.dropped, which)
	})
	return 1, nil
}

// taken returns what was dropped since it was last asked.
func (a *domainsAttached) taken() []identity.Dropped {
	a.mu.Lock()
	defer a.mu.Unlock()
	dropped := a.dropped
	a.dropped = nil
	return dropped
}

// domainsMail are the public mail providers.
type domainsMail []string

func (m domainsMail) IsPublicEmailDomain(domain string) bool { return slices.Contains(m, domain) }

func TestServiceAddDomain(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	projectID := identity.ProjectOf(ctx).ID
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")

	t.Run("pending, with the record that proves it", func(t *testing.T) {
		added, err := b.AddDomain(ctx, acme, " ACME.Example. ", "DNS_TXT")
		require.NoError(t, err)
		want := identity.Domain{
			ID: added.Domain.ID, ProjectID: projectID, TenantID: acme, Domain: "acme.example",
			VerificationMethod: byDNS, Status: domainPending, CreatedAtMs: domainsNow, UpdatedAtMs: domainsNow,
		}
		name, value := recordOf(projectID, acme, "acme.example")
		assert.Equal(t, Added{Domain: want, RecordName: name, RecordValue: value}, added)
		assert.Equal(t, want, b.row(ctx, t, want.ID))
		assert.Equal(t, []string{domainsWrote(want, `{"action":"added","domain":"acme.example"}`)}, b.events.taken())
		assert.Equal(t, 1, b.attempts(ctx, t, acme))
	})
	t.Run("one the company has already is refused, and counted", func(t *testing.T) {
		_, err := b.AddDomain(ctx, acme, "acme.example", "")
		domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainAlreadyAdded)
		assert.Empty(t, b.events.taken())
		assert.Equal(t, 2, b.attempts(ctx, t, acme))
	})
	t.Run("the record is the same when it is added again", func(t *testing.T) {
		first, err := b.AddDomain(ctx, acme, "again.example", "")
		require.NoError(t, err)
		_, err = b.d.Domains.Delete(ctx, first.Domain.ID)
		require.NoError(t, err)
		again, err := b.AddDomain(ctx, acme, "again.example", "")
		require.NoError(t, err)
		assert.NotEqual(t, first.Domain.ID, again.Domain.ID)
		assert.Equal(t, first.RecordValue, again.RecordValue)
	})
	t.Run("two companies may both wait for one name", func(t *testing.T) {
		added, err := b.AddDomain(ctx, beta, "acme.example", "")
		require.NoError(t, err)
		_, ours := recordOf(projectID, acme, "acme.example")
		assert.NotEqual(t, ours, added.RecordValue)
	})
	t.Run("no such company", func(t *testing.T) {
		_, err := b.AddDomain(ctx, "nothing", "nobody.example", "")
		domainsRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown)
	})
	t.Run("what is no domain is refused, and not counted", func(t *testing.T) {
		before := b.attempts(ctx, t, acme)
		_, err := b.AddDomain(ctx, acme, "acme", "")
		domainsRefused(t, err, connect.CodeInvalidArgument, refusal.DomainInvalid)
		assert.Equal(t, before, b.attempts(ctx, t, acme))
	})
	t.Run("nothing is kept where it cannot be written down", func(t *testing.T) {
		b.events.err = errDomainsFault
		defer func() { b.events.err = nil }()
		_, err := b.AddDomain(ctx, acme, "fault.example", "")
		require.ErrorIs(t, err, errDomainsFault)
		rows, err := b.ListDomains(ctx, acme)
		require.NoError(t, err)
		assert.False(t, slices.ContainsFunc(rows, func(row identity.Domain) bool { return row.Domain == "fault.example" }))
	})
}

func TestServiceAddDomainOfAnother(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	beta := b.company(ctx, t, "Beta")

	for name, test := range map[string]struct {
		method string
		theirs func(identity.Domain)
		staff  bool
		want   string
		asked  int
	}{
		"it proves it still":                          {method: byDNS, theirs: b.publishes, asked: 1},
		"the name server does not answer":             {method: byDNS, theirs: func(d identity.Domain) { b.records.fails(d.Domain, errDomainsFault) }, asked: 1},
		"it proves it no more":                        {method: byDNS, want: domainPending, asked: 1},
		"staff vouched for it":                        {method: byStaff},
		"staff add it, and it is proved still":        {method: byDNS, theirs: b.publishes, staff: true, asked: 1},
		"staff add it, and it is proved no more":      {method: byDNS, staff: true, want: domainVerified, asked: 1},
		"staff add it, whom staff vouched for before": {method: byStaff, staff: true, want: domainVerified},
	} {
		t.Run(name, func(t *testing.T) {
			acme, domain := b.company(ctx, t, "Acme"), strings.ReplaceAll(strings.ReplaceAll(name, ",", ""), " ", "-")+".example"
			theirs := b.has(ctx, t, beta, domain, domainVerified, domainsMethod(test.method))
			if test.theirs != nil {
				test.theirs(theirs)
			}
			by := ctx
			if test.staff {
				by = domainsStaff(ctx)
			}
			b.records.questions()

			added, err := b.AddDomain(by, acme, domain, "")
			assert.Equal(t, test.asked, b.records.questions())
			assert.Equal(t, 1, b.attempts(ctx, t, acme), "each may have asked a name server, so each counts")
			if test.want == "" {
				refused := domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainElsewhere)
				assert.NotContains(t, refused.Say, "Beta")
				rows, err := b.ListDomains(ctx, acme)
				require.NoError(t, err)
				assert.Empty(t, rows)
				assert.Equal(t, theirs, b.row(ctx, t, theirs.ID))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, added.Domain.Status)
			if test.want == domainPending {
				assert.Equal(t, theirs, b.row(ctx, t, theirs.ID), "it is theirs until ours is proved")
			} else {
				assert.Equal(t, domainFailed, b.row(ctx, t, theirs.ID).Status)
			}
		})
	}
}

func TestServiceAddDomainByStaff(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme := b.company(ctx, t, "Acme")

	t.Run("verified at once, whoever uses it", func(t *testing.T) {
		for _, name := range []string{"bob", "carol", "dave"} {
			b.person(ctx, t, name, name+"@acme.example")
		}
		added, err := b.AddDomain(domainsStaff(ctx), acme, "acme.example", "")
		require.NoError(t, err)
		want := identity.Domain{
			ID: added.Domain.ID, ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme, Domain: "acme.example",
			VerificationMethod: byStaff, Status: domainVerified, VerifiedAtMs: domainsNow, CreatedAtMs: domainsNow, UpdatedAtMs: domainsNow,
		}
		assert.Equal(t, Added{Domain: want}, added, "there is no record to publish")
		assert.Equal(t, want, b.row(ctx, t, want.ID))
		assert.Equal(t, []string{
			domainsWrote(want, `{"action":"added","domain":"acme.example","reason":"they called us"}`),
			domainsStaffDid(want),
			domainsTold("domain.verified", want),
			domainsWrote(want, `{"action":"verified","domain":"acme.example","addresses_in_use":3,"reason":"they called us"}`),
			domainsStaffDid(want),
		}, b.events.taken())
		assert.Zero(t, b.records.questions())
	})

	only := domainsWays(ctx, func(ways *identity.ProjectWays) { ways.DomainsVerifiedBy = staffVerify })
	t.Run("in a project where nobody else does, an admin is refused at once", func(t *testing.T) {
		before := b.attempts(ctx, t, acme)
		_, err := b.AddDomain(only, acme, "school.example", "")
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainWaitsForStaff)
		assert.Equal(t, before, b.attempts(ctx, t, acme))
		assert.Zero(t, b.records.questions())
	})
	t.Run("and staff are not", func(t *testing.T) {
		added, err := b.AddDomain(domainsStaff(only), acme, "school.example", "")
		require.NoError(t, err)
		assert.Equal(t, domainVerified, added.Domain.Status)
	})
}

func TestServiceClaimable(t *testing.T) {
	t.Parallel()
	s := New(Deps{PublicMail: domainsMail{"mail.example"}})
	ctx := domainsWays(t.Context(), func(ways *identity.ProjectWays) { ways.MailDomains = []string{"post.example"} })
	for name, test := range map[string]struct {
		domain, method string
		want           string
		code           connect.Code
		reason         refusal.Reason
	}{
		"a domain":                 {domain: "acme.example", want: "acme.example"},
		"as somebody types it":     {domain: " Acme.Example. ", method: " DNS_TXT ", want: "acme.example"},
		"in another script":        {domain: "bücher.example", want: "xn--bcher-kva.example"},
		"no domain":                {domain: "acme", code: connect.CodeInvalidArgument, reason: refusal.DomainInvalid},
		"nothing":                  {code: connect.CodeInvalidArgument, reason: refusal.DomainInvalid},
		"a public mail provider's": {domain: "MAIL.example", code: connect.CodeInvalidArgument, reason: refusal.DomainPublicMail},
		"by email":                 {domain: "acme.example", method: "email", code: connect.CodeUnimplemented, reason: refusal.DomainMethodNotOffered},
		"on staff's word":          {domain: "acme.example", method: "staff", code: connect.CodeInvalidArgument, reason: refusal.DomainMethodNotOffered},
		"in no way there is":       {domain: "acme.example", method: "http", code: connect.CodeInvalidArgument, reason: refusal.DomainMethodNotOffered},
		"on the product's word":    {domain: "acme.example", method: "product", code: connect.CodeInvalidArgument, reason: refusal.DomainMethodNotOffered},
		"the product's own":        {domain: "Post.Example", code: connect.CodePermissionDenied, reason: refusal.DomainOfTheProduct},
		"under the product's own":  {domain: "a.acme.post.example", code: connect.CodePermissionDenied, reason: refusal.DomainOfTheProduct},
		"one that ends alike":      {domain: "acmepost.example", want: "acmepost.example"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := s.claimable(ctx, test.domain, test.method)
			if test.want == "" {
				domainsRefused(t, err, test.code, test.reason)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestStaffSay(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		caller identity.Caller
		want   bool
	}{
		"a person of the staff":             {identity.Caller{UserID: "alice", Staff: true}, true},
		"the host":                          {identity.Caller{UserID: "alice", Operator: true}, true},
		"a tenant operator's credential":    {identity.Caller{Credential: "setup", Staff: true}, true},
		"the mail service's credential":     {identity.Caller{Credential: "mail"}, false},
		"an owner":                          {identity.Caller{UserID: "alice"}, false},
		"staff who are inside as its owner": {identity.Caller{UserID: "alice", Claims: identity.Claims{Kind: identity.ClaimPerson}}, false},
		"nobody":                            {identity.Caller{}, false},
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, test.want, staffSay(test.caller)) })
	}
}

func TestMayTake(t *testing.T) {
	t.Parallel()
	by := func(method string) *identity.Domain { return &identity.Domain{VerificationMethod: method} }
	for name, test := range map[string]struct {
		holder *identity.Domain
		theirs found
		by     string
		want   bool
	}{
		"nobody has it":                          {nil, recordUnknown, byDNS, true},
		"nobody has it, and staff say so":        {nil, recordUnknown, byStaff, true},
		"a record that is gone, by a record":     {by(byDNS), recordAbsent, byDNS, true},
		"a record that is gone, by staff":        {by(byDNS), recordAbsent, byStaff, true},
		"a record that is there, by a record":    {by(byDNS), recordThere, byDNS, false},
		"a record that is there, by staff":       {by(byDNS), recordThere, byStaff, false},
		"a record nobody knows of, by staff":     {by(byDNS), recordUnknown, byStaff, false},
		"staff vouched for it, by a record":      {by(byStaff), recordUnknown, byDNS, false},
		"staff vouched for it, and staff say so": {by(byStaff), recordUnknown, byStaff, true},
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, test.want, mayTake(test.holder, test.theirs, test.by)) })
	}
}

func TestServiceHoldingOf(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	proved := b.has(ctx, t, beta, "proved.example", domainVerified)
	b.publishes(proved)
	gone := b.has(ctx, t, beta, "gone.example", domainVerified)
	silent := b.has(ctx, t, beta, "silent.example", domainVerified)
	b.records.fails(silent.Domain, errDomainsFault)
	vouched := b.has(ctx, t, beta, "vouched.example", domainVerified, domainsMethod(byStaff))
	b.has(ctx, t, beta, "pending.example", domainPending)
	b.has(ctx, t, acme, "acme.example", domainVerified)

	for name, test := range map[string]struct {
		want  holding
		asked int
	}{
		"nobody.example":  {},
		"pending.example": {},
		"acme.example":    {},
		"proved.example":  {holding{&proved, recordThere}, 1},
		"gone.example":    {holding{&gone, recordAbsent}, 1},
		"silent.example":  {holding{&silent, recordUnknown}, 1},
		"vouched.example": {holding{&vouched, recordUnknown}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := b.holdingOf(ctx, name, acme)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
			assert.Equal(t, test.asked, b.records.questions())
		})
	}
}

func TestSameHolding(t *testing.T) {
	t.Parallel()
	was := identity.Domain{ID: "domain-1", VerifiedAtMs: 1000, VerificationMethod: byDNS}
	for name, test := range map[string]struct {
		now    identity.Domain
		before *identity.Domain
		want   bool
	}{
		"as it was":           {was, &was, true},
		"nobody had it":       {was, nil, false},
		"another company's":   {identity.Domain{ID: "domain-2", VerifiedAtMs: 1000, VerificationMethod: byDNS}, &was, false},
		"verified again":      {identity.Domain{ID: "domain-1", VerifiedAtMs: 2000, VerificationMethod: byDNS}, &was, false},
		"staff vouch for it":  {identity.Domain{ID: "domain-1", VerifiedAtMs: 1000, VerificationMethod: byStaff}, &was, false},
		"it lets people join": {identity.Domain{ID: "domain-1", VerifiedAtMs: 1000, VerificationMethod: byDNS, AllowJoin: true}, &was, true},
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, test.want, sameHolding(test.now, test.before)) })
	}
}

func TestServiceCountAttempt(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t, domainsConns)
	b.limits.AttemptsMost, b.limits.AttemptsWindowMs = 3, 1000
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")

	t.Run("one that is refused later counts", func(t *testing.T) {
		row := b.has(ctx, t, acme, "acme.example", domainPending)
		_, err := b.CheckDomain(ctx, row.ID)
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
		assert.Equal(t, 1, b.attempts(ctx, t, acme))
	})
	t.Run("up to the last one", func(t *testing.T) {
		require.NoError(t, b.countAttempt(ctx, acme))
		require.NoError(t, b.countAttempt(ctx, acme))
		assert.Empty(t, b.logs.TakeAll())
	})
	t.Run("one more", func(t *testing.T) {
		domainsRefused(t, b.countAttempt(ctx, acme), connect.CodeResourceExhausted, refusal.DomainTooManyAttempts)
		assert.Equal(t, 3, b.attempts(ctx, t, acme))
		lines := b.logs.TakeAll()
		require.Len(t, lines, 1)
		assert.Equal(t, "domain_attempts_over", lines[0].Message)
		assert.Equal(t, map[string]any{"tenant_id": acme, "most": int64(3)}, lines[0].ContextMap())
	})
	t.Run("nothing is asked and nothing is written then", func(t *testing.T) {
		b.records.questions()
		_, err := b.AddDomain(ctx, acme, "more.example", "")
		domainsRefused(t, err, connect.CodeResourceExhausted, refusal.DomainTooManyAttempts)
		assert.Zero(t, b.records.questions())
		assert.Empty(t, b.events.taken())
	})
	t.Run("another company has its own", func(t *testing.T) {
		require.NoError(t, b.countAttempt(ctx, beta))
	})
	t.Run("two at once where one is left", func(t *testing.T) {
		require.NoError(t, b.countAttempt(ctx, beta))
		errs := domainsAtOnce(
			func() error { return b.countAttempt(ctx, beta) },
			func() error { return b.countAttempt(ctx, beta) },
		)
		refused := slices.DeleteFunc(errs, func(err error) bool { return err == nil })
		require.Len(t, refused, 1)
		domainsRefused(t, refused[0], connect.CodeResourceExhausted, refusal.DomainTooManyAttempts)
	})
	t.Run("no such company", func(t *testing.T) {
		domainsRefused(t, b.countAttempt(ctx, "nothing"), connect.CodeNotFound, refusal.TenantUnknown)
	})
	t.Run("once the time is over", func(t *testing.T) {
		b.now = func() int64 { return domainsNow + 1001 }
		require.NoError(t, b.countAttempt(ctx, acme))
	})
}

func TestServiceCheckDomain(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	verified := func(row identity.Domain, by string) identity.Domain {
		row.Status, row.VerificationMethod, row.VerifiedAtMs, row.UpdatedAtMs = domainVerified, by, domainsNow, domainsNow
		return row
	}

	t.Run("published", func(t *testing.T) {
		row := b.has(ctx, t, acme, "acme.example", domainPending)
		b.publishes(row)
		want := verified(row, byDNS)
		got, err := b.CheckDomain(ctx, row.ID)
		require.NoError(t, err)
		assert.Equal(t, want, got)
		assert.Equal(t, want, b.row(ctx, t, row.ID))
		assert.Equal(t, []string{
			domainsTold("domain.verified", want), domainsWrote(want, `{"action":"verified","domain":"acme.example"}`),
		}, b.events.taken())

		b.records.questions()
		before := b.attempts(ctx, t, acme)
		again, err := b.CheckDomain(ctx, row.ID)
		require.NoError(t, err)
		assert.Equal(t, want, again)
		assert.Zero(t, b.records.questions(), "what is so already is not asked again")
		assert.Equal(t, before, b.attempts(ctx, t, acme))
		assert.Empty(t, b.events.taken())
	})
	t.Run("not published, and published later", func(t *testing.T) {
		row := b.has(ctx, t, acme, "later.example", domainPending)
		_, err := b.CheckDomain(ctx, row.ID)
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
		assert.Equal(t, domainFailed, b.row(ctx, t, row.ID).Status)
		assert.Empty(t, b.events.taken())

		b.publishes(row)
		got, err := b.CheckDomain(ctx, row.ID)
		require.NoError(t, err)
		assert.Equal(t, verified(row, byDNS), got)
		b.events.taken()
	})
	t.Run("the name server does not answer", func(t *testing.T) {
		row := b.has(ctx, t, acme, "silent.example", domainPending)
		b.records.fails(row.Domain, errDomainsFault)
		_, err := b.CheckDomain(ctx, row.ID)
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
	})
	t.Run("another company proves it", func(t *testing.T) {
		theirs := b.has(ctx, t, beta, "shared.example", domainVerified)
		row := b.has(ctx, t, acme, "shared.example", domainPending)
		_, ours := recordOf(row.ProjectID, acme, row.Domain)
		_, their := recordOf(row.ProjectID, beta, row.Domain)
		b.records.publish(row.Domain, ours, their)
		_, err := b.CheckDomain(ctx, row.ID)
		domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainElsewhere)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Equal(t, theirs, b.row(ctx, t, theirs.ID))

		b.records.publish(row.Domain, ours)
		got, err := b.CheckDomain(ctx, row.ID)
		require.NoError(t, err)
		assert.Equal(t, verified(row, byDNS), got, "it proves it no more")
		assert.Equal(t, domainFailed, b.row(ctx, t, theirs.ID).Status)
		b.events.taken()
	})
	t.Run("the word of staff", func(t *testing.T) {
		row := b.has(ctx, t, acme, "word.example", domainPending)
		b.records.questions()
		got, err := b.CheckDomain(domainsStaff(ctx), row.ID)
		require.NoError(t, err)
		assert.Equal(t, verified(row, byStaff), got)
		assert.Zero(t, b.records.questions())
		b.events.taken()
	})
	t.Run("many people use it, and then fewer do", func(t *testing.T) {
		row := b.has(ctx, t, acme, "many.example", domainPending)
		b.publishes(row)
		var last identity.Identifier
		for _, name := range []string{"bob", "carol", "dave"} {
			_, last = b.person(ctx, t, name, name+"@many.example")
		}
		for range 2 { // Asked again, it waits as before, and nobody is told twice.
			_, err := b.CheckDomain(ctx, row.ID)
			domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainWaitsForStaff)
			assert.Equal(t, domainWaiting, b.row(ctx, t, row.ID).Status)
		}
		assert.Len(t, b.events.taken(), 1)

		b.place(ctx, t, acme, last, identity.RoleMember, identity.PlaceActive)
		got, err := b.CheckDomain(ctx, row.ID)
		require.NoError(t, err)
		assert.Equal(t, verified(row, byDNS), got)
		b.events.taken()
	})
	t.Run("one that was to be proved by email", func(t *testing.T) {
		row := b.has(ctx, t, acme, "email.example", domainPending, domainsMethod(byEmail))
		before := b.attempts(ctx, t, acme)
		_, err := b.CheckDomain(ctx, row.ID)
		domainsRefused(t, err, connect.CodeUnimplemented, refusal.DomainMethodNotOffered)
		assert.Equal(t, before, b.attempts(ctx, t, acme))
		got, err := b.CheckDomain(domainsStaff(ctx), row.ID)
		require.NoError(t, err)
		assert.Equal(t, verified(row, byStaff), got)
		b.events.taken()
	})
	t.Run("only staff verify in this project", func(t *testing.T) {
		row := b.has(ctx, t, acme, "school.example", domainPending)
		b.publishes(row)
		b.records.questions()
		only := domainsWays(ctx, func(ways *identity.ProjectWays) { ways.DomainsVerifiedBy = staffVerify })
		_, err := b.CheckDomain(only, row.ID)
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainWaitsForStaff)
		assert.Zero(t, b.records.questions())
		assert.Equal(t, row, b.row(ctx, t, row.ID))
	})
	t.Run("an id that names none", func(t *testing.T) {
		_, err := b.CheckDomain(ctx, "nothing")
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
	})
	t.Run("another project's", func(t *testing.T) {
		row := b.has(ctx, t, acme, "elsewhere.example", domainPending)
		_, err := b.CheckDomain(storetest.Project(t, b.db), row.ID)
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
	})
}

func TestServiceMarkFailed(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme := b.company(ctx, t, "Acme")
	for name, test := range map[string]struct {
		read, now, want string
	}{
		"pending":            {domainPending, domainPending, domainFailed},
		"waiting":            {domainWaiting, domainWaiting, domainFailed},
		"failed":             {domainFailed, domainFailed, domainFailed},
		"verified meanwhile": {domainPending, domainVerified, domainVerified},
	} {
		t.Run(name, func(t *testing.T) {
			row := b.has(ctx, t, acme, strings.ReplaceAll(name, " ", "-")+".example", test.now)
			read := row
			read.Status = test.read
			require.NoError(t, b.markFailed(ctx, read))
			got := b.row(ctx, t, row.ID)
			assert.Equal(t, test.want, got.Status)
			if test.want == test.now {
				assert.Equal(t, row, got)
			} else {
				assert.Equal(t, domainsNow, got.UpdatedAtMs)
				assert.Equal(t, byDNS, got.VerificationMethod)
			}
		})
	}
}

func TestServiceVerify(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme := b.company(ctx, t, "Acme")

	t.Run("told once, and nobody is named", func(t *testing.T) {
		row := b.has(ctx, t, acme, "acme.example", domainPending)
		bob, by := b.person(ctx, t, "bob", "bob@acme.example")
		elsewhere := b.company(ctx, t, "Beta")
		b.place(ctx, t, elsewhere, by, identity.RoleMember, identity.PlaceActive)

		got, err := b.verify(ctx, row, byDNS, holding{})
		require.NoError(t, err)
		assert.Equal(t, []string{
			domainsTold("domain.verified", got),
			domainsWrote(got, `{"action":"verified","domain":"acme.example","addresses_in_use":1}`),
		}, b.events.taken())
		assert.Equal(t, []identity.Dropped{{ProjectID: row.ProjectID, Domain: "acme.example"}}, b.attached.taken())
		assert.Equal(t, "member active "+by.ID, b.placeOf(ctx, t, elsewhere, bob), "nobody's place ends")
		assert.Equal(t, []string{"bob@acme.example"}, b.names(ctx, t, bob), "and nobody's address")
	})
	t.Run("as many people as the project lets, and one more", func(t *testing.T) {
		row := b.has(ctx, t, acme, "many.example", domainPending)
		b.person(ctx, t, "carol", "carol@many.example")
		dave, _ := b.person(ctx, t, "dave", "dave@many.example")
		b.address(ctx, t, dave, "d@many.example") // Addresses are counted, and Dave has two.
		_, err := b.verify(ctx, row, byDNS, holding{})
		refused := domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainWaitsForStaff)
		details, ok := refused.Detail.(*identitypb.DomainNeedsStaffDetails)
		require.True(t, ok)
		assert.Equal(t, int32(3), details.GetAddressesInUse())
		waiting := b.row(ctx, t, row.ID)
		assert.Equal(t, domainWaiting, waiting.Status, "that it waits is kept")
		assert.Equal(t, []string{domainsWrote(row, `{"action":"waiting","domain":"many.example","addresses_in_use":3}`)}, b.events.taken())
		assert.Empty(t, b.attached.taken())

		three := domainsWays(ctx, func(ways *identity.ProjectWays) { ways.DomainAddressesBeforeStaff = 3 })
		got, err := b.verify(three, waiting, byDNS, holding{})
		require.NoError(t, err, "three are no more than three")
		assert.Equal(t, domainVerified, got.Status)
		b.events.taken()
	})
	t.Run("staff take it, however many use it", func(t *testing.T) {
		row := b.has(ctx, t, acme, "staff.example", domainWaiting)
		for i := range 3 {
			name := "s" + strconv.Itoa(i)
			b.person(ctx, t, name, name+"@staff.example")
		}
		got, err := b.verify(domainsStaff(ctx), row, byStaff, holding{})
		require.NoError(t, err)
		assert.Equal(t, byStaff, got.VerificationMethod)
		assert.Equal(t, []string{
			domainsTold("domain.verified", got),
			domainsWrote(got, `{"action":"verified","domain":"staff.example","addresses_in_use":3,"reason":"they called us"}`),
			domainsStaffDid(got),
		}, b.events.taken())
	})
	t.Run("verified meanwhile, by another call", func(t *testing.T) {
		row := b.has(ctx, t, acme, "twice.example", domainVerified)
		read := row
		read.Status, read.VerifiedAtMs = domainPending, 0
		got, err := b.verify(ctx, read, byDNS, holding{})
		require.NoError(t, err)
		assert.Equal(t, row, got)
		assert.Empty(t, b.events.taken())
	})
	t.Run("removed meanwhile", func(t *testing.T) {
		_, err := b.verify(ctx, identity.Domain{ID: "nothing", TenantID: acme, Domain: "removed.example"}, byDNS, holding{})
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
	})
	t.Run("the company is gone", func(t *testing.T) {
		_, err := b.verify(ctx, identity.Domain{ID: "nothing", TenantID: "nothing", Domain: "removed.example"}, byDNS, holding{})
		domainsRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown)
	})
	t.Run("nothing is kept where one step fails", func(t *testing.T) {
		row := b.has(ctx, t, acme, "fault.example", domainPending)
		b.attached.failed = errDomainsFault
		defer func() { b.attached.failed = nil }()
		_, err := b.verify(ctx, row, byDNS, holding{})
		require.ErrorIs(t, err, errDomainsFault)
		assert.Equal(t, row, b.row(ctx, t, row.ID))
		assert.Empty(t, b.events.taken())
	})
}

func TestServiceVerifyWhatAnotherHas(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	both := func(ctx context.Context, t *testing.T, name, method string) (ours, theirs identity.Domain) {
		t.Helper()
		return b.has(ctx, t, acme, name, domainPending), b.has(ctx, t, beta, name, domainVerified, domainsMethod(method))
	}

	t.Run("taken over from one that proves it no more", func(t *testing.T) {
		ours, theirs := both(ctx, t, "gone.example", byDNS)
		got, err := b.verify(ctx, ours, byDNS, holding{&theirs, recordAbsent})
		require.NoError(t, err)
		assert.Equal(t, domainVerified, got.Status)
		assert.Equal(t, domainFailed, b.row(ctx, t, theirs.ID).Status)
		assert.Equal(t, []string{
			domainsTold("domain.removed", theirs),
			domainsWrote(theirs, `{"action":"taken_over","domain":"gone.example"}`),
			domainsTold("domain.verified", ours),
			domainsWrote(ours, `{"action":"verified","domain":"gone.example"}`),
		}, b.events.taken())
	})
	t.Run("the other verified it again since its record was asked for", func(t *testing.T) {
		ours, theirs := both(ctx, t, "again.example", byDNS)
		before := theirs
		before.VerifiedAtMs--
		_, err := b.verify(ctx, ours, byDNS, holding{&before, recordAbsent})
		domainsRefused(t, err, connect.CodeAborted, refusal.TenantChangedMeanwhile)
		assert.Equal(t, ours, b.row(ctx, t, ours.ID))
		assert.Equal(t, theirs, b.row(ctx, t, theirs.ID))
	})
	t.Run("the other verified it since nobody had it", func(t *testing.T) {
		ours, theirs := both(ctx, t, "since.example", byDNS)
		_, err := b.verify(ctx, ours, byDNS, holding{})
		domainsRefused(t, err, connect.CodeAborted, refusal.TenantChangedMeanwhile)
		assert.Equal(t, theirs, b.row(ctx, t, theirs.ID))
	})
	t.Run("the other gave it up since", func(t *testing.T) {
		ours, theirs := both(ctx, t, "free.example", byDNS)
		_, err := b.d.Domains.Delete(ctx, theirs.ID)
		require.NoError(t, err)
		got, err := b.verify(ctx, ours, byDNS, holding{&theirs, recordThere})
		require.NoError(t, err)
		assert.Equal(t, domainVerified, got.Status)
	})
	t.Run("the other proves it", func(t *testing.T) {
		ours, theirs := both(ctx, t, "proved.example", byDNS)
		for _, record := range []found{recordThere, recordUnknown} {
			_, err := b.verify(ctx, ours, byDNS, holding{&theirs, record})
			domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainElsewhere)
		}
	})
	t.Run("staff vouched for the other, and staff say otherwise now", func(t *testing.T) {
		ours, theirs := both(ctx, t, "vouched.example", byStaff)
		_, err := b.verify(ctx, ours, byDNS, holding{&theirs, recordUnknown})
		domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainElsewhere)
		got, err := b.verify(domainsStaff(ctx), ours, byStaff, holding{&theirs, recordUnknown})
		require.NoError(t, err)
		assert.Equal(t, domainVerified, got.Status)
		assert.Equal(t, domainFailed, b.row(ctx, t, theirs.ID).Status)
	})
}

func TestServiceVerifyAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t, domainsConns)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	for i := range 20 {
		name := "round-" + strconv.Itoa(i) + ".example"
		ours, theirs := b.has(ctx, t, acme, name, domainPending), b.has(ctx, t, beta, name, domainPending)
		prove := func(row identity.Domain) func() error {
			return func() error {
				_, err := b.verify(ctx, row, byDNS, holding{})
				return err
			}
		}
		errs := domainsAtOnce(prove(ours), prove(theirs))
		refused := slices.DeleteFunc(slices.Clone(errs), func(err error) bool { return err == nil })
		require.Len(t, refused, 1, "one company has it")
		domainsRefused(t, refused[0], connect.CodeAborted, refusal.TenantChangedMeanwhile)
		assert.ElementsMatch(t, []string{domainVerified, domainPending},
			[]string{b.row(ctx, t, ours.ID).Status, b.row(ctx, t, theirs.ID).Status})
	}
}

func TestServiceClaimLatent(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	alice := identity.CallerOf(ctx).UserID
	by := b.address(ctx, t, alice, "alice@acme.example")
	claim := func(ctx context.Context, t *testing.T, tenantID string) {
		t.Helper()
		require.NoError(t, b.claimLatent(ctx, identity.Domain{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: "acme.example",
		}))
		company, err := b.d.Tenants.ByID(ctx, tenantID)
		require.NoError(t, err)
		require.NotNil(t, company)
		assert.Equal(t, stateClaimed, company.Status)
	}

	t.Run("the first becomes the owner, and the second does not", func(t *testing.T) {
		acme := b.companyIn(ctx, t, "Acme", stateLatent)
		claim(ctx, t, acme)
		assert.Equal(t, "owner active "+by.ID, b.placeOf(ctx, t, acme, alice))
		bob, _ := b.person(ctx, t, "bob", "bob@acme.example")
		claim(domainsBy(ctx, bob), t, acme)
		assert.Empty(t, b.placeOf(ctx, t, acme, bob))
	})
	t.Run("a member who proves it", func(t *testing.T) {
		acme := b.companyIn(ctx, t, "Acme", stateLatent)
		b.place(ctx, t, acme, by, identity.RoleMember, identity.PlaceActive)
		claim(ctx, t, acme)
		assert.Equal(t, "owner active "+by.ID, b.placeOf(ctx, t, acme, alice))
	})
	t.Run("somebody suspended there", func(t *testing.T) {
		acme := b.companyIn(ctx, t, "Acme", stateLatent)
		b.place(ctx, t, acme, by, identity.RoleMember, identity.PlaceSuspended)
		claim(ctx, t, acme)
		assert.Equal(t, "member suspended "+by.ID, b.placeOf(ctx, t, acme, alice))
	})
	t.Run("somebody who left while suspended there", func(t *testing.T) {
		acme, removals := b.companyIn(ctx, t, "Acme", stateLatent), store.NewMemberRemovals(b.db)
		require.NoError(t, removals.RecordNeedsAdmin(ctx, identity.ProjectOf(ctx).ID, acme, alice, domainsNow-1))
		claim(ctx, t, acme)
		assert.Empty(t, b.placeOf(ctx, t, acme, alice))

		beta := b.companyIn(ctx, t, "Beta", stateLatent)
		require.NoError(t, removals.Record(ctx, identity.ProjectOf(ctx).ID, beta, alice, domainsNow-1))
		claim(ctx, t, beta)
		assert.Equal(t, "owner active "+by.ID, b.placeOf(ctx, t, beta, alice), "who only left claims it as anybody does")
	})
	t.Run("a child in a guardian's care", func(t *testing.T) {
		acme := b.companyIn(ctx, t, "Acme", stateLatent)
		dora, _ := b.person(ctx, t, "dora", "dora@acme.example")
		b.children[dora] = true
		claim(domainsBy(ctx, dora), t, acme)
		assert.Empty(t, b.placeOf(ctx, t, acme, dora))
	})
	t.Run("somebody with no address", func(t *testing.T) {
		acme, carol := b.companyIn(ctx, t, "Acme", stateLatent), b.account(ctx, t, "carol")
		claim(domainsBy(ctx, carol), t, acme)
		assert.Empty(t, b.placeOf(ctx, t, acme, carol))
	})
	t.Run("the word of staff gives nobody a place", func(t *testing.T) {
		acme := b.companyIn(ctx, t, "Acme", stateLatent)
		claim(domainsStaff(ctx), t, acme)
		var places int
		require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2`,
			identity.ProjectOf(ctx).ID, acme).Scan(&places))
		assert.Zero(t, places)
	})
	t.Run("one that is suspended stays so", func(t *testing.T) {
		acme := b.companyIn(ctx, t, "Acme", stateSuspended)
		require.NoError(t, b.claimLatent(ctx, identity.Domain{TenantID: acme}))
		company, err := b.d.Tenants.ByID(ctx, acme)
		require.NoError(t, err)
		require.NotNil(t, company)
		assert.Equal(t, stateSuspended, company.Status)
		assert.Empty(t, b.placeOf(ctx, t, acme, alice))
	})
}

func TestOwnsBy(t *testing.T) {
	t.Parallel()
	name := func(id, domain string, change ...func(*identity.Identifier)) identity.Identifier {
		row := identity.Identifier{
			ID: id, Kind: identity.KindEmail, Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: 1, Domain: domain,
		}
		for _, c := range change {
			c(&row)
		}
		return row
	}
	main := func(row *identity.Identifier) { row.IsMain = true }
	for test, c := range map[string]struct {
		names []identity.Identifier
		want  string
	}{
		"one on the domain":              {[]identity.Identifier{name("main", "example.com", main), name("ours", "acme.example")}, "ours"},
		"the first of two on the domain": {[]identity.Identifier{name("one", "acme.example"), name("two", "acme.example")}, "one"},
		"none there, so the main one":    {[]identity.Identifier{name("other", "example.com"), name("main", "example.com", main)}, "main"},
		"no main one either":             {[]identity.Identifier{name("other", "example.com")}, "other"},
		"nothing to belong by":           {nil, ""},
	} {
		t.Run(test, func(t *testing.T) { assert.Equal(t, c.want, ownsBy(c.names, "acme.example")) })
	}
}

func TestServiceLoseDomain(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	beta := b.company(ctx, t, "Beta")
	lose := func(ctx context.Context, d identity.Domain) error {
		return b.db.InTx(ctx, func(ctx context.Context) error { return b.loseDomain(ctx, d) })
	}

	t.Run("with its alias and its sign-in", func(t *testing.T) {
		main := b.has(ctx, t, beta, "beta.example", domainVerified)
		alias := b.has(ctx, t, beta, "beta-old.example", domainVerified, domainsAliasOf(main))
		b.connections.signsIn(main)
		bob := b.account(ctx, t, "bob")
		by := b.address(ctx, t, bob, "bob@beta-old.example", domainsKept("bob@beta.example"))
		b.place(ctx, t, beta, by, identity.RoleMember, identity.PlaceActive)
		carol, carols := b.person(ctx, t, "carol", "carol@beta.example")
		b.place(ctx, t, beta, carols, identity.RoleAdmin, identity.PlaceActive)

		winner := identity.Caller{
			UserID: "mallory", SID: "session", Staff: true, Reason: "Acme proved it", Network: "192.0.2.7", UserAgent: "a browser",
		}
		require.NoError(t, lose(identity.WithCaller(ctx, winner), main))
		assert.Equal(t, make([]identity.Caller, 3), b.events.callers(), "the company's list says nothing of who has the domain now")
		lost := b.row(ctx, t, main.ID)
		assert.Equal(t, domainFailed, lost.Status)
		assert.Equal(t, byDNS, lost.VerificationMethod)
		assert.Zero(t, lost.VerifiedAtMs)
		still := b.row(ctx, t, alias.ID)
		assert.Equal(t, domainVerified, still.Status, "the alias is a domain of the company's own again")
		assert.Empty(t, still.AliasOfDomainID)
		assert.Empty(t, b.connections.signIns())
		assert.Equal(t, []string{"bob@beta-old.example"}, b.names(ctx, t, bob), "as it was typed")
		assert.Equal(t, "member active "+by.ID, b.placeOf(ctx, t, beta, bob))
		assert.Equal(t, []string{"carol@beta.example"}, b.names(ctx, t, carol))
		assert.Equal(t, "admin active "+carols.ID, b.placeOf(ctx, t, beta, carol))
		assert.Equal(t, []string{
			domainsWrote(alias, `{"action":"alias_ended","domain":"beta-old.example","alias_of":"beta.example"}`),
			domainsTold("domain.removed", main),
			domainsWrote(main, `{"action":"taken_over","domain":"beta.example"}`),
		}, b.events.taken(), "and not to whom, by whom or why")
	})
	t.Run("one that stands for another", func(t *testing.T) {
		main := b.has(ctx, t, beta, "main.example", domainVerified)
		alias := b.has(ctx, t, beta, "alias.example", domainVerified, domainsAliasOf(main))
		dave := b.account(ctx, t, "dave")
		b.address(ctx, t, dave, "dave@alias.example", domainsKept("dave@main.example"))
		require.NoError(t, lose(ctx, alias))
		lost := b.row(ctx, t, alias.ID)
		assert.Equal(t, domainFailed, lost.Status)
		assert.Empty(t, lost.AliasOfDomainID)
		assert.Equal(t, main, b.row(ctx, t, main.ID))
		assert.Equal(t, []string{"dave@alias.example"}, b.names(ctx, t, dave))
	})
}

func TestServiceListDomains(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	addedAt := func(atMs int64) func(*identity.Domain) {
		return func(row *identity.Domain) { row.CreatedAtMs = atMs }
	}
	verified := b.has(ctx, t, acme, "verified.example", domainVerified, addedAt(1000))
	pending := b.has(ctx, t, acme, "pending.example", domainPending, addedAt(2000))
	waiting := b.has(ctx, t, acme, "waiting.example", domainWaiting, addedAt(3000))
	failed := b.has(ctx, t, acme, "failed.example", domainFailed, addedAt(4000))
	alias := b.has(ctx, t, acme, "alias.example", domainVerified, addedAt(5000), domainsAliasOf(verified))
	theirs := b.has(ctx, t, beta, "beta.example", domainPending)

	for name, test := range map[string]struct {
		tenantID string
		want     []identity.Domain
	}{
		"whatever their state, the newest first": {acme, []identity.Domain{alias, failed, waiting, pending, verified}},
		"another company's":                      {beta, []identity.Domain{theirs}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := b.ListDomains(ctx, test.tenantID)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
	t.Run("none", func(t *testing.T) {
		got, err := b.ListDomains(ctx, b.company(ctx, t, "Gamma"))
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

func TestServiceSetJoin(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t, domainsConns)
	acme := b.company(ctx, t, "Acme")
	joinLine := func(d identity.Domain, details string) string {
		return "domain_join_set " + d.TenantID + " " + d.ID + " " + details
	}
	row := b.has(ctx, t, acme, "acme.example", domainVerified)

	t.Run("on, on again and off", func(t *testing.T) {
		for _, step := range []struct {
			allow bool
			said  []string
		}{
			{true, []string{joinLine(row, `{"domain":"acme.example","allow_join":true}`)}},
			{true, nil},
			{false, []string{joinLine(row, `{"domain":"acme.example","allow_join":false}`)}},
			{false, nil},
		} {
			want := row
			want.AllowJoin, want.UpdatedAtMs = step.allow, domainsNow
			got, err := b.SetJoin(ctx, row.ID, step.allow)
			require.NoError(t, err)
			assert.Equal(t, want, got)
			assert.Equal(t, want, b.row(ctx, t, row.ID))
			assert.Equal(t, step.said, b.events.taken())
		}
	})
	t.Run("one that is not verified yet takes it too", func(t *testing.T) {
		pending := b.has(ctx, t, acme, "pending.example", domainPending)
		got, err := b.SetJoin(ctx, pending.ID, true)
		require.NoError(t, err)
		assert.True(t, got.AllowJoin)
		assert.Equal(t, domainPending, got.Status)
		b.events.taken()
	})
	t.Run("staff, whom the company hears of", func(t *testing.T) {
		_, err := b.SetJoin(domainsStaff(ctx), row.ID, true)
		require.NoError(t, err)
		assert.Equal(t, []string{
			joinLine(row, `{"domain":"acme.example","allow_join":true,"reason":"they called us"}`), domainsStaffDid(row),
		}, b.events.taken())
	})
	t.Run("one that names none", func(t *testing.T) {
		_, err := b.SetJoin(ctx, "nothing", true)
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
	})
	t.Run("removed while it waits", func(t *testing.T) {
		going := b.has(ctx, t, acme, "going.example", domainVerified)
		err := b.meanwhile(ctx, t, func(ctx context.Context) error {
			if _, err := b.d.Tenants.Lock(ctx, acme); err != nil {
				return err
			}
			_, err := b.d.Domains.Delete(ctx, going.ID)
			return err
		}, func(ctx context.Context) error {
			_, err := b.SetJoin(ctx, going.ID, true)
			return err
		})
		domainsRefused(t, err, connect.CodeNotFound, refusal.DomainUnknown)
		assert.Empty(t, b.events.taken())
	})
}
