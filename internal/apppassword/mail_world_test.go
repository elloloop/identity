package apppassword

import (
	"context"
	"encoding/hex"
	"errors"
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
	"golang.org/x/crypto/bcrypt"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/passwords"
)

// The cost is lowered before any test runs, as passwords.SetCostForTests asks, and the dummy hash is made with it.
func init() { passwords.SetCostForTests(bcrypt.MinCost) }

const (
	mailNow = int64(1_700_000_000_000)
	// mailMost wrong tries lock an account for mailLockMs.
	mailMost   = 5
	mailLockMs = int64(15 * 60 * 1000)

	mailServer     = "credential-mail"
	calendarServer = "credential-calendar"
	mailResource   = "mail"
	otherResource  = "calendar"

	mailCompanyPassword = "nine green bottles standing"
)

var errMailFault = errors.New("the part went away")

// mailConns is for a test that has several calls at once: each has a connection of its own.
func mailConns(c *pgxpool.Config) { c.MaxConns = 8 }

// mailWorld is the service on the real tables, with the parts of other areas beside it.
type mailWorld struct {
	*Service
	db      *store.DB
	clock   *atomic.Int64
	dummies *atomic.Int64
	rules   *mailRules
	events  *mailEvents
	teller  *mailTeller
	names   *mailNames
	reach   *mailReach
	logs    *observer.ObservedLogs
}

// newMailWorld makes the service in a project of its own that has app passwords and the two services mail and calendar.
func newMailWorld(t *testing.T, change ...func(*pgxpool.Config)) (*mailWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zapcore.WarnLevel)
	clock := &atomic.Int64{}
	clock.Store(mailNow)
	rules := &mailRules{db: db, rows: store.NewTenantRules(db), domains: store.NewDomains(db)}
	w := &mailWorld{
		db: db, clock: clock, dummies: &atomic.Int64{}, rules: rules, logs: logs,
		events: &mailEvents{lines: store.NewAuditEvents(db), now: clock.Load},
		teller: &mailTeller{},
		names:  &mailNames{rules: rules, users: store.NewUsers(db), now: clock.Load},
		reach:  &mailReach{},
	}
	w.Service = New(Deps{
		DB: db, Passwords: store.NewAppPasswords(db), Users: store.NewUsers(db), Identifiers: store.NewIdentifiers(db),
		Memberships: store.NewMemberships(db), Tenants: store.NewTenants(db), Rules: rules, Events: w.events, Teller: w.teller,
		Resources: mailResources{}, Names: w.names, Reach: w.reach, Log: zap.New(core),
	})
	w.now = clock.Load
	w.dummy = func() string {
		w.dummies.Add(1)
		return dummyHash()
	}
	return w, mailWays(ctx, func(ways *identity.ProjectWays) { ways.AppPasswords, ways.BasicAuth = true, "app_passwords" })
}

// mailWays returns ctx for the same project with other settings.
func mailWays(ctx context.Context, change func(*identity.ProjectWays)) context.Context {
	project := identity.ProjectOf(ctx)
	change(&project.Ways)
	return identity.WithProject(ctx, project)
}

// mailBy returns ctx for a call of one person, and mailFrom for one of a resource server.
func mailBy(ctx context.Context, userID string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: userID})
}

func mailFrom(ctx context.Context, credential string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Credential: credential})
}

// mailID is the id of something in the project of ctx that a test calls by its name.
func mailID(ctx context.Context, name string) string { return identity.ProjectOf(ctx).ID + "-" + name }

// does runs a statement that a test needs and no store has.
func (w *mailWorld) does(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := w.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// mailAsks reads one value with a statement whose first argument is the project.
func mailAsks[T any](ctx context.Context, t *testing.T, w *mailWorld, sql string, args ...any) T {
	t.Helper()
	var got T
	require.NoError(t, w.db.QueryRow(ctx, sql, append([]any{identity.ProjectOf(ctx).ID}, args...)...).Scan(&got))
	return got
}

// person adds an account and returns its id.
func (w *mailWorld) person(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	id := mailID(ctx, name)
	w.does(ctx, t, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 1, 1)`,
		id, identity.ProjectOf(ctx).ID, name)
	return id
}

// issued gives an account the address the project issues.
func (w *mailWorld) issued(ctx context.Context, t *testing.T, userID, address string) {
	t.Helper()
	w.does(ctx, t, `UPDATE users SET account_address = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, userID, address)
}

// status gives an account another status.
func (w *mailWorld) status(ctx context.Context, t *testing.T, userID, status string) {
	t.Helper()
	w.does(ctx, t, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, userID, status)
}

// address gives an account a proved address and returns the id of the identifier.
func (w *mailWorld) address(ctx context.Context, t *testing.T, userID, address string, change ...func(*identity.Identifier)) string {
	t.Helper()
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: identity.KindEmail,
		Value: address, Address: address, Domain: domainOf(address), Use: identity.ForSignIn,
		State: identity.IdentifierActive, AddedAtMs: 1, ProvedAtMs: 1,
	}
	for _, by := range change {
		by(&row)
	}
	added, err := store.NewIdentifiers(w.db).Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row.ID
}

// company adds a company with a verified domain, whose rule allows app passwords or not.
func (w *mailWorld) company(ctx context.Context, t *testing.T, name, domain string, allowed bool) string {
	t.Helper()
	id := w.companyByDefault(ctx, t, name, domain)
	w.allow(ctx, t, id, allowed)
	return id
}

// companyByDefault adds a company with a verified domain that has set no rule.
func (w *mailWorld) companyByDefault(ctx context.Context, t *testing.T, name, domain string) string {
	t.Helper()
	id := mailID(ctx, name)
	w.does(ctx, t, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		id, identity.ProjectOf(ctx).ID, name)
	w.domain(ctx, t, id, domain, "")
	return id
}

// suspend stops a company, as the staff of the project do. It ends no app password, as only the staff's call does.
func (w *mailWorld) suspend(ctx context.Context, t *testing.T, tenantID string) {
	t.Helper()
	w.does(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, tenantID)
}

// domain verifies a domain for a company, as another name of one it has where alias is that one's.
func (w *mailWorld) domain(ctx context.Context, t *testing.T, tenantID, domain, alias string) {
	t.Helper()
	of := ""
	if alias != "" {
		of = mailID(ctx, alias)
	}
	w.does(ctx, t, `
		INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, alias_of_domain_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', 1, $5, 1, 1)`,
		mailID(ctx, domain), identity.ProjectOf(ctx).ID, tenantID, domain, of)
}

// allow lets a company's people have app passwords or not. It ends none, as only the settings of a company do.
func (w *mailWorld) allow(ctx context.Context, t *testing.T, tenantID string, allowed bool) {
	t.Helper()
	w.does(ctx, t, `
		INSERT INTO tenant_rules (project_id, tenant_id, members, guests, app_passwords_allowed, version, updated_by, updated_at_ms)
		VALUES ($1, $2, '{}', '{}', $3, 1, 'a test', 1)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET app_passwords_allowed = $3`,
		identity.ProjectOf(ctx).ID, tenantID, allowed)
}

// place puts somebody into a company by one of their addresses, in a status.
func (w *mailWorld) place(ctx context.Context, t *testing.T, tenantID, userID, identifierID, status string) {
	t.Helper()
	w.does(ctx, t, `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'added', 'member', $6, 1, 1)
		ON CONFLICT (project_id, tenant_id, user_id) DO UPDATE SET status = $6`,
		identity.NewID(), identity.ProjectOf(ctx).ID, tenantID, userID, identifierID, status)
}

// placeEnds sets when somebody's place in a company ends by itself.
func (w *mailWorld) placeEnds(ctx context.Context, t *testing.T, tenantID, userID string, atMs int64) {
	t.Helper()
	w.does(ctx, t, `UPDATE tenant_memberships SET ends_at_ms = $4 WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID, atMs)
}

// password gives an account a password, which counts as the way of a company where one is named.
func (w *mailWorld) password(ctx context.Context, t *testing.T, userID, password, tenantID string) {
	t.Helper()
	hash, err := passwords.Hash(password)
	require.NoError(t, err)
	require.NoError(t, store.NewUsers(w.db).SetPassword(ctx, userID, hash, false, 1))
	if tenantID == "" {
		return
	}
	require.NoError(t, store.NewCredentialsUnderTenant(w.db).Set(ctx, identity.CredentialUnderTenant{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: "password", TenantID: tenantID, AddedAtMs: 1,
	}))
}

// mailHuman is somebody with an address at a company and a place there by it.
type mailHuman struct{ ID, AddressID, TenantID string }

// alice adds Alice with alice@acme.example, at Acme, which allows app passwords.
func (w *mailWorld) alice(ctx context.Context, t *testing.T) mailHuman {
	t.Helper()
	acme := w.company(ctx, t, "acme", "acme.example", true)
	alice := w.person(ctx, t, "alice")
	address := w.address(ctx, t, alice, "alice@acme.example")
	w.place(ctx, t, acme, alice, address, identity.PlaceActive)
	return mailHuman{ID: alice, AddressID: address, TenantID: acme}
}

// makes makes an app password for the mail service, and returns it with its secret.
func (w *mailWorld) makes(ctx context.Context, t *testing.T, userID, identifierID string) (store.AppPasswordFor, string) {
	t.Helper()
	made, secret, err := w.Create(mailBy(ctx, userID), Wanted{Name: "Phone", IdentifierID: identifierID, Resource: mailResource})
	require.NoError(t, err)
	return made, secret
}

// signsIn asks as the mail service does, and returns whose the address and the password are.
func (w *mailWorld) signsIn(ctx context.Context, t *testing.T, address, password string) Found {
	t.Helper()
	found, err := w.Check(mailFrom(ctx, mailServer), address, password)
	require.NoError(t, err)
	return found
}

// rows returns every app password of the project by its id, as the table has it.
func (w *mailWorld) rows(ctx context.Context, t *testing.T) map[string]identity.AppPassword {
	t.Helper()
	found, err := w.db.Query(ctx, `SELECT id, project_id, user_id, identifier_id, name, resource, secret_sha256, created_at_ms, last_used_at_ms, ended_at_ms
		FROM app_passwords WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	all, err := pgx.CollectRows(found, pgx.RowToStructByName[identity.AppPassword])
	require.NoError(t, err)
	kept := make(map[string]identity.AppPassword, len(all))
	for _, row := range all {
		kept[row.ID] = row
	}
	return kept
}

// lines returns the audit lines of one type, as "tenant actor target details".
func (w *mailWorld) lines(ctx context.Context, t *testing.T, event string) []string {
	t.Helper()
	found, err := w.db.Query(ctx, `SELECT tenant_id || ' ' || actor || ' ' || target || ' ' || details::text
		FROM audit_events WHERE project_id = $1 AND event_type = $2 ORDER BY occurred_at_ms, id`, identity.ProjectOf(ctx).ID, event)
	require.NoError(t, err)
	lines, err := pgx.CollectRows(found, pgx.RowTo[string])
	require.NoError(t, err)
	return lines
}

// mailLine is the audit line of an app password of the account, as lines returns it.
func mailLine(tenantID string, row identity.AppPassword) string {
	return tenantID + " " + row.UserID + " " + row.UserID + ` {"resource": "` + row.Resource + `", "app_password_id": "` + row.ID + `"}`
}

// wrongs is how many wrong tries are counted against an account.
func (w *mailWorld) wrongs(ctx context.Context, t *testing.T, userID string) int {
	t.Helper()
	return mailAsks[int](ctx, t, w, `SELECT failed_login_count FROM users WHERE project_id = $1 AND id = $2`, userID)
}

// reasons returns why sign-ins were refused since the last look, from the log.
func (w *mailWorld) reasons() []refusal.Reason {
	var reasons []refusal.Reason
	for _, line := range w.logs.TakeAll() {
		if reason, ok := line.ContextMap()["reason"].(string); ok && line.Message == refusal.MsgRPC {
			reasons = append(reasons, refusal.Reason(reason))
		}
	}
	return reasons
}

// meanwhile makes a change in a transaction, and a call while that is open. The transaction ends once the call waits
// for it. It returns what the call answered.
func (w *mailWorld) meanwhile(ctx context.Context, t *testing.T, change func(ctx context.Context) error, call func() error) error {
	t.Helper()
	answered := make(chan error, 1)
	require.NoError(t, w.db.InTx(ctx, func(inside context.Context) error {
		if err := change(inside); err != nil {
			return err
		}
		var pid int32
		if err := w.db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { answered <- call() }()
		for len(answered) == 0 {
			var waits bool
			err := w.db.QueryRow(ctx,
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

// mailAtOnce makes n calls at the same moment and returns what each answered.
func mailAtOnce(n int, call func(n int) error) []error {
	errs, start := make([]error, n), make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			errs[i] = call(i)
		})
	}
	close(start)
	wg.Wait()
	return errs
}

// mailRefused asserts that a call was refused for a reason.
func mailRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.NotEmpty(t, refused.Say)
}

// mailResources knows the two services of the project by their credentials.
type mailResources struct{}

func (mailResources) Of(_ context.Context, credentialID string) (string, error) {
	switch credentialID {
	case mailServer:
		return mailResource, nil
	case calendarServer:
		return otherResource, nil
	default:
		return "", errMailFault
	}
}

func (mailResources) Registered(_ context.Context, resource string) (bool, error) {
	return resource == mailResource || resource == otherResource, nil
}

// mailRules reads the real domains and rules. A company that set no rule allows no app passwords.
type mailRules struct {
	identity.Rules
	db      *store.DB
	rows    *store.TenantRules
	domains *store.Domains
}

func (r *mailRules) of(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	set, err := r.rows.Of(ctx, tenantID)
	if err != nil || set == nil {
		return identity.TenantRule{TenantID: tenantID}, err
	}
	return *set, nil
}

func (r *mailRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	if !store.Inside(ctx) {
		return identity.TenantRule{}, errors.New("a rule is held in a transaction")
	}
	if _, err := store.NewTenants(r.db).Lock(ctx, tenantID); err != nil {
		return identity.TenantRule{}, err
	}
	return r.of(ctx, tenantID)
}

func (r *mailRules) Controller(ctx context.Context, domain string) (*identity.Controller, error) {
	control, err := r.domains.Control(ctx, domain)
	if err != nil || control == nil {
		return nil, err
	}
	rule, err := r.of(ctx, control.TenantID)
	if err != nil {
		return nil, err
	}
	return &identity.Controller{
		TenantID: control.TenantID, DomainID: control.ID, Domain: control.Domain.Domain,
		VerifiedAtMs: control.NameVerifiedAtMs, Rule: rule,
	}, nil
}

// mailEvents writes audit lines to the real table.
type mailEvents struct {
	identity.Events
	lines *store.AuditEvents
	now   func() int64
	fault error
}

func (e *mailEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if !store.Inside(ctx) {
		return errors.New("an audit line is written in the transaction of the change")
	}
	if e.fault != nil {
		return e.fault
	}
	for i := range lines {
		lines[i].ID, lines[i].ProjectID = identity.NewID(), identity.ProjectOf(ctx).ID
		lines[i].OccurredAtMs = e.now()
		if lines[i].Actor == "" {
			lines[i].Actor = identity.CallerOf(ctx).UserID
		}
	}
	return e.lines.Insert(ctx, lines)
}

// mailTeller keeps what people were told once the transaction it was told in is kept.
type mailTeller struct {
	identity.Teller
	mu    sync.Mutex
	kinds []string
	told  []identity.Told
}

func (m *mailTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	if !store.Inside(ctx) {
		return errors.New("a message is written in the transaction of the change")
	}
	store.After(ctx, func(context.Context) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.kinds, m.told = append(m.kinds, kind), append(m.told, about)
	})
	return nil
}

// mailNames reads an address in small letters and under the main domain of its company, keeps it as a digest where
// digests is set, and counts wrong tries in the real table.
type mailNames struct {
	rules   *mailRules
	users   *store.Users
	now     func() int64
	digests bool
	fault   error
}

func (n *mailNames) Typed(ctx context.Context, kind, typed string) (identity.Name, error) {
	if n.fault != nil {
		return identity.Name{}, n.fault
	}
	address := strings.ToLower(strings.TrimSpace(typed))
	mailbox, domain, found := strings.Cut(address, "@")
	if kind != identity.KindEmail || !found || mailbox == "" || domain == "" {
		return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "This is no email address.")
	}
	name := identity.Name{Kind: kind, Value: address, Address: address, Domain: domain}
	c, err := n.rules.Controller(ctx, domain)
	if err != nil {
		return identity.Name{}, err
	}
	if c != nil {
		name.Value = mailbox + "@" + c.Domain
	}
	return name, nil
}

func (n *mailNames) Kept(_ context.Context, name identity.Name) ([]identity.Name, error) {
	if !n.digests {
		return []identity.Name{name}, nil
	}
	older := name
	name.Value, name.Address, name.KeyVersion = mailDigest(name.Value, "2"), "", 2
	older.Value, older.Address, older.KeyVersion = mailDigest(older.Value, "1"), "", 1
	return []identity.Name{name, older}, nil
}

// mailDigest is what the project keeps of an address under one of its keys.
func mailDigest(address, key string) string { return hex.EncodeToString(digestOf(key + address)) }

func (n *mailNames) Wrong(ctx context.Context, userID string) error {
	if store.Inside(ctx) {
		return errors.New("a wrong try is counted outside a transaction")
	}
	now := n.now()
	_, err := n.users.CountWrong(ctx, userID, mailMost, now+mailLockMs, now)
	return err
}

// mailReach answers for a company that asks one step, or two where they are named in asksMore.
type mailReach struct {
	mu       sync.Mutex
	asksMore map[string]bool
	asked    []identity.SessionProof
	fault    error
}

func (r *mailReach) Would(_ context.Context, _ string, proved []identity.SessionProof, tenantID string) (own, company identity.Missing, heldBy string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, proved...)
	if r.asksMore[tenantID] {
		company = identity.Missing{nil}
	}
	return nil, company, tenantID, r.fault
}
