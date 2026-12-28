package gate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	checkHoldDays = 7
	// checkNow is the time of these tests, later than a hold is long.
	checkNow = int64(100*24*time.Hour) / int64(time.Millisecond)
	// checkServerSecret is the server's own secret, and checkSecret the one of every other credential that is right.
	checkServerSecret = "the-secret-of-the-server"
	checkSecret       = "the-secret-of-a-credential"
	checkWhy          = "asked by the owner"
)

// checkFill is who and what the calls of these tests are about, with "~" for the project. Alice owns Acme, Carol is an
// admin of it with every duty, and Bob a member. Robot is Alice's own, and Helper is Acme's. Dana owns the project.
const checkFill = `
	INSERT INTO users (id, project_id, name, role, status, created_at_ms, updated_at_ms) VALUES
		('~/alice', '~', 'Alice', 'member', 'active', 1, 1),
		('~/bob', '~', 'Bob', 'member', 'active', 1, 1),
		('~/carol', '~', 'Carol', 'member', 'active', 1, 1),
		('~/dana', '~', 'Dana', 'admin', 'active', 1, 1),
		('~/kid', '~', 'Kid', 'member', 'pending_parental_consent', 1, 1);
	INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES
		('~/acme', '~', 'Acme', 'claimed', 1, 1),
		('~/beta', '~', 'Beta', 'claimed', 1, 1);
	INSERT INTO tenant_rules (project_id, tenant_id, members, guests, non_human, break_glass_user_ids, version, updated_by, updated_at_ms) VALUES
		('~', '~/acme', '{}', '{}', '{"may_add": "members"}', '{~/alice}', 1, '~/alice', 1);
	INSERT INTO users (id, project_id, name, role, identity_kind, owner_user_id, created_at_ms, updated_at_ms) VALUES
		('~/robot', '~', 'Robot', 'member', 'non_human', '~/alice', 1, 1),
		('~/helper', '~', 'Helper', 'member', 'non_human', '', 1, 1);
	INSERT INTO non_human_identity_states (project_id, identity_id, owner_tenant_id, suspended_authority) VALUES
		('~', '~/robot', '', 0),
		('~', '~/helper', '~/acme', 0);
	INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, added_at_ms, value_key_version) VALUES
		('~/alice-address', '~', '~/alice', 'email', 'alice@acme.example', 'alice@acme.example', 'acme.example', 'sign_in', 'active', 1, 0),
		('~/bob-address', '~', '~/bob', 'email', 'bob@acme.example', 'bob@acme.example', 'acme.example', 'sign_in', 'active', 1, 0),
		('~/carol-address', '~', '~/carol', 'email', 'kept carol@acme.example', '', 'acme.example', 'sign_in', 'active', 1, 1),
		('~/alice-old', '~', '~/alice', 'email', 'alice@example.com', 'alice@example.com', 'example.com', 'recovery', 'active', 1, 0);
	INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, duties, status, created_at_ms, updated_at_ms) VALUES
		('~/1', '~', '~/acme', '~/alice', '~/alice-address', 'added', 'owner', '{}', 'active', 1, 1),
		('~/2', '~', '~/acme', '~/bob', '~/bob-address', 'added', 'member', '{}', 'active', 1, 1),
		('~/3', '~', '~/acme', '~/carol', '~/carol-address', 'added', 'admin', '{}', 'active', 1, 1),
		('~/4', '~', '~/acme', '~/robot', '', 'added', 'member', '{}', 'active', 1, 1),
		('~/5', '~', '~/acme', '~/helper', '', 'added', 'member', '{}', 'active', 1, 1);
	INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, created_at_ms, updated_at_ms) VALUES
		('~/acme-domain', '~', '~/acme', 'acme.example', 'dns_txt', 1, 1),
		('~/acme-shop', '~', '~/acme', 'shop.acme.example', 'dns_txt', 1, 1);
	INSERT INTO tenant_invitations (id, project_id, tenant_id, token_hash, email, role, expires_at_ms, created_at_ms) VALUES
		('~/acme-invitation', '~', '~/acme', 'one', 'erin@acme.example', 'member', 9, 1);
	INSERT INTO sign_in_connections (id, project_id, tenant_id, name, protocol, settings, state, version, created_by, created_at_ms) VALUES
		('~/acme-connection', '~', '~/acme', 'Acme', 'oidc', '{}', 'on', 1, '~/alice', 1);
	INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms) VALUES
		('~/open', '~', '~/open', '~/alice', 1),
		('~/recovered', '~', '~/recovered', '~/alice', 1);
	INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms) VALUES
		('~', '~/open', 'a', '', 'password', 1),
		('~', '~/recovered', 'b', '~/alice-old', 'email_code', 1);
	INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES
		('~', '~/alice', '~/kid', 1);
	INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES
		('~', '~/dana', 'owner', 1)`

// checkAsks is a small table with a row of each kind that the gate treats in its own way.
var checkAsks = map[string]identity.Rule{
	"Renew":            {Ask: identity.AskNothing},
	"ListMine":         {Ask: identity.AskSession, Held: true},
	"ChangeOwn":        {Ask: identity.AskOwnSpaceRecent},
	"Enrol":            {Ask: identity.AskOwnSpaceRecent, Ticket: "enrolment"},
	"ChangeTenant":     {Ask: identity.AskTenant, Role: identity.RoleAdmin, Recent: true, Staff: true},
	"ReadTenant":       {Ask: identity.AskTenant},
	"HostMail":         {Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyDomains, Staff: true, Credential: "mail_host"},
	"ActOnMember":      {Ask: identity.AskTenant, Role: identity.RoleAdmin, Duty: identity.DutyPeople, Over: true},
	"ChangeProject":    {Ask: identity.AskProject, ProjectRole: identity.RoleAdmin, Recent: true},
	"ServeTenant":      {Ask: identity.AskProject, ProjectRole: identity.RoleAdmin, Recent: true, Credential: tenantOperator},
	"ReadDirectory":    {Ask: identity.AskProject, Credential: directoryReader},
	"AskForApp":        {Ask: identity.AskProject, Credential: appClient},
	"AskForResource":   {Ask: identity.AskProject, Credential: resourceServer},
	"ChangeHost":       {Ask: identity.AskOperator, Recent: true},
	firstPlatformAdmin: {Ask: identity.AskOperator},
}

// checkID is the id of a row that checkFill, or a test, put into the project of ctx.
func checkID(ctx context.Context, name string) string { return identity.ProjectOf(ctx).ID + "/" + name }

// checkProjects serves every project by its id, but those refuse has an error for.
type checkProjects struct {
	identity.Projects
	refuse func(ctx context.Context, projectID string) error
}

func (p *checkProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == "" {
		return nil, errors.New("there is no such project")
	}
	if p.refuse != nil {
		if err := p.refuse(ctx, projectID); err != nil {
			return nil, err
		}
	}
	return checkProject(ctx, projectID), nil
}

func checkProject(ctx context.Context, projectID string) context.Context {
	return identity.WithProject(ctx, identity.Project{ID: projectID, Ways: identity.ProjectWays{
		Times: identity.Times{RecoveryHoldDays: checkHoldDays},
	}})
}

// checkSessions says that every session lacks the same, and keeps what it was asked and in which project. released says
// that a hold is over for every session, by another way it proved.
type checkSessions struct {
	asked    []string
	lacks    identity.Missing
	released bool
	err      error
}

func (s *checkSessions) Own(ctx context.Context, sid string, recent bool) (identity.Missing, error) {
	return s.answer("own", identity.ProjectOf(ctx).ID, sid, fmt.Sprintf("recent=%t", recent))
}

func (s *checkSessions) Strong(ctx context.Context, sid, tenantID string) (identity.Missing, error) {
	return s.answer("strong", identity.ProjectOf(ctx).ID, sid, "tenant="+tenantID)
}

func (s *checkSessions) Held(ctx context.Context, sid string) (bool, error) {
	_, err := s.answer("held", identity.ProjectOf(ctx).ID, sid)
	return !s.released, err
}

func (s *checkSessions) answer(asked ...string) (identity.Missing, error) {
	s.asked = append(s.asked, strings.Join(asked, " "))
	return s.lacks, s.err
}

// checkSecrets knows one app and one resource server, "app-one" and "resource-one", by checkSecret.
type checkSecrets struct{ err error }

func (s *checkSecrets) AppClient(ctx context.Context, clientID, secret string) (bool, error) {
	if identity.CallerOf(ctx).Network == "" {
		return false, errors.New("the tries of a network are counted, and nobody said which it is")
	}
	return clientID == "app-one" && secret == checkSecret, s.err
}

func (s *checkSecrets) ResourceServer(_ context.Context, id, secret string) (bool, error) {
	return id == "resource-one" && secret == checkSecret, s.err
}

// checkProducts knows whose each product is that somebody claimed.
type checkProducts struct {
	of  map[string]string
	err error
}

func (p *checkProducts) ProjectOfProduct(_ context.Context, product string) (string, error) {
	return p.of[product], p.err
}

// checkAddresses reads an address as everybody does, and says that it may be kept as it is or as a digest.
type checkAddresses struct{ err error }

func (a *checkAddresses) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	if kind != identity.KindEmail {
		return identity.Name{}, errors.New("the gate reads addresses alone")
	}
	return mailName(typed)
}

func (a *checkAddresses) Values(_ context.Context, n identity.Name) ([]string, error) {
	return []string{"kept " + n.Value, n.Value}, a.err
}

// checkEvents keeps the audit lines that were written, each with the project whose list it is in and who did it. It
// writes none inside a transaction, as a line of the gate stands whatever becomes of one.
type checkEvents struct {
	identity.Events
	mu    sync.Mutex
	lines []identity.AuditEvent
	err   error
}

func (e *checkEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if store.Inside(ctx) {
		return errors.New("a line of the gate is written outside a transaction")
	}
	if e.err != nil {
		return e.err
	}
	for _, line := range lines {
		line.ProjectID, line.Actor = identity.ProjectOf(ctx).ID, identity.CallerOf(ctx).By()
		e.lines = append(e.lines, line)
	}
	return nil
}

// taken returns the lines written since it was called last.
func (e *checkEvents) taken() []identity.AuditEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	lines := e.lines
	e.lines = nil
	return lines
}

// checkMeters returns Meters and what they counted, each number under its name and the values of its labels.
func checkMeters(t *testing.T) (Meters, func() map[string]int64) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	meters, err := NewMeters(provider.Meter("test"))
	require.NoError(t, err)
	return meters, func() map[string]int64 {
		var all metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &all))
		counted := map[string]int64{}
		for _, scope := range all.ScopeMetrics {
			for _, m := range scope.Metrics {
				sum, ok := m.Data.(metricdata.Sum[int64])
				require.True(t, ok, "%s is a %T", m.Name, m.Data)
				require.True(t, sum.IsMonotonic)
				for _, p := range sum.DataPoints {
					name := []string{m.Name}
					for _, label := range p.Attributes.ToSlice() {
						name = append(name, string(label.Key)+"="+label.Value.String())
					}
					counted[strings.Join(name, " ")] = p.Value
				}
			}
		}
		return counted
	}
}

// checkWorld is the gate of a server with three projects: shop, where checkFill is, staff, whose platform admin is Ann,
// and console, where Cora signs in, who is an admin of shop.
type checkWorld struct {
	*Service
	db       *store.DB
	cut      *storetest.Cut
	projects *checkProjects
	sessions *checkSessions
	secrets  *checkSecrets
	products *checkProducts
	events   *checkEvents
	logs     *observer.ObservedLogs
	counted  func() map[string]int64

	shop, staff, console context.Context
}

// newCheckWorld makes one on a real database. What change does to its connections comes after cut is there.
func newCheckWorld(t *testing.T, change ...func(*pgxpool.Config)) *checkWorld {
	t.Helper()
	cut := &storetest.Cut{}
	db, ctx := storetest.New(t, append([]func(*pgxpool.Config){cut.Into}, change...)...)
	in := func(ctx context.Context) context.Context { return checkProject(ctx, identity.ProjectOf(ctx).ID) }
	w := &checkWorld{db: db, cut: cut, shop: in(ctx), staff: in(storetest.Project(t, db)), console: in(storetest.Project(t, db))}
	_, err := db.Exec(w.shop, strings.ReplaceAll(checkFill, "~", identity.ProjectOf(ctx).ID))
	require.NoError(t, err)
	w.addHuman(w.staff, t, "ann")
	w.addHuman(w.console, t, "cora")
	w.exec(w.shop, t, `INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES ($1, $2, 'admin', 1)`,
		checkID(w.console, "cora"))
	w.serve(t)
	return w
}

// checkApart is the same without a database, for what asks nothing of one.
func checkApart(t *testing.T) *checkWorld {
	t.Helper()
	w := &checkWorld{
		shop: checkProject(t.Context(), rulesShop), staff: checkProject(t.Context(), rulesStaff),
		console: checkProject(t.Context(), rulesConsole),
	}
	w.serve(t)
	return w
}

// serve makes the gate of w, with everybody else it works with.
func (w *checkWorld) serve(t *testing.T) {
	t.Helper()
	w.projects, w.sessions, w.secrets, w.events = &checkProjects{}, &checkSessions{}, &checkSecrets{}, &checkEvents{}
	w.products = &checkProducts{}
	core, logs := observer.New(zapcore.DebugLevel)
	meters, counted := checkMeters(t)
	w.logs, w.counted = logs, counted
	w.Service = New(Deps{
		DB: w.db, Reads: store.NewGateReads(w.db), PlatformAdmins: store.NewPlatformAdmins(w.db),
		Sessions: w.sessions, Secrets: w.secrets, Addresses: &checkAddresses{}, Products: w.products,
		Projects: w.projects, Events: w.events,
		Asks: checkAsks, Meters: meters, Log: zap.New(core),
		Host: Host{
			ConsoleProjectID: identity.ProjectOf(w.console).ID, StaffProjectID: identity.ProjectOf(w.staff).ID,
			AdminSecret: checkServerSecret,
		},
	})
	w.now = func() int64 { return checkNow }
}

// exec writes what a test needs in the project of ctx, which is $1.
func (w *checkWorld) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := w.db.Exec(ctx, sql, append([]any{identity.ProjectOf(ctx).ID}, args...)...)
	require.NoError(t, err)
}

// addHuman adds an account to the project of ctx.
func (w *checkWorld) addHuman(ctx context.Context, t *testing.T, name string) {
	t.Helper()
	w.exec(ctx, t, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($2, $1, $3, 1, 1)`,
		checkID(ctx, name), name)
}

// grantAnn makes Ann a platform admin.
func (w *checkWorld) grantAnn(t *testing.T) {
	t.Helper()
	w.exec(w.staff, t, `INSERT INTO platform_admin_grants (project_id, user_id, created_at_ms) VALUES ($1, $2, 1)`,
		checkID(w.staff, "ann"))
}

// addKey adds a machine credential to the project of ctx, and returns its public id and the key that is sent for it.
func (w *checkWorld) addKey(ctx context.Context, t *testing.T, kind, status string) (publicID, key string) {
	t.Helper()
	publicID = strings.ReplaceAll(checkID(ctx, kind+"-"+status), "/", "-")
	w.exec(ctx, t, `
		INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms)
		VALUES ($2, $1, $3, $2, encode(sha256(convert_to($4, 'UTF8')), 'hex'), $5, 1)`,
		publicID, kind, checkSecret, status)
	return publicID, publicID + "." + checkSecret
}

// setRole gives somebody a role in Acme, as another call would.
func (w *checkWorld) setRole(t *testing.T, name, role string) {
	t.Helper()
	w.exec(w.shop, t, `UPDATE tenant_memberships SET role = $4 WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		checkID(w.shop, "acme"), checkID(w.shop, name), role)
}

// statements says how many statements run sends, but for the one that holds a connection to its project.
func (w *checkWorld) statements(run func()) int {
	var n int
	w.cut.When(func(sql string) storetest.Fate {
		if !strings.HasPrefix(sql, "SELECT set_config") {
			n++
		}
		return storetest.Answered
	})
	run()
	w.cut.When(nil)
	return n
}

// away runs something while no statement reaches the database.
func (w *checkWorld) away(run func()) {
	w.cut.When(func(string) storetest.Fate { return storetest.Lost })
	run()
	w.cut.When(nil)
}

// lines are the fields of every line with a message, in the order they were written.
func (w *checkWorld) lines(message string) []map[string]any {
	var lines []map[string]any
	for _, line := range w.logs.FilterMessage(message).All() {
		lines = append(lines, line.ContextMap())
	}
	return lines
}

// checkFrom is where a call came from, with nobody known.
func checkFrom() identity.Caller {
	return identity.Caller{Network: "203.0.113.7", UserAgent: "a browser", Language: "en"}
}

// checkHuman is somebody of the project of ctx with a session, and a token for no tenant.
func checkHuman(ctx context.Context, name string) identity.Caller {
	c := checkFrom()
	c.UserID, c.SID, c.ProjectID = checkID(ctx, name), checkID(ctx, "open"), identity.ProjectOf(ctx).ID
	c.Claims = identity.Claims{Kind: identity.ClaimPerson}
	return c
}

// checkInside is somebody with a token for Acme.
func checkInside(ctx context.Context, name, role string, duties ...string) identity.Caller {
	c := checkHuman(ctx, name)
	c.Claims.Tenant, c.Claims.TenantRole, c.Claims.TenantDuties = checkID(ctx, "acme"), role, duties
	return c
}

// checkOfProject is somebody with a role in the project of ctx.
func checkOfProject(ctx context.Context, name, role string) identity.Caller {
	c := checkHuman(ctx, name)
	c.Claims.Role = role
	return c
}
