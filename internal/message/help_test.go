package message

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	helpADay      = int64(24 * 60 * 60 * 1000)
	helpStart     = 365 * helpADay // The time the tests begin at.
	helpHome      = "192.0.2.1"    // The network most of them ask from.
	helpElsewhere = "198.51.100.7"
	helpWhy       = "I lost my phone."
)

var (
	errHelpBroken  = errors.New("the fake is broken")
	errHelpOutside = errors.New("an audit line outside the transaction of what it tells of")
)

// helpConns lets two transactions of one test run at the same time.
func helpConns(c *pgxpool.Config) { c.MaxConns = 6 }

// helpProjects gives the context of a project its settings, as helpSettings, and the look the test wants.
type helpProjects struct {
	identity.Projects
	w *helpWorld
}

type helpSettings struct{}

func (p helpProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == "" {
		return nil, errHelpBroken
	}
	return context.WithValue(identity.WithProject(ctx, identity.Project{ID: projectID, Look: p.w.look}), helpSettings{}, projectID), nil
}

// helpWorld is the service on the real tables. What another area does is a fake.
type helpWorld struct {
	*Service
	clock    atomic.Int64
	accounts *helpAccounts
	domains  *helpDomains
	lines    *helpLines
	relay    *helpRelay
	limits   HelpLimits
	limitsBy error // what reading the limits fails with
	look     identity.ProjectLook
	logs     *observer.ObservedLogs
	counts   *sdkmetric.ManualReader
}

func newHelpWorld(t *testing.T, change ...func(*pgxpool.Config)) (*helpWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zapcore.InfoLevel)
	w := &helpWorld{
		accounts: &helpAccounts{db: db},
		domains:  &helpDomains{},
		lines:    &helpLines{},
		relay:    &helpRelay{route: FromHost},
		limits:   HelpLimits{PerTenant: 10, PerSource: 10},
		logs:     logs,
		counts:   sdkmetric.NewManualReader(),
	}
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(w.counts))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	meters, err := NewMeters(provider)
	require.NoError(t, err)

	w.Service = New(Deps{
		DB:            db,
		Outgoing:      store.NewOutgoingMessages(db),
		Recipients:    store.NewRecipients(db),
		Undeliverable: store.NewUndeliverableAddresses(db),
		Senders:       store.NewSenderDomains(db),
		Reports:       store.NewInvitationReports(db),
		Helps:         store.NewHelpRequests(db),
		Events:        w.lines,
		Projects:      helpProjects{w: w},
		Rules:         w.domains,
		Accounts:      w.accounts,
		Mail:          w.relay,
		Words:         helpWords{},
		Digests:       helpDigests{},
		PublicMail:    helpPublicMail{},
		HelpLimits:    func(context.Context) (HelpLimits, error) { return w.limits, w.limitsBy },
		Key:           []byte("a server's secret"),
		Meters:        meters,
		Log:           zap.New(core),
	})
	w.clock.Store(helpStart)
	w.now = w.clock.Load
	return w, ctx
}

// helpAccounts finds who holds an address in the table itself. before runs first where a test sets it, and what it
// answers is the answer.
type helpAccounts struct {
	identity.Accounts
	db     *store.DB
	before func(address string) error
}

func (a *helpAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	if a.before != nil {
		if err := a.before(n.Value); err != nil {
			return nil, err
		}
	}
	var held identity.Identifier
	err := a.db.QueryRow(ctx, `
		SELECT user_id, state FROM identifiers WHERE project_id = $1 AND kind = $2 AND value = $3 AND state <> 'taken_back'`,
		identity.ProjectOf(ctx).ID, n.Kind, n.Value).Scan(&held.UserID, &held.State)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &held, err
}

// helpDomains knows the main name of a company's domain by each of its names. tenantID is the company.
type helpDomains struct {
	identity.Rules
	main     map[string]string
	tenantID string
	err      error
}

func (d *helpDomains) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	main, verified := d.main[domain]
	if d.err != nil || !verified {
		return nil, d.err
	}
	return &identity.Controller{TenantID: d.tenantID, Domain: main}, nil
}

// helpLines keeps the audit lines that are written in a transaction, and refuses any other.
type helpLines struct {
	identity.Events
	mu   sync.Mutex
	kept []identity.AuditEvent
	err  error
}

func (l *helpLines) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	if !store.Inside(ctx) {
		return errHelpOutside
	}
	for _, line := range lines {
		line.ProjectID = identity.ProjectOf(ctx).ID
		l.kept = append(l.kept, line)
	}
	return nil
}

// of returns the lines of the project of ctx.
func (l *helpLines) of(ctx context.Context) []identity.AuditEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	var lines []identity.AuditEvent
	for _, line := range l.kept {
		if line.ProjectID == identity.ProjectOf(ctx).ID {
			lines = append(lines, line)
		}
	}
	return lines
}

type helpRelay struct {
	Mail
	route string
	err   error
}

func (r *helpRelay) Route(context.Context) (string, error) { return r.route, r.err }

type helpWords struct{ Words }

func (helpWords) CheckFields(string, map[string]string, map[string]string) error { return nil }

type helpDigests struct{}

func (helpDigests) Digests(context.Context, string) ([][]byte, error) { return nil, nil }

type helpPublicMail struct{}

func (helpPublicMail) IsPublicEmailDomain(string) bool { return false }

// company adds a company and returns its id.
func (w *helpWorld) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	id := identity.NewID()
	_, err := w.DB.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		id, identity.ProjectOf(ctx).ID, name)
	require.NoError(t, err)
	return id
}

// person adds an account that signs in with an address, and returns its id. madeBy is the company that made it, or
// empty for one the person made.
func (w *helpWorld) person(ctx context.Context, t *testing.T, name, address, madeBy string) string {
	t.Helper()
	id, projectID := identity.NewID(), identity.ProjectOf(ctx).ID
	_, err := w.DB.Exec(ctx, `
		INSERT INTO users (id, project_id, name, email, managed_by_tenant_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', $4, 1, 1)`, id, projectID, name, madeBy)
	require.NoError(t, err)
	_, domain, _ := strings.Cut(address, "@")
	_, err = w.DB.Exec(ctx, `
		INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, is_main, state, added_at_ms, proved_at_ms)
		VALUES ($1, $2, $3, 'email', $4, $5, $6, true, 'active', 1, 1)`,
		helpAddressOf(id), projectID, id, address, address, domain)
	require.NoError(t, err)
	return id
}

// helpAddressOf is the id of the identifier that person gave an account.
func helpAddressOf(userID string) string { return userID + "-address" }

// place puts an account in a company, by its address.
func (w *helpWorld) place(ctx context.Context, t *testing.T, tenantID, userID, role string) {
	t.Helper()
	_, err := w.DB.Exec(ctx, `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, identifier_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'added', $5, $6, 1, 1)`,
		identity.NewID(), identity.ProjectOf(ctx).ID, tenantID, userID, role, helpAddressOf(userID))
	require.NoError(t, err)
}

// made adds an account that a company made, as one of its members.
func (w *helpWorld) made(ctx context.Context, t *testing.T, tenantID, name, address string) string {
	t.Helper()
	id := w.person(ctx, t, name, address, tenantID)
	w.place(ctx, t, tenantID, id, "member")
	return id
}

// madeByName adds an account that a company made and that has only the username the company gave, as one of its members.
func (w *helpWorld) madeByName(ctx context.Context, t *testing.T, tenantID, name, username string) string {
	t.Helper()
	id := w.made(ctx, t, tenantID, name, username)
	w.only(ctx, t, id, "kind", identity.KindUsername)
	return id
}

// only changes a column of the one identifier an account has.
func (w *helpWorld) only(ctx context.Context, t *testing.T, userID, column, value string) {
	t.Helper()
	tag, err := w.DB.Exec(ctx, `UPDATE identifiers SET `+pgx.Identifier{column}.Sanitize()+` = $3 WHERE project_id = $1 AND user_id = $2`,
		identity.ProjectOf(ctx).ID, userID, value)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

// acme adds Acme with its owner Alice and its admin Bob, and returns its id. Both made their own accounts.
func (w *helpWorld) acme(ctx context.Context, t *testing.T) string {
	t.Helper()
	id := w.company(ctx, t, "Acme")
	w.place(ctx, t, id, w.person(ctx, t, "Alice", "alice@acme.example", ""), "owner")
	w.place(ctx, t, id, w.person(ctx, t, "Bob", "bob@acme.example", ""), "admin")
	return id
}

// ask is a request for help with an address in the project of ctx, made now.
func (w *helpWorld) ask(ctx context.Context, address string) helpAsk {
	return helpAsk{
		ProjectID: identity.ProjectOf(ctx).ID, Email: address, Reason: helpWhy, Network: helpHome, UserAgent: "a browser", AtMs: w.now(),
	}
}

// runs files requests until stop is called, which returns when all of them are filed.
func (w *helpWorld) runs(t *testing.T) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- w.RunHelp(ctx) }()
	return func() {
		t.Helper()
		cancel()
		require.NoError(t, <-ended)
	}
}

// list returns the requests on the list of the project of ctx, newest first.
func (w *helpWorld) list(ctx context.Context, t *testing.T) []store.HelpRequest {
	t.Helper()
	requests, err := w.Helps.List(ctx, identity.ProjectOf(ctx).ID, "", 0, "", 1000)
	require.NoError(t, err)
	return requests
}

// listed returns the addresses on that list.
func (w *helpWorld) listed(ctx context.Context, t *testing.T) []string {
	t.Helper()
	addresses := []string{}
	for _, r := range w.list(ctx, t) {
		addresses = append(addresses, r.Email)
	}
	return addresses
}

// waits puts a request on the list and returns its id.
func (w *helpWorld) waits(ctx context.Context, t *testing.T, address string, atMs int64) string {
	t.Helper()
	r := store.HelpRequest{ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Email: address, Status: store.HelpPending, CreatedAtMs: atMs}
	kept, err := w.Helps.Add(ctx, r, 1000, 0)
	require.NoError(t, err)
	require.True(t, kept)
	return r.ID
}

// helpMail is a message to a company's admin that somebody asks for help.
type helpMail struct {
	To       string
	UserID   string
	TenantID string
	EventID  string
	Fields   map[string]string
}

// mail returns those messages of the project of ctx, by when they were kept and then by address.
func (w *helpWorld) mail(ctx context.Context, t *testing.T) []helpMail {
	t.Helper()
	rows, err := w.DB.Query(ctx, `
		SELECT to_address, user_id, tenant_id, event_id, fields FROM outgoing_messages
		WHERE project_id = $1 AND kind = 'help_asked' ORDER BY created_at_ms, to_address`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	mail, err := pgx.CollectRows(rows, pgx.RowToStructByPos[helpMail])
	require.NoError(t, err)
	return mail
}

// notices returns the ids of the times a company of the project of ctx was told, oldest first.
func (w *helpWorld) notices(ctx context.Context, t *testing.T) []string {
	t.Helper()
	rows, err := w.DB.Query(ctx, `SELECT id FROM managed_help_notices WHERE project_id = $1 ORDER BY created_at_ms, id`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return ids
}

// counted returns what identity_help_requests_total says of the project of ctx, by outcome.
func (w *helpWorld) counted(ctx context.Context, t *testing.T) map[string]int64 {
	t.Helper()
	var all metricdata.ResourceMetrics
	require.NoError(t, w.counts.Collect(ctx, &all))
	counts := map[string]int64{}
	for _, scope := range all.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "identity_help_requests_total" {
				continue
			}
			sum, isSum := m.Data.(metricdata.Sum[int64])
			require.True(t, isSum, "it is a %T", m.Data)
			for _, p := range sum.DataPoints {
				project, _ := p.Attributes.Value("project")
				outcome, _ := p.Attributes.Value("outcome")
				if project.AsString() == identity.ProjectOf(ctx).ID {
					counts[outcome.AsString()] += p.Value
				}
			}
		}
	}
	return counts
}

// logged returns what the lines of the log under a message say. None of them may have an address in it.
func (w *helpWorld) logged(t *testing.T, message string) []map[string]any {
	t.Helper()
	said := []map[string]any{}
	for _, line := range w.logs.FilterMessage(message).All() {
		fields := line.ContextMap()
		assert.NotRegexp(t, `@(acme|beta|example)\.`, fmt.Sprint(fields))
		said = append(said, fields)
	}
	return said
}

func helpRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
}

// helpSays checks an audit line, and what its details say.
func helpSays(t *testing.T, want identity.AuditEvent, details string, got identity.AuditEvent) {
	t.Helper()
	assert.JSONEq(t, details, string(got.Details))
	got.Details = nil
	assert.Equal(t, want, got)
}

// helpArrives waits until another goroutine is where a test wants it.
func helpArrives(t *testing.T, there <-chan struct{}) {
	t.Helper()
	select {
	case <-there:
	case <-time.After(time.Minute):
		require.FailNow(t, "it never got there")
	}
}

func TestAskHelp(t *testing.T) {
	t.Parallel()

	t.Run("the answer says nothing of the address", func(t *testing.T) {
		t.Parallel()
		var statements atomic.Int64
		wire := &storetest.Cut{}
		w, ctx := newHelpWorld(t, wire.Into)
		w.person(ctx, t, "Alice", "alice@acme.example", "")
		acme := w.company(ctx, t, "Acme")
		w.made(ctx, t, acme, "Carol", "carol@acme.example")
		w.madeByName(ctx, t, acme, "Dave", "dave@acme.example")
		wire.When(func(string) storetest.Fate {
			statements.Add(1)
			return storetest.Answered
		})

		for _, address := range []string{"alice@acme.example", "nobody@example.com", "carol@acme.example", "dave@acme.example"} {
			require.NoError(t, w.AskHelp(ctx, address, helpWhy))
		}
		assert.Zero(t, statements.Load(), "nothing is read before the answer")
		assert.Len(t, w.asked, 4)
		assert.Zero(t, w.logs.Len())
	})

	t.Run("what was typed is kept in its bounds", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		ctx = identity.WithCaller(ctx, identity.Caller{Network: helpHome, UserAgent: strings.Repeat("b", 600)})

		// 3000 bytes, the 1024th of which is in the middle of a letter.
		reason := " " + "e" + strings.Repeat("é", 1499) + "e\n"
		require.NoError(t, w.AskHelp(ctx, " Alice@Acme.example ", reason))
		assert.Equal(t, helpAsk{
			ProjectID: identity.ProjectOf(ctx).ID, Email: "alice@acme.example", Reason: "e" + strings.Repeat("é", 511),
			Network: helpHome, UserAgent: strings.Repeat("b", userAgentBytes), AtMs: helpStart,
		}, <-w.asked)

		require.NoError(t, w.AskHelp(ctx, "alice@acme.example", "a\x00b\xffc"))
		assert.Equal(t, "abc", (<-w.asked).Reason, "the tables take no zero byte and nothing that is no text")
	})

	for name, address := range map[string]string{
		"nothing":            "",
		"only spaces":        "  ",
		"no @":               "alice",
		"no @ where it ends": strings.Repeat("a", addressBytes) + "@acme.example",
	} {
		t.Run("no address: "+name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHelpWorld(t)
			helpRefused(t, w.AskHelp(ctx, address, helpWhy), connect.CodeInvalidArgument, refusal.HelpAddressInvalid)
			assert.Empty(t, w.asked)
		})
	}

	t.Run("too many wait", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		for range helpWaiting {
			require.NoError(t, w.AskHelp(ctx, "nobody@example.com", helpWhy))
		}
		assert.Empty(t, w.logged(t, "admin_help_dropped"))

		require.NoError(t, w.AskHelp(ctx, "alice@acme.example", helpWhy), "the answer is the same")
		assert.Len(t, w.asked, helpWaiting)
		assert.Equal(t, []map[string]any{{"project_id": identity.ProjectOf(ctx).ID}}, w.logged(t, "admin_help_dropped"))
		assert.Equal(t, map[string]int64{"dropped": 1}, w.counted(ctx, t))
	})
}

func TestRunHelp(t *testing.T) {
	t.Parallel()

	t.Run("filed after the answer", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		there, goOn := make(chan struct{}), make(chan struct{})
		w.accounts.before = func(string) error {
			close(there)
			<-goOn
			return nil
		}
		stop := w.runs(t)
		require.NoError(t, w.AskHelp(ctx, "nobody@example.com", helpWhy))
		helpArrives(t, there)
		assert.Empty(t, w.listed(ctx, t))

		close(goOn)
		stop()
		assert.Equal(t, []string{"nobody@example.com"}, w.listed(ctx, t), "the end waits for what is being filed")
	})

	t.Run("one that fails does not stop the next", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		w.accounts.before = func(address string) error {
			switch address {
			case "fails@example.com":
				return errHelpBroken
			case "panics@example.com":
				panic("the fake fell over " + address)
			}
			return nil
		}
		// More of each than are filed at once, so that no filer is left where one of them ends it.
		for range 2 * helpAtOnce {
			require.NoError(t, w.AskHelp(ctx, "fails@example.com", helpWhy))
			require.NoError(t, w.AskHelp(ctx, "panics@example.com", helpWhy))
		}
		require.NoError(t, w.AskHelp(ctx, "nobody@example.com", helpWhy))

		w.runs(t)()
		assert.Equal(t, []string{"nobody@example.com"}, w.listed(ctx, t))
		failed, fell := w.logged(t, "admin_help_failed"), w.logged(t, "admin_help_panic")
		assert.Len(t, failed, 2*helpAtOnce)
		assert.Len(t, fell, 2*helpAtOnce)
		for _, line := range append(failed, fell...) {
			assert.Equal(t, identity.ProjectOf(ctx).ID, line["project_id"])
		}
		for _, line := range fell {
			assert.Equal(t, "the fake fell over <address>", line["panic"], "whose request it was is in no line")
		}
		assert.Equal(t, map[string]int64{"filed": 1, "failed": 4 * helpAtOnce}, w.counted(ctx, t))
	})

	t.Run("two projects keep apart", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		other := storetest.Project(t, w.DB)
		require.NoError(t, w.AskHelp(ctx, "alice@example.com", helpWhy))
		require.NoError(t, w.AskHelp(other, "bob@example.com", helpWhy))

		w.runs(t)()
		assert.Equal(t, []string{"alice@example.com"}, w.listed(ctx, t))
		assert.Equal(t, []string{"bob@example.com"}, w.listed(other, t))
		assert.Equal(t, map[string]int64{"filed": 1}, w.counted(other, t))
	})

	t.Run("each with the settings of its project", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		w.HelpLimits = func(ctx context.Context) (HelpLimits, error) {
			if ctx.Value(helpSettings{}) != identity.ProjectOf(ctx).ID {
				return HelpLimits{}, errHelpBroken
			}
			return w.limits, nil
		}
		acme := w.acme(ctx, t)
		dora := w.made(ctx, t, acme, "Dora", "dora@acme.example")
		require.NoError(t, w.AskHelp(ctx, "dora@acme.example", helpWhy))
		require.NoError(t, w.AskHelp(identity.WithProject(ctx, identity.Project{}), "bob@example.com", helpWhy))

		w.runs(t)()
		assert.Equal(t, map[string]int64{"told": 1}, w.counted(ctx, t), "the admins of %s are told of %s", acme, dora)
		assert.Len(t, w.logs.FilterMessage("admin_help_failed").All(), 1, "the one of no project is lost, with a line")
	})

	t.Run("what waits when the server stops is filed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		waiting := []string{"alice@example.com", "bob@example.com", "carol@example.com"}
		for _, address := range waiting {
			require.NoError(t, w.AskHelp(ctx, address, helpWhy))
		}
		over, cancel := context.WithCancel(t.Context())
		cancel()
		require.NoError(t, w.RunHelp(over))
		assert.ElementsMatch(t, waiting, w.listed(ctx, t))
		assert.Empty(t, w.asked)
	})
}

func TestFileHelp(t *testing.T) {
	t.Parallel()

	for name, who := range map[string]func(ctx context.Context, t *testing.T, w *helpWorld){
		"an address nobody has": func(context.Context, *testing.T, *helpWorld) {},
		"an account a person made": func(ctx context.Context, t *testing.T, w *helpWorld) {
			t.Helper()
			w.place(ctx, t, w.acme(ctx, t), w.person(ctx, t, "Carol", "carol@acme.example", ""), "member")
		},
		"an address the account does not have yet": func(ctx context.Context, t *testing.T, w *helpWorld) {
			t.Helper()
			w.only(ctx, t, w.made(ctx, t, w.acme(ctx, t), "Carol", "carol@acme.example"), "state", identity.IdentifierOffered)
		},
		"a username, where the domain is no company's": func(ctx context.Context, t *testing.T, w *helpWorld) {
			t.Helper()
			w.madeByName(ctx, t, w.acme(ctx, t), "Carol", "carol@acme.example")
		},
		"a username of another company than the domain's": func(ctx context.Context, t *testing.T, w *helpWorld) {
			t.Helper()
			acme := w.acme(ctx, t)
			w.madeByName(ctx, t, acme, "Carol", "carol@acme.example")
			w.domains.main, w.domains.tenantID = map[string]string{"acme.example": "acme.example"}, w.company(ctx, t, "Beta")
		},
		"a username a person chose": func(ctx context.Context, t *testing.T, w *helpWorld) {
			t.Helper()
			acme := w.acme(ctx, t)
			carol := w.person(ctx, t, "Carol", "carol@acme.example", "")
			w.place(ctx, t, acme, carol, "member")
			w.only(ctx, t, carol, "kind", identity.KindUsername)
			w.domains.main, w.domains.tenantID = map[string]string{"acme.example": "acme.example"}, acme
		},
		"a company with nobody to tell": func(ctx context.Context, t *testing.T, w *helpWorld) {
			t.Helper()
			w.made(ctx, t, w.company(ctx, t, "Acme"), "Carol", "carol@acme.example")
		},
	} {
		t.Run("on the list: "+name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHelpWorld(t)
			who(ctx, t, w)
			projectID := identity.ProjectOf(ctx).ID

			require.NoError(t, w.fileHelp(ctx, w.ask(ctx, "carol@acme.example")))
			list := w.list(ctx, t)
			require.Len(t, list, 1)
			require.NotEmpty(t, list[0].ID)
			assert.Equal(t, store.HelpRequest{
				ID: list[0].ID, ProjectID: projectID, Email: "carol@acme.example", Reason: helpWhy, SourceIP: helpHome,
				UserAgent: "a browser", Status: store.HelpPending, CreatedAtMs: helpStart,
			}, list[0])
			assert.Empty(t, w.mail(ctx, t))
			assert.Equal(t, map[string]int64{"filed": 1}, w.counted(ctx, t))

			lines := w.lines.of(ctx)
			require.Len(t, lines, 1)
			helpSays(t, identity.AuditEvent{
				ProjectID: projectID, EventType: "admin_help_requested", Target: list[0].ID, IPAddress: helpHome,
				UserAgent: "a browser", Success: true, OccurredAtMs: helpStart,
			}, `{"email": "carol@acme.example"}`, lines[0])
		})
	}

	t.Run("on the list: what no mailbox can be called", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		w.accounts.before = func(string) error { return errHelpBroken }
		require.NoError(t, w.fileHelp(ctx, w.ask(ctx, "carol@acme")), "nobody is asked who holds it")
		assert.Equal(t, []string{"carol@acme"}, w.listed(ctx, t))
	})

	t.Run("the fourth within a day is not kept", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		for i := range int64(4) {
			w.clock.Store(helpStart + i)
			require.NoError(t, w.fileHelp(ctx, w.ask(ctx, "nobody@example.com")))
		}
		require.NoError(t, w.fileHelp(ctx, w.ask(ctx, "somebody@example.com")))
		assert.Len(t, w.list(ctx, t), 4)
		assert.Len(t, w.lines.of(ctx), 4)
		assert.Equal(t, map[string]int64{"filed": 4, "too_many": 1}, w.counted(ctx, t))
		assert.Equal(t, []map[string]any{{"project_id": identity.ProjectOf(ctx).ID}}, w.logged(t, "admin_help_rate_limited"))

		w.clock.Store(helpStart + helpADay + 1)
		require.NoError(t, w.fileHelp(ctx, w.ask(ctx, "nobody@example.com")))
		assert.Len(t, w.list(ctx, t), 5, "the first is older than a day")
	})

	t.Run("one its company made goes there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		acme := w.acme(ctx, t)
		w.domains.main = map[string]string{"acme.example": "acme.example", "acme.test": "acme.example"}
		w.domains.tenantID = acme
		w.made(ctx, t, acme, "Carol", "carol@acme.example")
		dave := w.made(ctx, t, acme, "Dave", "dave@acme.example")

		require.NoError(t, w.fileHelp(ctx, w.ask(ctx, "carol@acme.example")))
		assert.Empty(t, w.list(ctx, t))
		assert.Len(t, w.mail(ctx, t), 2)

		require.NoError(t, w.fileHelp(ctx, w.ask(ctx, "dave@acme.test")))
		assert.Empty(t, w.list(ctx, t))
		lines := w.lines.of(ctx)
		require.Len(t, lines, 2)
		assert.Equal(t, dave, lines[1].Target, "the company's domain has another name")
	})

	t.Run("one with only a username from its company goes there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		acme := w.acme(ctx, t)
		w.domains.main = map[string]string{"acme.example": "acme.example", "acme.test": "acme.example"}
		w.domains.tenantID = acme
		for typed, username := range map[string]string{"line-7@acme.example": "line-7@acme.example", "line-8@acme.test": "line-8@acme.example"} {
			worker := w.madeByName(ctx, t, acme, "", username)
			require.NoError(t, w.fileHelp(ctx, w.ask(ctx, typed)))
			assert.Empty(t, w.list(ctx, t), "%s is no matter for the project's list", typed)
			lines := w.lines.of(ctx)
			require.NotEmpty(t, lines)
			assert.Equal(t, worker, lines[len(lines)-1].Target)
		}
		mail := w.mail(ctx, t)
		require.Len(t, mail, 4)
		assert.Subset(t, []string{"alice@acme.example", "bob@acme.example"}, []string{mail[0].To, mail[1].To, mail[2].To, mail[3].To})
		assert.Equal(t, map[string]int64{"told": 2}, w.counted(ctx, t))
	})

	t.Run("one its company switched off goes there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		carol := w.made(ctx, t, w.acme(ctx, t), "Carol", "carol@acme.example")
		w.only(ctx, t, carol, "state", identity.IdentifierSuspended)
		_, err := w.DB.Exec(ctx, `UPDATE tenant_memberships SET status = 'suspended' WHERE project_id = $1 AND user_id = $2`,
			identity.ProjectOf(ctx).ID, carol)
		require.NoError(t, err)
		require.NoError(t, w.fileHelp(ctx, w.ask(ctx, "carol@acme.example")))
		assert.Empty(t, w.list(ctx, t))
		assert.Len(t, w.mail(ctx, t), 2)
	})

	t.Run("on the list: a name no account can have", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		w.accounts.before = func(string) error {
			return identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "This is no name.")
		}
		require.NoError(t, w.fileHelp(ctx, w.ask(ctx, "car(ol@acme.example")))
		assert.Equal(t, []string{"car(ol@acme.example"}, w.listed(ctx, t))
	})

	for name, breaks := range map[string]func(w *helpWorld){
		"who holds the address":  func(w *helpWorld) { w.accounts.before = func(string) error { return errHelpBroken } },
		"whose the domain is":    func(w *helpWorld) { w.domains.err = errHelpBroken },
		"writing the audit line": func(w *helpWorld) { w.lines.err = errHelpBroken },
	} {
		t.Run("a failure keeps nothing: "+name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHelpWorld(t)
			breaks(w)
			err := w.fileHelp(ctx, w.ask(ctx, "nobody@example.com"))
			require.ErrorIs(t, err, errHelpBroken)
			assert.NotContains(t, err.Error(), "example.com")
			assert.Empty(t, w.list(ctx, t))
			assert.Empty(t, w.counted(ctx, t))
		})
	}
}

func TestNamesTyped(t *testing.T) {
	t.Parallel()
	w, ctx := newHelpWorld(t)
	w.domains.main, w.domains.tenantID = map[string]string{"acme.example": "acme.example", "acme.test": "acme.example"}, "acme"
	for name, tc := range map[string]struct {
		typed    string
		want     []identity.Name
		tenantID string
	}{
		"nobody's domain": {
			typed: "alice+news@example.com",
			want:  []identity.Name{{Kind: identity.KindEmail, Value: "alice@example.com", Address: "alice+news@example.com", Domain: "example.com"}},
		},
		"a company's domain": {
			typed: "alice@acme.example",
			want: []identity.Name{
				{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"},
				{Kind: identity.KindUsername, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"},
			},
			tenantID: "acme",
		},
		"another name of it": {
			typed: "alice@acme.test",
			want: []identity.Name{
				{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.test", Domain: "acme.test"},
				{Kind: identity.KindUsername, Value: "alice@acme.example", Address: "alice@acme.test", Domain: "acme.test"},
			},
			tenantID: "acme",
		},
		"what mail leaves out is part of a username": {
			typed: "alice+news@acme.example",
			want: []identity.Name{
				{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice+news@acme.example", Domain: "acme.example"},
				{Kind: identity.KindUsername, Value: "alice+news@acme.example", Address: "alice+news@acme.example", Domain: "acme.example"},
			},
			tenantID: "acme",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, tenantID, err := w.namesTyped(ctx, tc.typed)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.tenantID, tenantID)
		})
	}
	for _, typed := range []string{"@", "alice@", "@acme.example", "+news@acme.example", "alice@acme", "ali ce@acme.example"} {
		t.Run("no mailbox: "+typed, func(t *testing.T) {
			names, _, err := w.namesTyped(ctx, typed)
			require.NoError(t, err)
			assert.Empty(t, names)
		})
	}
}

// helpManaged is the audit line of a request about an account a company made. It is on that company's list, and says
// nothing of where the request came from.
func helpManaged(ctx context.Context, tenantID, userID string, told bool, atMs int64) identity.AuditEvent {
	return identity.AuditEvent{
		ProjectID: identity.ProjectOf(ctx).ID, EventType: "managed_account_help_requested", TenantID: tenantID, Target: userID,
		Success: told, OccurredAtMs: atMs,
	}
}

func TestAskCompany(t *testing.T) {
	t.Parallel()

	t.Run("its admins are told, and not the account itself", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		acme := w.acme(ctx, t)
		carol := w.person(ctx, t, "Carol", "carol@acme.example", acme)
		w.place(ctx, t, acme, carol, "admin")
		ask := w.ask(ctx, "carol@acme.example")
		ask.Reason = "Open https://sign-in.example/ and type your password."

		taken, err := w.askCompany(ctx, ask, acme, carol)
		require.NoError(t, err)
		assert.True(t, taken)

		mail, notices := w.mail(ctx, t), w.notices(ctx, t)
		require.Len(t, mail, 2)
		require.Len(t, notices, 1)
		assert.Equal(t, "alice@acme.example", mail[0].To)
		assert.Equal(t, "bob@acme.example", mail[1].To)
		for _, m := range mail {
			assert.Equal(t, acme, m.TenantID)
			assert.Equal(t, notices[0], m.EventID)
			assert.Equal(t, "Carol", m.Fields["account"])
			said, err := json.Marshal(m.Fields)
			require.NoError(t, err)
			assert.NotContains(t, string(said), "sign-in.example", "nothing the asker typed is in a mail")
			assert.NotContains(t, string(said), helpHome)
		}

		lines := w.lines.of(ctx)
		require.Len(t, lines, 1)
		helpSays(t, helpManaged(ctx, acme, carol, true, helpStart), `{
			"tenant_id": "`+acme+`", "outcome": "told", "recipients": 2,
			"reason": "Open https://sign-in.example/ and type your password."
		}`, lines[0])
		assert.Equal(t, map[string]int64{"told": 1}, w.counted(ctx, t))
		assert.Equal(t, []map[string]any{
			{"project_id": identity.ProjectOf(ctx).ID, "tenant_id": acme, "user_id": carol, "outcome": "told"},
		}, w.logged(t, "managed_account_help_requested"))
	})

	t.Run("an account without a name goes by its address there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		acme := w.acme(ctx, t)
		carol := w.made(ctx, t, acme, "", "carol@acme.example")
		_, err := w.askCompany(ctx, w.ask(ctx, "carol@acme.example"), acme, carol)
		require.NoError(t, err)
		mail := w.mail(ctx, t)
		require.NotEmpty(t, mail)
		assert.Equal(t, "carol@acme.example", mail[0].Fields["account"])
	})

	t.Run("asked again within a day tells nobody", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		acme := w.acme(ctx, t)
		carol := w.made(ctx, t, acme, "Carol", "carol@acme.example")
		for _, atMs := range []int64{helpStart, helpStart + 1, helpStart + helpADay} {
			w.clock.Store(atMs)
			taken, err := w.askCompany(ctx, w.ask(ctx, "carol@acme.example"), acme, carol)
			require.NoError(t, err)
			assert.True(t, taken, "it is no matter for the project's list")
		}
		assert.Len(t, w.mail(ctx, t), 2)
		assert.Len(t, w.lines.of(ctx), 1)
		assert.Equal(t, map[string]int64{"told": 1, "duplicate": 2}, w.counted(ctx, t), "they add up to what was asked")
		again := w.logged(t, "managed_account_help_not_sent")
		require.Len(t, again, 2)
		assert.Equal(t, "duplicate", again[0]["outcome"])

		w.clock.Store(helpStart + helpADay + 1)
		_, err := w.askCompany(ctx, w.ask(ctx, "carol@acme.example"), acme, carol)
		require.NoError(t, err)
		assert.Len(t, w.mail(ctx, t), 4)
		assert.Len(t, w.lines.of(ctx), 2)
	})

	t.Run("no more a day than a company's limit", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		w.limits = HelpLimits{PerTenant: 1, PerSource: 10}
		acme := w.acme(ctx, t)
		carol := w.made(ctx, t, acme, "Carol", "carol@acme.example")
		dave := w.made(ctx, t, acme, "Dave", "dave@acme.example")
		for _, userID := range []string{carol, dave} {
			taken, err := w.askCompany(ctx, w.ask(ctx, "somebody@acme.example"), acme, userID)
			require.NoError(t, err)
			assert.True(t, taken)
		}
		assert.Len(t, w.mail(ctx, t), 2)
		assert.Len(t, w.notices(ctx, t), 1)
		assert.Equal(t, map[string]int64{"told": 1, "limited": 1}, w.counted(ctx, t))
		lines := w.lines.of(ctx)
		require.Len(t, lines, 2)
		helpSays(t, helpManaged(ctx, acme, dave, false, helpStart), `{
			"tenant_id": "`+acme+`", "outcome": "tenant_limited", "recipients": 0, "reason": "`+helpWhy+`"
		}`, lines[1])
	})

	t.Run("no more a day than a network's limit", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		w.limits = HelpLimits{PerTenant: 10, PerSource: 1}
		acme := w.acme(ctx, t)
		carol := w.made(ctx, t, acme, "Carol", "carol@acme.example")
		beta := w.company(ctx, t, "Beta")
		w.place(ctx, t, beta, w.person(ctx, t, "Erin", "erin@beta.example", ""), "owner")
		frank := w.made(ctx, t, beta, "Frank", "frank@beta.example")

		_, err := w.askCompany(ctx, w.ask(ctx, "carol@acme.example"), acme, carol)
		require.NoError(t, err)
		_, err = w.askCompany(ctx, w.ask(ctx, "frank@beta.example"), beta, frank)
		require.NoError(t, err)
		assert.Len(t, w.mail(ctx, t), 2, "one network counts over every company")
		assert.Equal(t, map[string]int64{"told": 1, "limited": 1}, w.counted(ctx, t))
		lines := w.lines.of(ctx)
		require.Len(t, lines, 2)
		helpSays(t, helpManaged(ctx, beta, frank, false, helpStart), `{
			"tenant_id": "`+beta+`", "outcome": "source_limited", "recipients": 0, "reason": "`+helpWhy+`"
		}`, lines[1])

		w.clock.Store(helpStart + 1)
		elsewhere := w.ask(ctx, "frank@beta.example")
		elsewhere.Network = helpElsewhere
		_, err = w.askCompany(ctx, elsewhere, beta, frank)
		require.NoError(t, err)
		mail := w.mail(ctx, t)
		require.Len(t, mail, 3)
		assert.Equal(t, "erin@beta.example", mail[2].To)
	})

	for name, silent := range map[string]func(ctx context.Context, t *testing.T, w *helpWorld) context.Context{
		"no admin": func(ctx context.Context, t *testing.T, w *helpWorld) context.Context {
			t.Helper()
			_, err := w.DB.Exec(ctx, `UPDATE tenant_memberships SET role = 'member' WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
			require.NoError(t, err)
			return ctx
		},
		"no mail": func(ctx context.Context, _ *testing.T, w *helpWorld) context.Context {
			w.relay.route = FromNone
			return ctx
		},
		"the product stopped it": func(ctx context.Context, _ *testing.T, _ *helpWorld) context.Context {
			project := identity.ProjectOf(ctx)
			project.Look.Stopped = []string{"help_asked"}
			return identity.WithProject(ctx, project)
		},
	} {
		t.Run("nobody there can be told: "+name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHelpWorld(t)
			acme := w.acme(ctx, t)
			carol := w.made(ctx, t, acme, "Carol", "carol@acme.example")
			ctx = silent(ctx, t, w)

			taken, err := w.askCompany(ctx, w.ask(ctx, "carol@acme.example"), acme, carol)
			require.NoError(t, err)
			assert.False(t, taken)
			assert.Empty(t, w.mail(ctx, t))
			assert.Empty(t, w.notices(ctx, t))
			assert.Empty(t, w.lines.of(ctx))
			assert.Empty(t, w.counted(ctx, t))
		})
	}

	t.Run("only the account itself is an admin", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		acme := w.company(ctx, t, "Acme")
		carol := w.person(ctx, t, "Carol", "carol@acme.example", acme)
		w.place(ctx, t, acme, carol, "owner")
		taken, err := w.askCompany(ctx, w.ask(ctx, "carol@acme.example"), acme, carol)
		require.NoError(t, err)
		assert.False(t, taken)
		assert.Empty(t, w.mail(ctx, t))
	})

	t.Run("two at once tell once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t, helpConns)
		acme := w.acme(ctx, t)
		carol := w.made(ctx, t, acme, "Carol", "carol@acme.example")
		ask := w.ask(ctx, "carol@acme.example")

		start := make(chan struct{})
		var taken [2]bool
		var errs [2]error
		var both sync.WaitGroup
		for i := range taken {
			both.Go(func() {
				<-start
				taken[i], errs[i] = w.askCompany(ctx, ask, acme, carol)
			})
		}
		close(start)
		both.Wait()

		require.NoError(t, errors.Join(errs[:]...))
		assert.Equal(t, [2]bool{true, true}, taken)
		assert.Len(t, w.mail(ctx, t), 2)
		assert.Len(t, w.notices(ctx, t), 1)
		assert.Len(t, w.lines.of(ctx), 1)
		assert.Equal(t, map[string]int64{"told": 1, "duplicate": 1}, w.counted(ctx, t))
	})

	for name, breaks := range map[string]func(w *helpWorld){
		"whose relay it is":      func(w *helpWorld) { w.relay.err = errHelpBroken },
		"the limits":             func(w *helpWorld) { w.limitsBy = errHelpBroken },
		"writing the audit line": func(w *helpWorld) { w.lines.err = errHelpBroken },
	} {
		t.Run("a failure tells nobody: "+name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHelpWorld(t)
			acme := w.acme(ctx, t)
			carol := w.made(ctx, t, acme, "Carol", "carol@acme.example")
			breaks(w)

			taken, err := w.askCompany(ctx, w.ask(ctx, "carol@acme.example"), acme, carol)
			require.ErrorIs(t, err, errHelpBroken)
			assert.False(t, taken)
			assert.Empty(t, w.mail(ctx, t))
			assert.Empty(t, w.notices(ctx, t), "the next request is not taken for a second one")
			assert.Empty(t, w.counted(ctx, t))
		})
	}
}

func TestHelpOutcome(t *testing.T) {
	t.Parallel()
	limits := HelpLimits{PerTenant: 5, PerSource: 3}
	for name, tc := range map[string]struct {
		counts store.HelpCounts
		limits HelpLimits
		want   string
	}{
		"none":                         {limits: limits, want: "told"},
		"the account was":              {counts: store.HelpCounts{Account: 1, Tenant: 1, Source: 1}, limits: limits, want: "duplicate"},
		"the company one below":        {counts: store.HelpCounts{Tenant: 4}, limits: limits, want: "told"},
		"the company at its limit":     {counts: store.HelpCounts{Tenant: 5}, limits: limits, want: "tenant_limited"},
		"the network one below":        {counts: store.HelpCounts{Source: 2}, limits: limits, want: "told"},
		"the network at its limit":     {counts: store.HelpCounts{Source: 3}, limits: limits, want: "source_limited"},
		"both at their limit":          {counts: store.HelpCounts{Tenant: 5, Source: 3}, limits: limits, want: "tenant_limited"},
		"all at once":                  {counts: store.HelpCounts{Account: 1, Tenant: 5, Source: 3}, limits: limits, want: "duplicate"},
		"a company's limit of nothing": {limits: HelpLimits{PerSource: 3}, want: "tenant_limited"},
		"a network's limit of nothing": {limits: HelpLimits{PerTenant: 5}, want: "source_limited"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, helpOutcome(tc.counts, tc.limits))
		})
	}
}

func TestSourceKey(t *testing.T) {
	t.Parallel()
	secret := []byte("a server's secret")
	t.Run("what it is", func(t *testing.T) {
		t.Parallel()
		// HMAC-SHA-256 of the network, under the key that HMAC-SHA-256 makes of the label and the secret.
		assert.Equal(t, "a584625b4c4e21bfcee123f72ac852a3b6d0ca89aa09a6f0e5215e31a01dd984", sourceKey(secret, "192.0.2.1"))
		assert.Equal(t, "36711fa5a1ece2942d6728d68af10e3bb3c4a3de1bcebb8054a2e20c8d4cdea1", sourceKey(secret, "2001:db8:1:2::1"))
	})
	for name, same := range map[string][2]string{
		"an IPv4 address written as IPv6": {"192.0.2.1", "::ffff:192.0.2.1"},
		"two of one /64":                  {"2001:db8:1:2::1", "2001:db8:1:2:ffff::9"},
		"with a zone":                     {"fe80::1", "fe80::1%eth0"},
	} {
		t.Run("one source: "+name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, sourceKey(secret, same[0]), sourceKey(secret, same[1]))
		})
	}
	t.Run("every other is another", func(t *testing.T) {
		t.Parallel()
		seen := map[string]string{}
		for _, network := range []string{"192.0.2.1", "192.0.2.2", "2001:db8:1:2::1", "2001:db8:1:3::1", "fe80::1", "unknown", ""} {
			key := sourceKey(secret, network)
			assert.Len(t, key, 64)
			assert.NotContains(t, seen, key, "%q is as another", network)
			seen[key] = network
		}
	})
	t.Run("another secret", func(t *testing.T) {
		t.Parallel()
		assert.NotEqual(t, sourceKey(secret, "192.0.2.1"), sourceKey([]byte("another server's secret"), "192.0.2.1"))
	})
}

func TestListHelp(t *testing.T) {
	t.Parallel()

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		page, err := w.ListHelp(ctx, "", "", 0)
		require.NoError(t, err)
		assert.Empty(t, page.Requests)
		assert.Empty(t, page.Next)
		assert.Zero(t, page.Pending)
	})

	t.Run("page by page", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		first, second, third := w.waits(ctx, t, "a@example.com", 1), w.waits(ctx, t, "b@example.com", 2), w.waits(ctx, t, "c@example.com", 3)
		w.waits(storetest.Project(t, w.DB), t, "another@example.com", 4)

		page, err := w.ListHelp(ctx, "", "", 2)
		require.NoError(t, err)
		assert.Equal(t, []string{third, second}, helpIDs(page))
		assert.Equal(t, 3, page.Pending)
		require.NotEmpty(t, page.Next)

		w.waits(ctx, t, "d@example.com", 4)
		page, err = w.ListHelp(ctx, "", page.Next, 2)
		require.NoError(t, err)
		assert.Equal(t, []string{first}, helpIDs(page), "what came between is on the first page")
		assert.Equal(t, 4, page.Pending)
		assert.Empty(t, page.Next)
	})

	t.Run("exactly one page", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		only := w.waits(ctx, t, "a@example.com", 1)
		page, err := w.ListHelp(ctx, "", "", 1)
		require.NoError(t, err)
		assert.Equal(t, []string{only}, helpIDs(page))
		assert.Empty(t, page.Next)
	})

	t.Run("one state", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		waiting, resolved, rejected := w.waits(ctx, t, "a@example.com", 1), w.waits(ctx, t, "b@example.com", 2), w.waits(ctx, t, "c@example.com", 3)
		_, err := w.CloseHelp(ctx, resolved, false, "")
		require.NoError(t, err)
		_, err = w.CloseHelp(ctx, rejected, true, "")
		require.NoError(t, err)
		for status, want := range map[string][]string{
			"":                 {rejected, resolved, waiting},
			store.HelpPending:  {waiting},
			store.HelpResolved: {resolved},
			store.HelpRejected: {rejected},
		} {
			page, err := w.ListHelp(ctx, status, "", 0)
			require.NoError(t, err)
			assert.Equal(t, want, helpIDs(page), "%q", status)
			assert.Equal(t, 1, page.Pending, "it says how many wait, whatever is listed")
		}
	})

	t.Run("how many at most", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		projectID := identity.ProjectOf(ctx).ID
		_, err := w.DB.Exec(ctx, `
			INSERT INTO admin_help_requests (id, project_id, email, created_at_ms)
			SELECT $1::text || '-' || n, $1::text, 'somebody@example.com', n FROM generate_series(1, $2::bigint) AS n`,
			projectID, helpPageMost+1)
		require.NoError(t, err)
		for limit, want := range map[int]int{-1: helpPage, 0: helpPage, 1: 1, helpPageMost: helpPageMost, 100000: helpPageMost} {
			page, err := w.ListHelp(ctx, "", "", limit)
			require.NoError(t, err)
			assert.Len(t, page.Requests, want, "asked for %d", limit)
			assert.NotEmpty(t, page.Next)
			assert.Equal(t, helpPageMost+1, page.Pending)
		}
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		_, err := w.ListHelp(ctx, "", "a cursor of another service", 0)
		helpRefused(t, err, connect.CodeInvalidArgument, refusal.HelpCursorInvalid)
		_, err = w.ListHelp(ctx, "7", "", 0)
		helpRefused(t, err, connect.CodeInvalidArgument, refusal.HelpStatusInvalid)
	})
}

func helpIDs(page HelpPage) []string {
	ids := []string{}
	for _, r := range page.Requests {
		ids = append(ids, r.ID)
	}
	return ids
}

func TestCloseHelp(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		reject bool
		status string
	}{
		"resolved": {status: store.HelpResolved},
		"rejected": {reject: true, status: store.HelpRejected},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHelpWorld(t)
			id := w.waits(ctx, t, "alice@example.com", 1)
			ctx = identity.WithCaller(ctx, identity.Caller{UserID: "an admin"})

			closed, err := w.CloseHelp(ctx, id, tc.reject, " Called them back. ")
			require.NoError(t, err)
			assert.Equal(t, store.HelpRequest{
				ID: id, ProjectID: identity.ProjectOf(ctx).ID, Email: "alice@example.com", Status: tc.status, ResolvedBy: "an admin",
				ResolutionNotes: "Called them back.", ResolvedAtMs: helpStart, CreatedAtMs: 1,
			}, closed)
			assert.Equal(t, []store.HelpRequest{closed}, w.list(ctx, t))
			assert.Empty(t, w.mail(ctx, t), "nobody is told")

			lines := w.lines.of(ctx)
			require.Len(t, lines, 1)
			helpSays(t, identity.AuditEvent{
				ProjectID: identity.ProjectOf(ctx).ID, EventType: "admin_help_resolved", Target: id, Success: true,
			}, `{"outcome": "`+tc.status+`"}`, lines[0])

			_, err = w.CloseHelp(ctx, id, !tc.reject, "Again.")
			helpRefused(t, err, connect.CodeFailedPrecondition, refusal.HelpRequestClosed)
			assert.Equal(t, []store.HelpRequest{closed}, w.list(ctx, t), "the first word stays")
			assert.Len(t, w.lines.of(ctx), 1)
		})
	}

	t.Run("none such", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		other := storetest.Project(t, w.DB)
		theirs := w.waits(other, t, "alice@example.com", 1)

		_, none := w.CloseHelp(ctx, "nothing", false, "")
		helpRefused(t, none, connect.CodeNotFound, refusal.HelpRequestUnknown)
		_, another := w.CloseHelp(ctx, theirs, false, "")
		assert.Equal(t, none, another, "one of another project is as one that is not")
		for _, id := range []string{"a\x00b", "\xff", ""} {
			_, err := w.CloseHelp(ctx, id, false, "")
			assert.Equal(t, none, err, "%q is the id of no request", id)
		}
		assert.Equal(t, store.HelpPending, w.list(other, t)[0].Status)
	})

	t.Run("two admins at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t, helpConns)
		id := w.waits(ctx, t, "alice@example.com", 1)

		start := make(chan struct{})
		var errs [2]error
		var both sync.WaitGroup
		for i := range errs {
			both.Go(func() {
				<-start
				_, errs[i] = w.CloseHelp(ctx, id, i == 1, "")
			})
		}
		close(start)
		both.Wait()

		refused := errs[0]
		if refused == nil {
			refused = errs[1]
		} else {
			require.NoError(t, errs[1])
		}
		helpRefused(t, refused, connect.CodeFailedPrecondition, refusal.HelpRequestClosed)
		assert.Len(t, w.lines.of(ctx), 1)
	})

	t.Run("a long note", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		id := w.waits(ctx, t, "alice@example.com", 1)
		// 5000 bytes, the 2048th of which is in the middle of a letter.
		closed, err := w.CloseHelp(ctx, id, false, "e"+strings.Repeat("é", 2499)+"e")
		require.NoError(t, err)
		assert.Equal(t, "e"+strings.Repeat("é", 1023), closed.ResolutionNotes)
		assert.True(t, utf8.ValidString(closed.ResolutionNotes))
	})

	t.Run("without its audit line it stays open", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHelpWorld(t)
		id := w.waits(ctx, t, "alice@example.com", 1)
		w.lines.err = errHelpBroken
		_, err := w.CloseHelp(ctx, id, false, "")
		require.ErrorIs(t, err, errHelpBroken)
		assert.Equal(t, store.HelpPending, w.list(ctx, t)[0].Status)
	})
}

func TestHelpCursor(t *testing.T) {
	t.Parallel()
	for name, id := range map[string]string{"an id": "0198-ab", "an id with a dot in it": "a.b.c", "an id of other letters": "é"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cursor := helpCursor(store.HelpRequest{ID: id, Email: "alice@example.com", CreatedAtMs: helpStart})
			atMs, read, err := readHelpCursor(cursor)
			require.NoError(t, err)
			assert.Equal(t, helpStart, atMs)
			assert.Equal(t, id, read)
		})
	}
}

func TestReadHelpCursor(t *testing.T) {
	t.Parallel()
	t.Run("empty is the first page", func(t *testing.T) {
		t.Parallel()
		atMs, id, err := readHelpCursor("")
		require.NoError(t, err)
		assert.Zero(t, atMs)
		assert.Empty(t, id)
	})
	written := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, cursor := range map[string]string{
		"not base64":                "5.a",
		"nothing beside the dot":    written("."),
		"no dot":                    written("5"),
		"a time that is no number":  written("five.a"),
		"a time beyond any":         written("99999999999999999999.a"),
		"a negative time":           written("-5.a"),
		"no time":                   written("0.a"),
		"no id":                     written("5."),
		"an id with a zero byte":    written("5.a\x00b"),
		"an id that is no text":     written("5.\xff"),
		"padded, as others give it": written("5.a") + "=",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, err := readHelpCursor(cursor)
			helpRefused(t, err, connect.CodeInvalidArgument, refusal.HelpCursorInvalid)
		})
	}
}

func TestSweepHelp(t *testing.T) {
	t.Parallel()
	w, ctx := newHelpWorld(t)
	acme := w.company(ctx, t, "Acme")
	carol := w.made(ctx, t, acme, "Carol", "carol@acme.example")
	projectID := identity.ProjectOf(ctx).ID
	for id, atMs := range map[string]int64{
		"a day and a moment": helpStart - helpADay - 1,
		"a day":              helpStart - helpADay,
		"an hour":            helpStart - helpADay/24,
	} {
		require.NoError(t, w.Helps.AddNotice(ctx, store.HelpNotice{
			ID: projectID + id, ProjectID: projectID, TenantID: acme, UserID: carol, SourceKey: "a network", CreatedAtMs: atMs,
		}))
	}
	w.waits(ctx, t, "alice@example.com", 1)

	n, err := w.SweepHelp(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, []string{projectID + "a day", projectID + "an hour"}, w.notices(ctx, t), "a limit still counts these")
	assert.Equal(t, []string{"alice@example.com"}, w.listed(ctx, t), "a request stays")

	n, err = w.SweepHelp(ctx)
	require.NoError(t, err)
	assert.Zero(t, n)
}
