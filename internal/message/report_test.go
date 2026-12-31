package message

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/email"
)

const (
	reportsDay   = int64(24 * 60 * 60 * 1000)
	reportsStart = 365 * reportsDay // The time the tests begin at.
	reportsHost  = "mail@example.com"
)

var errReportsOutside = errors.New("written outside the transaction of what it tells of")

// reportsWorld is the service on the real tables. What another area does, the relay and the name servers are fakes.
type reportsWorld struct {
	*Service
	clock    *atomic.Int64
	events   *reportsEvents
	invited  *reportsInvitations
	relay    *reportsRelay
	projects *reportsProjects
	zone     *sendersZone
	domains  *sendersDomains
	digests  *bounceDigests
	logs     *observer.ObservedLogs
	numbers  *sdkmetric.ManualReader
}

// newReportsWorld returns it with a project that has a name, a page for its links and the host's look. Several
// transactions of one test may run at the same time.
func newReportsWorld(t *testing.T) (*reportsWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 6 })
	core, logs := observer.New(zapcore.DebugLevel)
	w := &reportsWorld{
		clock:    &atomic.Int64{},
		events:   &reportsEvents{},
		invited:  &reportsInvitations{byToken: map[string]identity.TenantInvitation{}},
		relay:    &reportsRelay{route: FromHost},
		projects: &reportsProjects{byID: map[string]identity.Project{}},
		zone:     &sendersZone{texts: map[string][]string{}, fails: map[string]error{}},
		domains:  &sendersDomains{proved: map[string]bool{}},
		digests:  &bounceDigests{},
		logs:     logs,
		numbers:  sdkmetric.NewManualReader(),
	}
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(w.numbers))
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
		Events:        w.events,
		Rules:         reportsRules{db: db},
		Projects:      w.projects,
		Mail:          w.relay,
		Words:         reportsWords{},
		Zone:          w.zone,
		Domains:       w.domains,
		Digests:       w.digests,
		PublicMail:    reportsPublicMail{},
		Invitations:   w.invited,
		Relay: Relay{
			From: reportsHost, Delivers: true, Include: "spf.example.com",
			Keys: []RelayKey{{Name: "s1._domainkey", Target: "s1.dkim.example.com"}},
		},
		Key:    []byte("a server's secret"),
		Meters: meters,
		Log:    zap.New(core),
	})
	w.clock.Store(reportsStart)
	w.now = w.clock.Load
	return w, w.project(ctx)
}

// second returns another server on the same tables, relay and name servers.
func (w *reportsWorld) second() *Service {
	s := New(w.Deps)
	s.now = w.clock.Load
	return s
}

// project gives the project of ctx its settings, changed by change, and returns the context with them.
func (w *reportsWorld) project(ctx context.Context, change ...func(*identity.ProjectLook)) context.Context {
	p := identity.ProjectOf(ctx)
	p.Look = identity.ProjectLook{
		Source: "host_default", Name: "Acme", LinkBase: "https://acme.example/account", DefaultLanguage: "en",
		ReportsBeforeHold: 3, ReportsPerHundred: 2, ReportDays: 7,
	}
	for _, c := range change {
		c(&p.Look)
	}
	w.projects.set(p)
	return identity.WithProject(ctx, p)
}

func (w *reportsWorld) later(days int64) { w.clock.Add(days * reportsDay) }

// company adds a company and returns its id.
func (w *reportsWorld) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	id := identity.NewID()
	_, err := w.DB.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		id, identity.ProjectOf(ctx).ID, name)
	require.NoError(t, err)
	return id
}

// person adds an account that signs in with an address, puts it in a company in a role, and returns its id.
func (w *reportsWorld) person(ctx context.Context, t *testing.T, tenantID, address, role string) string {
	t.Helper()
	id, projectID := identity.NewID(), identity.ProjectOf(ctx).ID
	_, err := w.DB.Exec(ctx, `
		INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Alice', 1, 1)`, id, projectID)
	require.NoError(t, err)
	_, err = w.DB.Exec(ctx, `
		INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, is_main, state, added_at_ms, proved_at_ms)
		VALUES ($1::text || '-address', $2, $1::text, 'email', $3, $3, $4, true, 'active', 1, 1)`, id, projectID, address, domainOf(address))
	require.NoError(t, err)
	_, err = w.DB.Exec(ctx, `
		INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, identifier_id, created_at_ms, updated_at_ms)
		VALUES ($1::text || '-place', $2, $3, $1::text, 'added', $4, $1::text || '-address', 1, 1)`, id, projectID, tenantID, role)
	require.NoError(t, err)
	return id
}

// beta adds Beta with its owner Alice, its admin Bob and its member Carol, and returns its id.
func (w *reportsWorld) beta(ctx context.Context, t *testing.T) string {
	t.Helper()
	id := w.company(ctx, t, "Beta")
	w.person(ctx, t, id, "alice@beta.example", "owner")
	w.person(ctx, t, id, "bob@beta.example", "admin")
	w.person(ctx, t, id, "carol@beta.example", "member")
	return id
}

// invite has a company invite an address: the mail left just now, and the token of its link is the address.
func (w *reportsWorld) invite(ctx context.Context, t *testing.T, tenantID, address string, change ...func(*identity.TenantInvitation)) string {
	t.Helper()
	w.sent(ctx, t, tenantID, w.now(), 1)
	inv := identity.TenantInvitation{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Email: address,
		Status: identity.InvitationPending, ExpiresAtMs: w.now() + 7*reportsDay, CreatedAtMs: w.now(),
	}
	for _, c := range change {
		c(&inv)
	}
	w.invited.put(address, inv)
	return inv.ID
}

// sent writes n invitations a company sent at a time.
func (w *reportsWorld) sent(ctx context.Context, t *testing.T, tenantID string, atMs int64, n int) {
	t.Helper()
	_, err := w.DB.Exec(ctx, `
		INSERT INTO outgoing_messages (id, project_id, kind, channel, tenant_id, to_digest, language, sent_from, created_at_ms, sent_at_ms)
		SELECT $1::text || n, $2::text, 'invitation', 'mail', $3::text, 'somebody'::bytea, 'en', $4::text, $5::bigint, $5::bigint
		FROM generate_series(1, $6::int) AS n`,
		identity.NewID(), identity.ProjectOf(ctx).ID, tenantID, reportsHost, atMs, n)
	require.NoError(t, err)
}

// reported writes n reports of a company's invitations at a time, each of another reader.
func (w *reportsWorld) reported(ctx context.Context, t *testing.T, tenantID string, atMs int64, n int) {
	t.Helper()
	for range n {
		added, err := w.Reports.Add(ctx, identity.InvitationReport{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, InvitationID: identity.NewID(),
			ToDigest: []byte(identity.NewID()), ReportedAtMs: atMs,
		})
		require.NoError(t, err)
		require.True(t, added)
	}
}

// waiting returns the messages that wait for the relay, as "kind address" in their order.
func (w *reportsWorld) waiting(ctx context.Context, t *testing.T) []string {
	t.Helper()
	return w.texts(ctx, t, `
		SELECT kind || ' ' || to_address FROM outgoing_messages WHERE project_id = $1 AND sent_at_ms = 0
		ORDER BY kind, to_address`, identity.ProjectOf(ctx).ID)
}

func (w *reportsWorld) texts(ctx context.Context, t *testing.T, sql string, args ...any) []string {
	t.Helper()
	rows, err := w.DB.Query(ctx, sql, args...)
	require.NoError(t, err)
	defer rows.Close()
	var texts []string
	for rows.Next() {
		var text string
		require.NoError(t, rows.Scan(&text))
		texts = append(texts, text)
	}
	require.NoError(t, rows.Err())
	return texts
}

// number returns one of the counts of the project of ctx, by one label and its value.
func (w *reportsWorld) number(ctx context.Context, t *testing.T, name, label, value string) int64 {
	t.Helper()
	var read metricdata.ResourceMetrics
	require.NoError(t, w.numbers.Collect(ctx, &read))
	var n int64
	for _, scope := range read.ScopeMetrics {
		for _, m := range scope.Metrics {
			sum, isSum := m.Data.(metricdata.Sum[int64])
			if m.Name != name || !isSum {
				continue
			}
			for _, p := range sum.DataPoints {
				project, _ := p.Attributes.Value("project")
				is, _ := p.Attributes.Value(attribute.Key(label))
				if project.AsString() == identity.ProjectOf(ctx).ID && is.AsString() == value {
					n += p.Value
				}
			}
		}
	}
	return n
}

// reportsAtOnce makes all calls at the same moment and returns their errors, in the order of the calls.
func reportsAtOnce(calls ...func() error) []error {
	errs := make([]error, len(calls))
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(len(calls))
	for i, call := range calls {
		done.Go(func() {
			ready.Done()
			<-start
			errs[i] = call()
		})
	}
	ready.Wait()
	close(start)
	done.Wait()
	return errs
}

// reportsRefused asserts that err is a refusal for a reason, and returns it.
func reportsRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) *identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	return refused
}

// reportsEvents keeps what is written in a transaction, once it has committed, and refuses anything else.
type reportsEvents struct {
	identity.Events
	mu     sync.Mutex
	events []identity.Event
	lines  []identity.AuditEvent
}

func (e *reportsEvents) Write(ctx context.Context, events ...identity.Event) error {
	if !store.Inside(ctx) {
		return errReportsOutside
	}
	store.After(ctx, func(ctx context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, event := range events {
			event.ProjectID = identity.ProjectOf(ctx).ID
			e.events = append(e.events, event)
		}
	})
	return nil
}

func (e *reportsEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if !store.Inside(ctx) {
		return errReportsOutside
	}
	store.After(ctx, func(ctx context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, line := range lines {
			line.ProjectID = identity.ProjectOf(ctx).ID
			e.lines = append(e.lines, line)
		}
	})
	return nil
}

// of returns the events of one type, without the ids they were given.
func (e *reportsEvents) of(kind string) []identity.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	var found []identity.Event
	for _, event := range e.events {
		if event.Type == kind {
			event.ID = ""
			found = append(found, event)
		}
	}
	return found
}

func (e *reportsEvents) audited() []identity.AuditEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]identity.AuditEvent(nil), e.lines...)
}

// reportsRules holds a company as its rule is held: by one transaction at a time, until it ends.
type reportsRules struct {
	identity.Rules
	db *store.DB
}

func (r reportsRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	if !store.Inside(ctx) {
		return identity.TenantRule{}, errReportsOutside
	}
	_, err := r.db.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, tenantID)
	return identity.TenantRule{}, err
}

// reportsInvitations finds invitations by their token. One that is withdrawn ends once the transaction has committed.
type reportsInvitations struct {
	mu      sync.Mutex
	byToken map[string]identity.TenantInvitation
	ended   []string // each as "address why"
}

func (i *reportsInvitations) put(token string, inv identity.TenantInvitation) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.byToken[token] = inv
}

func (i *reportsInvitations) Named(_ context.Context, token string) (*identity.TenantInvitation, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	inv, there := i.byToken[token]
	if !there {
		return nil, nil
	}
	return &inv, nil
}

func (i *reportsInvitations) Withdraw(ctx context.Context, invitationID, why string) error {
	if !store.Inside(ctx) {
		return errReportsOutside
	}
	store.After(ctx, func(context.Context) {
		i.mu.Lock()
		defer i.mu.Unlock()
		for token, inv := range i.byToken {
			if inv.ID == invitationID {
				inv.Status = identity.InvitationRevoked
				i.byToken[token] = inv
				i.ended = append(i.ended, inv.Email+" "+why)
			}
		}
	})
	return nil
}

func (i *reportsInvitations) withdrawn() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]string(nil), i.ended...)
}

// reportsRelay takes every message, and keeps it.
type reportsRelay struct {
	mu    sync.Mutex
	route string
	took  []email.Message
	// server are how many of them were marked as leaving under the server's address.
	server int
}

func (r *reportsRelay) Route(context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.route, nil
}

func (r *reportsRelay) Send(ctx context.Context, m email.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.took = append(r.took, m)
	if IsFromServer(ctx) {
		r.server++
	}
	return nil
}

func (r *reportsRelay) through(route string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.route = route
}

func (r *reportsRelay) messages() []email.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]email.Message(nil), r.took...)
}

// reportsWords draws a message as its kind and its code.
type reportsWords struct{ Words }

func (reportsWords) CheckFields(string, map[string]string, map[string]string) error { return nil }

func (reportsWords) Draw(_ context.Context, m identity.Outgoing, secret map[string]string) (identity.Drawn, error) {
	return identity.Drawn{From: m.SentFrom, Subject: m.Kind, Text: "Your code: " + secret["code"], Language: "en"}, nil
}

type reportsPublicMail struct{}

func (reportsPublicMail) IsPublicEmailDomain(string) bool { return false }

// reportsProjects are the live projects of the server, with their settings.
type reportsProjects struct {
	identity.Projects
	mu   sync.Mutex
	byID map[string]identity.Project
}

func (p *reportsProjects) set(project identity.Project) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.byID[project.ID] = project
}

func (p *reportsProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	project, there := p.byID[projectID]
	if !there {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such project.")
	}
	return identity.WithProject(ctx, project), nil
}

// sendersZone is the name servers of the world. A name they do not have is one that does not exist.
type sendersZone struct {
	mu    sync.Mutex
	texts map[string][]string
	fails map[string]error
	asked int
}

func (z *sendersZone) LookupTXT(_ context.Context, name string) ([]string, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.asked++
	if err := z.fails[name]; err != nil {
		return nil, err
	}
	texts, there := z.texts[name]
	if !there {
		return nil, &net.DNSError{Err: "no such host", Name: name, Server: "192.0.2.53:53", IsNotFound: true}
	}
	return texts, nil
}

// set publishes the records of a name, and takes the name away with none.
func (z *sendersZone) set(name string, texts ...string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	delete(z.fails, name)
	delete(z.texts, name)
	if len(texts) > 0 {
		z.texts[name] = texts
	}
}

func (z *sendersZone) fail(name string, err error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.fails[name] = err
}

func (z *sendersZone) lookups() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.asked
}

// sendersDomains are the domains that projects showed to be their own.
type sendersDomains struct {
	mu     sync.Mutex
	proved map[string]bool
	err    error
}

func (d *sendersDomains) Proves(_ context.Context, domain string) (ok bool, record string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.proved[domain], domain + " identity-domain-verify=1234", d.err
}

func (d *sendersDomains) set(domain string, proved bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.proved[domain] = proved
}

// bounceDigests gives an address the digests a project that keeps no addresses has for it: one for each key in use.
type bounceDigests struct {
	mu   sync.Mutex
	keys []string
}

func (d *bounceDigests) use(keys ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.keys = keys
}

func (d *bounceDigests) Digests(_ context.Context, address string) ([][]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var digests [][]byte
	for _, key := range d.keys {
		digests = append(digests, []byte(key+" of "+strings.ToLower(address)))
	}
	return digests, nil
}

func TestReportInvitation(t *testing.T) {
	t.Parallel()

	t.Run("it cannot be accepted any more, the admins hear of it, and one line says so", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		beta := w.beta(ctx, t)
		id := w.invite(ctx, t, beta, "dana@acme.example")

		require.NoError(t, w.ReportInvitation(ctx, "dana@acme.example"))

		project := identity.ProjectOf(ctx).ID
		assert.Equal(t, []string{"dana@acme.example reported"}, w.invited.withdrawn())
		assert.Equal(t, []string{"invitation_reported alice@beta.example", "invitation_reported bob@beta.example"}, w.waiting(ctx, t))
		assert.Equal(t, []identity.AuditEvent{
			{ProjectID: project, TenantID: beta, EventType: "invitation_reported", Target: id, Success: true},
		}, w.events.audited())
		assert.Equal(t, []identity.Event{
			{ProjectID: project, Type: "invitation.reported", TenantID: beta, Address: "dana@acme.example"},
		}, w.events.of("invitation.reported"))
		assert.EqualValues(t, 1, w.number(ctx, t, "identity_invitation_reports_total", "what", "reported"))
		_ = reportsRefused(t, w.MayInvite(ctx, beta, "dana@acme.example"), connect.CodeFailedPrecondition, refusal.InvitationUnwanted)
		require.NoError(t, w.MayInvite(ctx, beta, "erin@acme.example"))

		lines := w.logs.FilterMessage("invitation_reported").All()
		require.Len(t, lines, 1)
		assert.Equal(t, map[string]any{"tenant_id": beta, "invitation_id": id}, lines[0].ContextMap(), "and no address")
	})
	t.Run("twice counts once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		beta := w.beta(ctx, t)
		w.invite(ctx, t, beta, "dana@acme.example")
		for range 2 {
			require.NoError(t, w.ReportInvitation(ctx, "dana@acme.example"))
		}
		reported, _, err := w.counts(ctx, beta)
		require.NoError(t, err)
		assert.Equal(t, 1, reported)
		assert.Len(t, w.waiting(ctx, t), 2)
		assert.Len(t, w.events.audited(), 1)
	})
	t.Run("two at the same moment count once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		beta := w.beta(ctx, t)
		w.invite(ctx, t, beta, "dana@acme.example")
		other := w.second()
		for _, err := range reportsAtOnce(
			func() error { return w.ReportInvitation(ctx, "dana@acme.example") },
			func() error { return other.ReportInvitation(ctx, "dana@acme.example") },
		) {
			require.NoError(t, err)
		}
		assert.Len(t, w.invited.withdrawn(), 1)
		assert.Len(t, w.waiting(ctx, t), 2)
		assert.Len(t, w.events.of("invitation.reported"), 1)
	})
	t.Run("no token", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		_ = reportsRefused(t, w.ReportInvitation(ctx, ""), connect.CodeInvalidArgument, refusal.InvitationTokenNone)
	})

	for name, change := range map[string]func(*identity.TenantInvitation){
		"a token nobody was given":         nil,
		"one that was accepted":            func(inv *identity.TenantInvitation) { inv.Status = identity.InvitationAccepted },
		"the link that sets up an account": func(inv *identity.TenantInvitation) { inv.UserID = "dana" },
		"such a link that was withdrawn":   func(inv *identity.TenantInvitation) { inv.UserID, inv.Status = "dana", identity.InvitationRevoked },
	} {
		t.Run(name+" gets the same answer and changes nothing", func(t *testing.T) {
			t.Parallel()
			w, ctx := newReportsWorld(t)
			beta := w.beta(ctx, t)
			if change != nil {
				w.invite(ctx, t, beta, "dana@acme.example", change)
			}
			require.NoError(t, w.ReportInvitation(ctx, "dana@acme.example"))
			assert.Empty(t, w.invited.withdrawn())
			assert.Empty(t, w.waiting(ctx, t))
			assert.Empty(t, w.events.audited())
			require.NoError(t, w.MayInvite(ctx, beta, "dana@acme.example"))
		})
	}
	t.Run("one that ran out counts", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		beta := w.beta(ctx, t)
		w.invite(ctx, t, beta, "dana@acme.example")
		w.later(8)
		require.NoError(t, w.ReportInvitation(ctx, "dana@acme.example"))
		assert.Len(t, w.waiting(ctx, t), 2)
		_ = reportsRefused(t, w.MayInvite(ctx, beta, "dana@acme.example"), connect.CodeFailedPrecondition, refusal.InvitationUnwanted)
	})
	t.Run("one that was withdrawn counts, and is not withdrawn again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		beta := w.beta(ctx, t)
		w.invite(ctx, t, beta, "dana@acme.example", func(inv *identity.TenantInvitation) { inv.Status = identity.InvitationRevoked })
		require.NoError(t, w.ReportInvitation(ctx, "dana@acme.example"))
		assert.Empty(t, w.invited.withdrawn())
		assert.Len(t, w.waiting(ctx, t), 2)
	})
	t.Run("the third in a week holds a small company", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		beta := w.beta(ctx, t)
		for _, address := range []string{"dana@acme.example", "erin@acme.example", "frank@acme.example"} {
			w.invite(ctx, t, beta, address)
		}
		require.NoError(t, w.ReportInvitation(ctx, "dana@acme.example"))
		w.later(3)
		require.NoError(t, w.ReportInvitation(ctx, "erin@acme.example"))
		assert.Empty(t, w.events.of("invitations.held"))
		w.later(3)
		require.NoError(t, w.ReportInvitation(ctx, "frank@acme.example"))

		assert.Equal(t, []identity.Event{
			{ProjectID: identity.ProjectOf(ctx).ID, Type: "invitations.held", TenantID: beta, Count: 3},
		}, w.events.of("invitations.held"))
		assert.Subset(t, w.waiting(ctx, t), []string{"invitations_held alice@beta.example", "invitations_held bob@beta.example"})
		_ = reportsRefused(t, w.MayInvite(ctx, beta, "grace@acme.example"), connect.CodeFailedPrecondition, refusal.InvitationsHeld)
	})
	t.Run("what cannot be told is not counted either", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		beta := w.beta(ctx, t)
		w.invite(ctx, t, beta, "dana@acme.example")
		w.Words = reportsMissingWords{}
		require.ErrorIs(t, w.ReportInvitation(ctx, "dana@acme.example"), errReportsNoWords)

		assert.Empty(t, w.invited.withdrawn())
		assert.Empty(t, w.events.of("invitation.reported"))
		require.NoError(t, w.MayInvite(ctx, beta, "dana@acme.example"))
		assert.Zero(t, w.logs.FilterMessage("invitation_reported").Len())
	})
}

var errReportsNoWords = errors.New("a value is missing")

// reportsMissingWords finds a value missing in every message.
type reportsMissingWords struct{ reportsWords }

func (reportsMissingWords) CheckFields(string, map[string]string, map[string]string) error {
	return errReportsNoWords
}

func TestHoldIfMany(t *testing.T) {
	t.Parallel()

	// Each step lets days pass, writes reports, and says how often the admins were told by then.
	type step struct {
		days int64
		sent int
		told int
	}
	for name, steps := range map[string][]step{
		"the third in a week does, and the fourth not again": {
			{sent: 10, told: 0}, {told: 0}, {told: 1}, {told: 1},
		},
		"a company that sent a thousand is not held by three": {
			{sent: 1000, told: 0}, {told: 0}, {told: 0},
		},
		"held, over, and held again a month later": {
			{sent: 3, told: 0}, {told: 0}, {told: 1}, {days: 30, sent: 3, told: 1}, {told: 1}, {told: 2},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newReportsWorld(t)
			beta := w.beta(ctx, t)
			for i, s := range steps {
				w.later(s.days)
				w.sent(ctx, t, beta, w.now(), s.sent)
				w.reported(ctx, t, beta, w.now(), 1)
				require.NoError(t, w.DB.InTx(ctx, func(ctx context.Context) error { return w.holdIfMany(ctx, beta) }))

				assert.Len(t, w.events.of("invitations.held"), s.told, "after report %d", i+1)
				assert.Len(t, w.waiting(ctx, t), 2*s.told, "Alice and Bob, after report %d", i+1)
				assert.Equal(t, s.told, w.logs.FilterMessage("invitations_held").Len())
				assert.EqualValues(t, s.told, w.number(ctx, t, "identity_invitation_reports_total", "what", "held"))
			}
		})
	}
}

func TestCounts(t *testing.T) {
	t.Parallel()
	w, ctx := newReportsWorld(t)
	beta, acme := w.company(ctx, t, "Beta"), w.company(ctx, t, "Acme")
	now := w.now()
	w.sent(ctx, t, beta, now-8*reportsDay, 5)
	w.sent(ctx, t, beta, now-7*reportsDay, 2)
	w.sent(ctx, t, beta, now, 1)
	w.sent(ctx, t, acme, now, 7)
	w.reported(ctx, t, beta, now-8*reportsDay, 3)
	w.reported(ctx, t, beta, now, 2)
	w.reported(ctx, t, acme, now, 1)
	_, err := w.Outgoing.Add(ctx, identity.Outgoing{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Kind: "place_given", Channel: "mail", TenantID: beta,
		ToDigest: []byte("somebody"), Language: "en", Fields: []byte(`{}`), CreatedAtMs: now, SentAtMs: now,
	})
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		days           int
		reported, sent int
	}{
		"a report counts by when it was made, whenever its invitation was sent": {days: 1, reported: 2, sent: 1},
		"what was sent a day before the first day that counts does not":         {days: 7, reported: 2, sent: 3},
		"the days are the project's":                                            {days: 8, reported: 5, sent: 8},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := w.project(ctx, func(look *identity.ProjectLook) { look.ReportDays = tc.days })
			reported, sent, err := w.counts(ctx, beta)
			require.NoError(t, err)
			assert.Equal(t, tc.reported, reported)
			assert.Equal(t, tc.sent, sent)
		})
	}
}

func TestHeld(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		before, percent int
		reported, sent  int
		want            bool
	}{
		{"three of ten", 3, 2, 3, 10, true},
		{"two of two are too few", 3, 2, 2, 2, false},
		{"three of 150 are two in a hundred and no more", 3, 2, 3, 150, false},
		{"four of 150", 3, 2, 4, 150, true},
		{"three, and nothing was sent in those days", 3, 2, 3, 0, true},
		{"none of none", 3, 2, 0, 0, false},
		{"the project holds at one", 1, 2, 1, 10, true},
		{"the project bears ten in a hundred", 3, 10, 3, 30, false},
		{"and no more", 3, 10, 4, 30, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			look := identity.ProjectLook{ReportsBeforeHold: tc.before, ReportsPerHundred: tc.percent}
			assert.Equal(t, tc.want, held(look, tc.reported, tc.sent))
		})
	}
}

func TestMayInvite(t *testing.T) {
	t.Parallel()
	const dana = "dana@acme.example"

	t.Run("nothing was reported", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		require.NoError(t, w.MayInvite(ctx, w.beta(ctx, t), dana))
	})
	t.Run("an address keeps the company away for 30 days", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		beta, other := w.beta(ctx, t), w.company(ctx, t, "Acme")
		w.invite(ctx, t, beta, dana)
		require.NoError(t, w.ReportInvitation(ctx, dana))
		w.later(29)
		_ = reportsRefused(t, w.MayInvite(ctx, beta, dana), connect.CodeFailedPrecondition, refusal.InvitationUnwanted)
		_ = reportsRefused(t, w.MayInvite(ctx, beta, "Dana@Acme.example"), connect.CodeFailedPrecondition, refusal.InvitationUnwanted)
		require.NoError(t, w.MayInvite(ctx, other, dana), "another company may")
		w.later(2)
		require.NoError(t, w.MayInvite(ctx, beta, dana))
	})
	t.Run("a report is found after the project changed the key of its digests", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		w.digests.use("the first key")
		beta := w.beta(ctx, t)
		w.invite(ctx, t, beta, dana)
		require.NoError(t, w.ReportInvitation(ctx, dana))
		w.digests.use("the second key", "the first key")
		_ = reportsRefused(t, w.MayInvite(ctx, beta, dana), connect.CodeFailedPrecondition, refusal.InvitationUnwanted)
	})
	t.Run("a company that is held invites nobody, until it is over by itself", func(t *testing.T) {
		t.Parallel()
		w, ctx := newReportsWorld(t)
		beta, other := w.beta(ctx, t), w.company(ctx, t, "Acme")
		w.sent(ctx, t, beta, w.now(), 10)
		w.reported(ctx, t, beta, w.now(), 3)
		_ = reportsRefused(t, w.MayInvite(ctx, beta, dana), connect.CodeFailedPrecondition, refusal.InvitationsHeld)
		require.NoError(t, w.MayInvite(ctx, other, dana), "another company may")
		w.later(7)
		_ = reportsRefused(t, w.MayInvite(ctx, beta, dana), connect.CodeFailedPrecondition, refusal.InvitationsHeld)
		w.clock.Add(1)
		require.NoError(t, w.MayInvite(ctx, beta, dana))
	})
}

func TestSweepReports(t *testing.T) {
	t.Parallel()
	w, ctx := newReportsWorld(t)
	ctx = w.project(ctx, func(look *identity.ProjectLook) { look.ReportDays = 30 })
	beta := w.company(ctx, t, "Beta")
	elsewhere := w.project(storetest.Project(t, w.DB))
	theirs := w.company(elsewhere, t, "Beta")
	now := w.now()
	w.reported(ctx, t, beta, now-31*reportsDay, 2)
	w.reported(ctx, t, beta, now-30*reportsDay, 1)
	w.reported(ctx, t, beta, now-29*reportsDay, 2)
	w.reported(elsewhere, t, theirs, now-31*reportsDay, 1)

	before, _, err := w.counts(ctx, beta)
	require.NoError(t, err)
	n, err := w.SweepReports(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	after, _, err := w.counts(ctx, beta)
	require.NoError(t, err)
	assert.Equal(t, 3, before)
	assert.Equal(t, before, after, "one that a hold still counts stays")

	days := w.texts(ctx, t, `
		SELECT (($2::bigint - reported_at_ms) / $3::bigint)::text
		FROM invitation_reports WHERE project_id = $1 ORDER BY reported_at_ms`, identity.ProjectOf(ctx).ID, now, reportsDay)
	assert.Equal(t, []string{"30", "29", "29"}, days)
	assert.Len(t, w.texts(elsewhere, t, `SELECT invitation_id FROM invitation_reports WHERE project_id = $1`,
		identity.ProjectOf(elsewhere).ID), 1, "another project's are its own to sweep")
}
