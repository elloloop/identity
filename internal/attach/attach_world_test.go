package attach

import (
	"context"
	"encoding/json"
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
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	// attachNow is the time these tests begin at.
	attachNow     = int64(1_800_000_000_000)
	attachDays    = 90
	attachPhone   = "+15550123"
	attachAddress = "alice@example.com"
	// attachSID is the session Alice is signed in with, by the way of her company's own.
	attachSID = "sid-of-alice"
)

var (
	errAttachBroken  = errors.New("the database is away")
	errAttachOutside = errors.New("called outside the transaction of the change")
	// attachOwnWay is what a session without a recent proof of the company's own way misses.
	attachOwnWay = identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: "alice@acme.example"}}}
)

// attachWorld is the Service on a real database, in a project with two companies. Acme made the accounts of Alice and
// Bob, and Beta the one of Carol. Dana made their own. Both companies let their people attach phones and addresses.
// The seams of other areas are played by the test, on the tables they are about.
type attachWorld struct {
	s                       *Service
	db                      *store.DB
	logins                  *store.AttachedLogins
	project                 string
	acme, beta              string
	alice, bob, carol, dana string

	clock    atomic.Int64
	rules    *attachRules
	proofs   *attachProofs
	sessions *attachSessions
	ending   *attachEnding
	events   *attachEvents
	teller   *attachTeller
	logs     *observer.ObservedLogs
}

// newAttachWorld returns the world, and a context for a call of Alice in it. The pool is the test's own, with room for
// a few transactions at once.
func newAttachWorld(t *testing.T) (*attachWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 6 })
	w := &attachWorld{db: db, logins: store.NewAttachedLogins(db), project: identity.ProjectOf(ctx).ID}
	ctx = attachWays(ctx, func(ways *identity.ProjectWays) {
		ways.AttachedUnusedDays, ways.MaxPhones, ways.MaxEmails, ways.OwnAddresses = attachDays, 2, 2, "any"
	})
	w.clock.Store(attachNow)
	w.rules = &attachRules{db: db}
	w.proofs = &attachProofs{db: db, proved: map[string]identity.Proven{}}
	w.sessions = &attachSessions{missing: map[string]identity.Missing{}, old: map[string]identity.Missing{}}
	w.ending = &attachEnding{db: db}
	w.events, w.teller = &attachEvents{}, &attachTeller{}
	core, logs := observer.New(zap.DebugLevel)
	w.logs = logs
	w.s = New(Deps{
		DB: db, Attached: w.logins, Rules: w.rules, Proofs: w.proofs, Sessions: w.sessions, Ending: w.ending,
		Events: w.events, Teller: w.teller, MailProviders: attachMail{}, Log: zap.New(core),
	})
	w.s.now = w.clock.Load

	w.acme, w.beta = w.company(ctx, t, "acme"), w.company(ctx, t, "beta")
	w.alice, w.bob = w.account(ctx, t, "alice", w.acme), w.account(ctx, t, "bob", w.acme)
	w.carol, w.dana = w.account(ctx, t, "carol", w.beta), w.account(ctx, t, "dana", "")
	return w, attachAs(ctx, w.alice, attachSID)
}

// attachWays returns a context whose project says something else about ways in.
func attachWays(ctx context.Context, change func(*identity.ProjectWays)) context.Context {
	project := identity.ProjectOf(ctx)
	change(&project.Ways)
	return identity.WithProject(ctx, project)
}

func attachAs(ctx context.Context, userID, sid string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, SID: sid, ProjectID: identity.ProjectOf(ctx).ID})
}

// exec runs a statement whose first argument is the project.
func (w *attachWorld) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := w.db.Exec(ctx, sql, append([]any{w.project}, args...)...)
	require.NoError(t, err)
}

// attachRead reads one value with a statement whose first argument is the project.
func attachRead[T any](ctx context.Context, t *testing.T, w *attachWorld, sql string, args ...any) T {
	t.Helper()
	var value T
	require.NoError(t, w.db.QueryRow(ctx, sql, append([]any{w.project}, args...)...).Scan(&value))
	return value
}

// company adds a company that lets its people attach both kinds. Ids are unique over all projects.
func (w *attachWorld) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	id := w.project + "/" + name
	w.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $3, 'claimed', 1, 1)`, id, name)
	require.NoError(t, w.allow(ctx, id, true, true))
	return id
}

// allow writes the rule of a company, as whoever saves one does.
func (w *attachWorld) allow(ctx context.Context, tenantID string, phones, addresses bool) error {
	_, err := w.db.Exec(ctx, `
		INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms,
			attached_phones_allowed, attached_addresses_allowed)
		VALUES ($1, $2, '{}', '{}', 1, 'test', 1, $3, $4)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET
			attached_phones_allowed = EXCLUDED.attached_phones_allowed,
			attached_addresses_allowed = EXCLUDED.attached_addresses_allowed`, w.project, tenantID, phones, addresses)
	return err
}

// account adds an active account, in its company where one made it. Its place hangs on the address the company gave it.
func (w *attachWorld) account(ctx context.Context, t *testing.T, name, tenantID string) string {
	t.Helper()
	id := w.project + "/" + name
	w.exec(ctx, t, `INSERT INTO users (id, project_id, name, status, managed_by_tenant_id, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $3, 'active', $4, 1, 1)`, id, name, tenantID)
	if tenantID != "" {
		address, domain := identity.NewID(), strings.TrimPrefix(tenantID, w.project+"/")+".example"
		w.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, is_main, state, added_at_ms)
			VALUES ($2, $1, $3, 'email', $4, $4, $5, true, 'active', 1)`, address, id, name+"@"+domain, domain)
		w.exec(ctx, t, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
			VALUES ($2, $1, $3, $4, $5, 'added', 'member', 'active', 1, 1)`, identity.NewID(), tenantID, id, address)
	}
	return id
}

// verify makes a domain one that a company verified.
func (w *attachWorld) verify(ctx context.Context, t *testing.T, tenantID, domain string) {
	t.Helper()
	w.exec(ctx, t, `INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $3, $4, 'dns_txt', 'verified', 1, 1, 1)`, identity.NewID(), tenantID, domain)
}

// login attaches a phone or an address that was last used at a time, as if somebody had done it before the test.
func (w *attachWorld) login(ctx context.Context, t *testing.T, userID, kind, value string, usedAtMs int64) identity.AttachedLogin {
	t.Helper()
	row := identity.AttachedLogin{
		ID: identity.NewID(), ProjectID: w.project, UserID: userID, Kind: kind, Value: value, AddedAtMs: 1000, LastUsedAtMs: usedAtMs,
		TenantID: attachRead[string](ctx, t, w, `SELECT managed_by_tenant_id FROM users WHERE project_id = $1 AND id = $2`, userID),
	}
	added, err := w.logins.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "the company has it already")
	return row
}

// rows are all the logins of the project, in the order they were attached.
func (w *attachWorld) rows(ctx context.Context, t *testing.T) []identity.AttachedLogin {
	t.Helper()
	found, err := w.logins.OfAccounts(ctx, w.project, []string{w.alice, w.bob, w.carol, w.dana}, 0)
	require.NoError(t, err)
	return found
}

// session adds a live session of an account with a proof made with each of some ways, by their ids.
func (w *attachWorld) session(ctx context.Context, t *testing.T, sid, userID string, madeWith ...string) {
	t.Helper()
	require.NoError(t, w.open(ctx, sid, userID, madeWith...))
}

func (w *attachWorld) open(ctx context.Context, sid, userID string, madeWith ...string) error {
	_, err := w.db.Exec(ctx, `INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms) VALUES ($2, $1, $3, $4, 1)`,
		w.project, identity.NewID(), sid, userID)
	if err != nil {
		return err
	}
	_, err = w.db.Exec(ctx, `
		INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms)
		SELECT $1::text, $2::text, 'attempt-of-' || made, made, 'phone_code', 1 FROM unnest($3::text[]) AS made`, w.project, sid, madeWith)
	return err
}

// endOf returns why a session ended, and nothing for one that is live.
func (w *attachWorld) endOf(ctx context.Context, t *testing.T, sid string) string {
	t.Helper()
	return attachRead[string](ctx, t, w, `SELECT ended_why FROM sessions WHERE project_id = $1 AND sid = $2`, sid)
}

// proof adds a finished proof of a session's own, and returns its id.
func (w *attachWorld) proof(ctx context.Context, t *testing.T, sid string, proved identity.Proven) string {
	t.Helper()
	id := identity.NewID()
	w.exec(ctx, t, `INSERT INTO proof_attempts (id, project_id, use, way, sid, created_at_ms, expires_at_ms, proved_at_ms)
		VALUES ($2, $1, 'session', $3, $4, 1, 2, 1)`, id, proved.Way, sid)
	w.proofs.mu.Lock()
	defer w.proofs.mu.Unlock()
	w.proofs.proved[id] = proved
	return id
}

// used says whether a proof was used up.
func (w *attachWorld) used(ctx context.Context, t *testing.T, proofID string) bool {
	t.Helper()
	return attachRead[bool](ctx, t, w, `SELECT used_at_ms > 0 FROM proof_attempts WHERE project_id = $1 AND id = $2`, proofID)
}

// attachByPhone is what a code to a phone proves, and attachByMail what one to an address does.
func attachByPhone(number string) identity.Proven {
	return identity.Proven{Way: identity.WayPhoneCode, Names: []identity.Name{{Kind: identity.KindPhone, Value: number}}}
}

func attachByMail(address string) identity.Proven {
	_, domain, _ := strings.Cut(address, "@")
	return identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{
		{Kind: identity.KindEmail, Value: address, Address: address, Domain: domain},
	}}
}

// attachRefused asserts that err is a refusal for a reason, and returns it.
func attachRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	return *refused
}

// attachDetails reads what a line of the audit list says.
func attachDetails(t *testing.T, line identity.AuditEvent) map[string]string {
	t.Helper()
	var says map[string]string
	require.NoError(t, json.Unmarshal(line.Details, &says))
	return says
}

// attachTurns runs first in a transaction, and second beside it while that is open, and returns the error of second
// once both are over. It fails unless first ends well and second waited for the end of it.
func attachTurns(ctx context.Context, t *testing.T, w *attachWorld, first, second func(ctx context.Context) error) error {
	t.Helper()
	after := make(chan error, 1)
	require.NoError(t, w.db.InTx(ctx, func(inside context.Context) error {
		if err := first(inside); err != nil {
			return err
		}
		var pid int32
		if err := w.db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { after <- second(ctx) }()
		for len(after) == 0 {
			var waits bool
			err := w.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
			if err != nil {
				return err
			}
			if waits {
				return nil
			}
		}
		assert.Fail(t, "the second did not wait for the first")
		return nil
	}))
	return <-after
}

// attachAtOnce runs calls at the same moment and returns their errors.
func attachAtOnce(calls ...func() error) []error {
	errs := make([]error, len(calls))
	start := make(chan struct{})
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

// attachRules reads the rules of companies, and Hold locks the row as the real one does.
type attachRules struct {
	identity.Rules
	db  *store.DB
	err error
}

func (r *attachRules) Of(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	return r.read(ctx, tenantID, "")
}

func (r *attachRules) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	if !store.Inside(ctx) {
		return identity.TenantRule{}, errAttachOutside
	}
	return r.read(ctx, tenantID, " FOR UPDATE")
}

func (r *attachRules) read(ctx context.Context, tenantID, lock string) (identity.TenantRule, error) {
	if r.err != nil {
		return identity.TenantRule{}, r.err
	}
	rule := identity.TenantRule{ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID}
	err := r.db.QueryRow(ctx, `SELECT attached_phones_allowed, attached_addresses_allowed FROM tenant_rules
		WHERE project_id = $1 AND tenant_id = $2`+lock, rule.ProjectID, tenantID).
		Scan(&rule.AttachedPhonesAllowed, &rule.AttachedAddressesAllowed)
	return rule, err
}

func (r *attachRules) Controller(ctx context.Context, domain string) (*identity.Controller, error) {
	c := identity.Controller{Domain: domain}
	err := r.db.QueryRow(ctx, `SELECT tenant_id FROM domains WHERE project_id = $1 AND status = 'verified' AND lower(domain) = $2`,
		identity.ProjectOf(ctx).ID, domain).Scan(&c.TenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// attachProofs keeps in the table whether a proof was used, so that it is undone with the change, and what each proved
// beside it.
type attachProofs struct {
	identity.Proofs
	db     *store.DB
	err    error
	mu     sync.Mutex
	proved map[string]identity.Proven
}

func (p *attachProofs) of(id string) identity.Proven {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.proved[id]
}

func (p *attachProofs) Take(ctx context.Context, id string) (identity.Proven, error) {
	if !store.Inside(ctx) {
		return identity.Proven{}, errAttachOutside
	}
	tag, err := p.db.Exec(ctx, `UPDATE proof_attempts SET used_at_ms = 1 WHERE project_id = $1 AND id = $2 AND sid = $3 AND used_at_ms = 0`,
		identity.ProjectOf(ctx).ID, id, identity.CallerOf(ctx).SID)
	if err != nil {
		return identity.Proven{}, err
	}
	if tag.RowsAffected() == 0 {
		return identity.Proven{}, identity.Refuse(connect.CodeNotFound, refusal.ProofNotFound, "There is no such proof.")
	}
	return p.of(id), nil
}

func (p *attachProofs) Taken(ctx context.Context, id string) (*identity.Proven, error) {
	if p.err != nil {
		return nil, p.err
	}
	var used bool
	err := p.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM proof_attempts WHERE project_id = $1 AND id = $2 AND sid = $3 AND used_at_ms > 0)`,
		identity.ProjectOf(ctx).ID, id, identity.CallerOf(ctx).SID).Scan(&used)
	if err != nil || !used {
		return nil, err
	}
	proved := p.of(id)
	return &proved, nil
}

// attachSessions says what a session misses for the account's own space: always, or only where the proof has to be
// recent. Any other session misses nothing.
type attachSessions struct {
	identity.Sessions
	missing, old map[string]identity.Missing
}

func (s *attachSessions) Own(_ context.Context, sid string, recent bool) (identity.Missing, error) {
	if missing := s.missing[sid]; len(missing) > 0 || !recent {
		return missing, nil
	}
	return s.old[sid], nil
}

// attachEnded is one call that said which ways are gone.
type attachEnded struct {
	ids []string
	end identity.End
}

// attachEnding ends sessions as the real one does, and keeps what it was asked once that is kept.
type attachEnding struct {
	identity.Ending
	db    *store.DB
	err   error
	mu    sync.Mutex
	calls []attachEnded
}

func (e *attachEnding) Unproved(ctx context.Context, projectID string, ids []string, end identity.End) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	if !store.Inside(ctx) {
		return 0, errAttachOutside
	}
	touched, err := store.NewSessionProofs(e.db).DropMadeWith(ctx, ids)
	if err != nil {
		return 0, err
	}
	var over []string
	for _, session := range touched {
		if !session.Left {
			over = append(over, session.SID)
		}
	}
	_, err = e.db.Exec(ctx, `UPDATE sessions SET revoked_at_ms = 1, ended_why = $3 WHERE project_id = $1 AND sid = ANY($2) AND revoked_at_ms = 0`,
		projectID, over, end.Why)
	if err != nil {
		return 0, err
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.calls = append(e.calls, attachEnded{ids: ids, end: end})
	})
	return len(over), nil
}

// taken returns what was asked since the last time.
func (e *attachEnding) taken() []attachEnded {
	e.mu.Lock()
	defer e.mu.Unlock()
	calls := e.calls
	e.calls = nil
	return calls
}

// attachEvents keeps the lines of the audit list once the change they are of is kept.
type attachEvents struct {
	identity.Events
	err   error
	mu    sync.Mutex
	lines []identity.AuditEvent
}

func (e *attachEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.err != nil {
		return e.err
	}
	if !store.Inside(ctx) {
		return errAttachOutside
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.lines = append(e.lines, lines...)
	})
	return nil
}

// taken returns the lines written since the last time.
func (e *attachEvents) taken() []identity.AuditEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	lines := e.lines
	e.lines = nil
	return lines
}

// attachTold is one message.
type attachTold struct {
	kind  string
	about identity.Told
}

// attachTeller keeps the messages once the change they tell of is kept.
type attachTeller struct {
	identity.Teller
	err  error
	mu   sync.Mutex
	told []attachTold
}

func (m *attachTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	if m.err != nil {
		return m.err
	}
	if !store.Inside(ctx) {
		return errAttachOutside
	}
	store.After(ctx, func(context.Context) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.told = append(m.told, attachTold{kind: kind, about: about})
	})
	return nil
}

// taken returns the messages since the last time.
func (m *attachTeller) taken() []attachTold {
	m.mu.Lock()
	defer m.mu.Unlock()
	told := m.told
	m.told = nil
	return told
}

// attachMail knows one public mail provider.
type attachMail struct{}

func (attachMail) IsPublicEmailDomain(emailOrDomain string) bool {
	return emailOrDomain[strings.LastIndex(emailOrDomain, "@")+1:] == "example.com"
}
