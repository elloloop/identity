package session

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// errOpening is what a part that a test breaks fails with, and what a caller fails with after a session was opened.
var errOpening = errors.New("the test broke this")

// openingBench is the service over a real database, with a real key. The clock, the other areas and the outside are
// fakes.
type openingBench struct {
	*Service
	db       *store.DB
	clock    *atomic.Int64
	set      Settings
	key      *openingKey
	events   *openingEvents
	attached *openingUses
	teller   *openingTeller
	logs     *observer.ObservedLogs
}

// newOpeningBench returns the service, and a context with a project of its own for a call that nobody is signed in on.
func newOpeningBench(t *testing.T, change ...func(*pgxpool.Config)) (*openingBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zapcore.DebugLevel)
	b := &openingBench{db: db, clock: &atomic.Int64{}, set: openingSettings(), logs: logs}
	b.clock.Store(openingStart)
	b.key = &openingKey{Signer: openingSigner(t)}
	b.events = &openingEvents{lines: store.NewAuditEvents(db), now: b.clock.Load}
	b.attached, b.teller = &openingUses{opens: map[string]string{}}, &openingTeller{told: map[string]identity.Told{}}
	b.Service = New(Deps{
		DB:         db,
		Sessions:   store.NewSessions(db),
		Renewals:   store.NewRefreshTokens(db),
		Proofs:     store.NewSessionProofs(db),
		Visits:     store.NewTenantVisits(db),
		Handoffs:   store.NewQRLogins(db),
		Visitors:   store.NewVisitors(db),
		Places:     store.NewMemberships(db),
		Rules:      store.NewTenantRules(db),
		Looks:      words.New(words.Deps{Looks: store.NewTenantLooks(db)}),
		NonHumans:  store.NewNonHumanSessions(db),
		Attached:   b.attached,
		Events:     b.events,
		Teller:     b.teller,
		Apps:       openingApps{},
		People:     &openingPeople{db: db, users: store.NewUsers(db), now: b.clock.Load},
		Ages:       &openingAges{},
		Guardians:  &openingCare{managed: true},
		Access:     &enteringAccess{},
		PublicMail: openingPublicMail{},
		Signer:     b.key,
		Cache:      openingCache{},
		Settings:   func(context.Context) (Settings, error) { return b.set, nil },
		StandsOver: func(string, []string, string, []string) bool { return false },
		Now:        b.clock.Load,
		Log:        zap.New(core),
	})
	ctx = identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: openingWays()})
	return b, identity.WithCaller(ctx, identity.Caller{Network: "192.0.2.7", UserAgent: "phone"})
}

// openingKeyMade is the key of all these tests. It is made once, as making one takes long.
var openingKeyMade struct {
	once   sync.Once
	signer *jwttest.Signer
}

func openingSigner(t *testing.T) *jwttest.Signer {
	t.Helper()
	openingKeyMade.once.Do(func() { openingKeyMade.signer = jwttest.NewSigner(t, "opening") })
	return openingKeyMade.signer
}

// openingKey signs with the real key, unless it is told that the key cannot be reached.
type openingKey struct {
	*jwttest.Signer
	fault error
}

func (k *openingKey) SignAccessToken(ctx context.Context, claims jwt.Claims, expiry time.Duration) (string, error) {
	if k.fault != nil {
		return "", k.fault
	}
	return k.Signer.SignAccessToken(ctx, claims, expiry)
}

// openingEvents writes the lines of the audit list to its table, with who did it and from where, as the real one does.
type openingEvents struct {
	identity.Events
	lines *store.AuditEvents
	now   func() int64
	fault error
}

func (e *openingEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.fault != nil {
		return e.fault
	}
	caller, rows := identity.CallerOf(ctx), slices.Clone(lines)
	for i := range rows {
		rows[i].ID, rows[i].ProjectID, rows[i].OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, e.now()
		rows[i].IPAddress, rows[i].UserAgent = caller.Network, caller.UserAgent
		if rows[i].Actor == "" {
			rows[i].Actor = caller.By()
		}
		if rows[i].Details == nil {
			rows[i].Details = json.RawMessage(`{}`)
		}
	}
	return e.lines.Insert(ctx, rows)
}

func (e *openingEvents) Write(context.Context, ...identity.Event) error { return nil }

// openingPeople reads and writes the real accounts. None of them has a password.
type openingPeople struct {
	db    *store.DB
	users *store.Users
	now   func() int64
}

func (p *openingPeople) User(ctx context.Context, userID string) (*identity.User, error) {
	return p.users.Get(ctx, userID)
}

func (p *openingPeople) Seen(ctx context.Context, userID string, signIn bool, atMs int64) error {
	return p.users.Seen(ctx, userID, signIn, atMs)
}

func (p *openingPeople) Stay(ctx context.Context, userID string) error {
	_, err := p.users.SetDeletion(ctx, userID, 0, p.now())
	return err
}

func (p *openingPeople) PhoneUsed(ctx context.Context, identifierID string, atMs int64) error {
	_, err := p.db.Exec(ctx, `UPDATE identifiers SET last_used_at_ms = $2 WHERE id = $1`, identifierID, atMs)
	return err
}

func (p *openingPeople) Recovered(ctx context.Context, identifierID string) (int64, error) {
	hold := int64(identity.ProjectOf(ctx).Ways.Times.RecoveryHoldDays) * openingDay
	if err := store.NewIdentifiers(p.db).StartHold(ctx, identifierID, p.now(), p.now()-hold); err != nil {
		return 0, err
	}
	var startedAtMs int64
	err := p.db.QueryRow(ctx, `SELECT hold_started_at_ms FROM identifiers WHERE id = $1`, identifierID).Scan(&startedAtMs)
	return startedAtMs + hold, err
}

func (p *openingPeople) CheckPassword(context.Context, string, string) (bool, error) {
	return false, nil
}

// openingUses are the attached logins by the account each opens. It keeps which were used, and by whom, and calls asked
// before it answers.
type openingUses struct {
	identity.Attaching
	opens map[string]string
	used  []string
	asked func()
	fault error
}

func (u *openingUses) Use(_ context.Context, id, userID string) (identity.AttachedLogin, error) {
	if u.asked != nil {
		u.asked()
	}
	if u.fault != nil {
		return identity.AttachedLogin{}, u.fault
	}
	if u.opens[id] != userID {
		return identity.AttachedLogin{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore, "it opens nothing")
	}
	u.used = append(u.used, userID+" with "+id)
	return identity.AttachedLogin{ID: id, UserID: userID}, nil
}

// openingTeller keeps the messages of transactions that were committed: one of a kind for each event, however often it
// is told.
type openingTeller struct {
	identity.Teller
	mu    sync.Mutex
	told  map[string]identity.Told
	fault error
}

func (m *openingTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	if m.fault != nil {
		return m.fault
	}
	store.After(ctx, func(context.Context) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.told[kind+" of "+about.EventID] = about
	})
	return nil
}

func (m *openingTeller) messages() map[string]identity.Told {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.told)
}

// openingApps has no app that anybody opened.
type openingApps struct{ identity.Apps }

func (openingApps) End(context.Context, identity.Which, string) (int, error) { return 0, nil }

func (openingApps) Recheck(context.Context, string, string, string) (int, error) { return 0, nil }

type openingCache struct{}

func (openingCache) Invalidate(string) {}

type openingPublicMail struct{}

func (openingPublicMail) IsPublicEmailDomain(string) bool { return false }

// openingGate is one thing the project asks of an account.
type openingGate func(u *identity.User, n identity.NewSession) error

func (g openingGate) Enter(_ context.Context, u *identity.User, n identity.NewSession) error {
	return g(u, n)
}

func (b *openingBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// openingHuman is somebody with an address of their own, and with one at a company where they have a place by it.
type openingHuman struct{ id, home, work, acme, place string }

// alice adds somebody whose own address is alice@home.example.
func (b *openingBench) alice(ctx context.Context, t *testing.T) openingHuman {
	t.Helper()
	p := openingHuman{id: identity.NewID()}
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Alice Example', $3, $3)`, p.id, identity.ProjectOf(ctx).ID, openingStart-1)
	p.home = b.address(ctx, t, p.id, "alice@home.example", identity.ForSignIn)
	b.exec(ctx, t, `UPDATE identifiers SET is_main = true WHERE id = $1`, p.home)
	return p
}

// newAccount adds an account as a sign-up with a password leaves it: with an address that is not proved yet. It returns
// its id.
func (b *openingBench) newAccount(ctx context.Context, t *testing.T) string {
	t.Helper()
	userID, project := identity.NewID(), identity.ProjectOf(ctx).ID
	b.exec(ctx, t, `INSERT INTO users (id, project_id, password_hash, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'a digest', $3, $3)`, userID, project, openingStart)
	b.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, is_main, state, added_at_ms)
		VALUES ($1, $2, $3, 'email', 'alice@home.example', 'alice@home.example', 'home.example', true, 'unproved', $4)`,
		identity.NewID(), project, userID, openingStart)
	return userID
}

// aliceAtAcme adds Alice, who is a member of Acme by alice@acme.example as well.
func (b *openingBench) aliceAtAcme(ctx context.Context, t *testing.T) openingHuman {
	t.Helper()
	p := b.alice(ctx, t)
	p.acme = b.company(ctx, t, "Acme", "acme.example")
	p.work = b.address(ctx, t, p.id, "alice@acme.example", identity.ForSignIn)
	p.place = b.member(ctx, t, p.acme, p.id, p.work)
	return p
}

// madeByAcme adds an account that Acme made and that was set up. Its only address is alice@acme.example.
func (b *openingBench) madeByAcme(ctx context.Context, t *testing.T) openingHuman {
	t.Helper()
	p := openingHuman{id: identity.NewID(), acme: b.company(ctx, t, "Acme", "acme.example")}
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, managed_by_tenant_id, set_up_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Alice Example', $3, $4, $4, $4)`,
		p.id, identity.ProjectOf(ctx).ID, p.acme, openingStart-1)
	p.work = b.address(ctx, t, p.id, "alice@acme.example", identity.ForSignIn)
	p.place = b.member(ctx, t, p.acme, p.id, p.work)
	return p
}

// program adds a non-human identity that somebody owns, and returns its id.
func (b *openingBench) program(ctx context.Context, t *testing.T, ownerID string) string {
	t.Helper()
	id := identity.NewID()
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Reports', 'non_human', $3, $4, $4)`, id, identity.ProjectOf(ctx).ID, ownerID, openingStart-1)
	return id
}

// address adds an address that was proved to an account, and returns its id.
func (b *openingBench) address(ctx context.Context, t *testing.T, userID, address, use string) string {
	t.Helper()
	id := identity.NewID()
	_, domain, _ := strings.Cut(address, "@")
	held := int64(0)
	if use == identity.ForRecovery {
		held = openingStart - openingHour
	}
	b.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, added_at_ms, proved_at_ms, hold_started_at_ms)
		VALUES ($1, $2, $3, 'email', $4, $4, $5, $6, 'active', $7, $7, $8)`,
		id, identity.ProjectOf(ctx).ID, userID, address, domain, use, openingStart-1, held)
	return id
}

// phone adds a number that was last used at a moment, and returns its id.
func (b *openingBench) phone(ctx context.Context, t *testing.T, userID, number string, usedAtMs int64) string {
	t.Helper()
	id := identity.NewID()
	b.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms, proved_at_ms, last_used_at_ms)
		VALUES ($1, $2, $3, 'phone', $4, 'active', $5, $5, $5)`, id, identity.ProjectOf(ctx).ID, userID, number, usedAtMs)
	return id
}

// passkey adds a passkey to an account, and returns the id a proof made with it names.
func (b *openingBench) passkey(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	credentialID := "credential-" + identity.NewID()
	added, err := store.NewPasskeys(b.db).Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID,
		CredentialID: credentialID, PublicKey: "key", CreatedAtMs: openingStart - 1,
	})
	require.NoError(t, err)
	require.True(t, added)
	return credentialID
}

// authenticator adds an authenticator to an account.
func (b *openingBench) authenticator(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO totp_secrets (id, project_id, user_id, secret_encrypted, verified, created_at_ms)
		VALUES ($1, $2, $3, 'sealed', true, $4)`, identity.NewID(), identity.ProjectOf(ctx).ID, userID, openingStart-1)
}

// company adds a company that verified a domain an hour ago, and returns its id.
func (b *openingBench) company(ctx context.Context, t *testing.T, name, domain string) string {
	t.Helper()
	project, tenantID, verified := identity.ProjectOf(ctx).ID, identity.NewID(), openingStart-openingHour
	b.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'claimed', $5, $5)`, tenantID, project, name, domain, verified)
	b.exec(ctx, t, `INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', $5, $5, $5)`, identity.NewID(), project, tenantID, domain, verified)
	return tenantID
}

// member gives an account an active place in a company, by an address or by none, and returns its id.
func (b *openingBench) member(ctx context.Context, t *testing.T, tenantID, userID, identifierID string) string {
	t.Helper()
	id := identity.NewID()
	b.exec(ctx, t, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'domain', 'member', 'active', $6, $6)`,
		id, identity.ProjectOf(ctx).ID, tenantID, userID, identifierID, openingStart-1)
	return id
}

// asks saves what a company asks of its members.
func (b *openingBench) asks(ctx context.Context, t *testing.T, tenantID, members string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms)
		VALUES ($1, $2, $3::jsonb, $3::jsonb, 1, 'an owner', $4)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET members = EXCLUDED.members, version = tenant_rules.version + 1`,
		identity.ProjectOf(ctx).ID, tenantID, members, b.now())
}

// openingCode is a proof that a code to an address or a number was just typed.
func openingCode(identifierID string) []identity.SessionProof {
	return []identity.SessionProof{{AttemptID: identity.NewID(), IdentifierID: identifierID, Way: identity.WayEmailCode}}
}

// tries opens a session in the transaction of a finished proof.
func (b *openingBench) tries(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	var in identity.SignedIn
	err := b.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		in, err = b.Open(ctx, n)
		return err
	})
	return in, err
}

// opens opens a session, which must work.
func (b *openingBench) opens(ctx context.Context, t *testing.T, n identity.NewSession) identity.SignedIn {
	t.Helper()
	in, err := b.tries(ctx, n)
	require.NoError(t, err)
	return in
}

// suspends does what whoever suspends an account does: it writes the account, and then ends its sessions.
func (b *openingBench) suspends(ctx context.Context, userID string) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := b.db.Exec(ctx, `UPDATE users SET status = 'suspended' WHERE id = $1`, userID); err != nil {
			return err
		}
		_, err := b.Sessions(ctx, identity.ProjectOf(ctx).ID, userID, identity.End{Why: "account_suspended", By: "staff"})
		return err
	})
}

// calls returns the context of a call that a session makes.
func (b *openingBench) calls(ctx context.Context, userID, sid string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: sid, Network: "192.0.2.7", UserAgent: "phone",
		Claims: identity.Claims{Kind: identity.ClaimPerson, Opens: identity.OpensAccount},
	})
}

// says are the claims of an access token, as a service that verifies it reads them. The times it was signed and ends
// at are the real clock's, so they are checked here and left out.
func (b *openingBench) says(t *testing.T, token string, lastsSeconds int64) jwt.Claims {
	t.Helper()
	claims, err := jwt.VerifyRequestToken(token, b.key, "app", true)
	require.NoError(t, err)
	require.Equal(t, lastsSeconds, claims.ExpiresAt-claims.IssuedAt)
	claims.IssuedAt, claims.ExpiresAt = 0, 0
	return *claims
}

// openingNames are the names of the claims in an access token, sorted.
func openingNames(t *testing.T, token string) []string {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(payload, &claims))
	return slices.Sorted(maps.Keys(claims))
}

// openingNamed are the names that every token of a session has, and these.
func openingNamed(more ...string) []string {
	return slices.Sorted(slices.Values(append([]string{
		"sub", "email", "name", "role", "tenant", "avatar_url", "iat", "exp", "project", "kind", "sid", "aud", "iss",
	}, more...)))
}

// openingKept counts what the tables have of an account's sign-ins.
type openingKept struct{ Sessions, Proofs, Tokens, In, NotIn int }

func (b *openingBench) kept(ctx context.Context, t *testing.T, userID string) openingKept {
	t.Helper()
	var kept openingKept
	require.NoError(t, b.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM sessions WHERE project_id = $1 AND user_id = $2),
		(SELECT count(*) FROM session_proofs AS p JOIN sessions AS s ON s.project_id = p.project_id AND s.sid = p.sid
			WHERE s.project_id = $1 AND s.user_id = $2),
		(SELECT count(*) FROM refresh_tokens WHERE project_id = $1 AND user_id = $2),
		(SELECT count(*) FROM audit_events WHERE project_id = $1 AND target = $2 AND event_type = 'login_success'),
		(SELECT count(*) FROM audit_events WHERE project_id = $1 AND target = $2 AND event_type = 'login_failure')`,
		identity.ProjectOf(ctx).ID, userID,
	).Scan(&kept.Sessions, &kept.Proofs, &kept.Tokens, &kept.In, &kept.NotIn))
	return kept
}

// lines are the lines of one type on the audit list about an account.
func (b *openingBench) lines(ctx context.Context, t *testing.T, eventType, userID string) []identity.AuditEvent {
	t.Helper()
	lines, err := store.NewAuditEvents(b.db).Page(ctx, store.ProjectAuditFilter{Type: eventType, TargetID: userID, Limit: 100})
	require.NoError(t, err)
	return lines
}

// user is an account as it is kept.
func (b *openingBench) user(ctx context.Context, t *testing.T, userID string) identity.User {
	t.Helper()
	u, err := b.d.People.User(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return *u
}

// openingRefused checks that a call was refused, with a code and a reason.
func openingRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var why *identity.Refusal
	require.ErrorAs(t, err, &why)
	require.Equal(t, reason, why.Reason)
	require.Equal(t, code, why.Code)
}

// openingFault checks that a call failed through a fault of ours, and that nobody is told so as a refusal.
func openingFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.Empty(t, reasonOf(err))
}

// openingRounds is how often two calls are made to meet, as each time another of them may be first.
const openingRounds = 50

// openingMost lets a few calls of one test be in a transaction at once.
func openingMost(c *pgxpool.Config) { c.MaxConns = 4 }

// openingAtOnce runs these at the same moment and waits for all of them.
func openingAtOnce(all ...func()) {
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	for _, fn := range all {
		ready.Add(1)
		done.Go(func() {
			ready.Done()
			<-start
			fn()
		})
	}
	ready.Wait()
	close(start)
	done.Wait()
}
