package nonhuman

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	enteringNow    = int64(1_800_000_000_000)
	enteringMinute = int64(time.Minute / time.Millisecond)
	enteringHour   = 60 * enteringMinute
	enteringDay    = 24 * enteringHour
	enteringIssuer = "https://id.example.com"
	// enteringFrom is where a program calls from, unless a test says elsewhere.
	enteringFrom      = "192.0.2.7"
	enteringElsewhere = "198.51.100.7"
	enteringUserAgent = "reports/2.1"
	enteringOpen      = "open" // What why says of a session that goes on.
)

// enteringWorld is the service on the real tables, with the real writer of events and a project of its own. The parts
// that hold rules, sessions and tokens stand beside it, each no bigger than what a program that signs in asks of it.
//
// Its clock stands still until a test moves it.
type enteringWorld struct {
	*Service
	db       *store.DB
	clock    atomic.Int64
	policies *enteringPolicies
	rules    *enteringRules
	limiter  *enteringLimiter
	teller   *enteringTeller
	ending   *enteringEnding
	tokens   *enteringTokens
}

// newEnteringWorld returns a world and the context of a program that calls from enteringFrom.
func newEnteringWorld(t *testing.T, change ...func(*pgxpool.Config)) (*enteringWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	meters, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	w := &enteringWorld{
		db: db,
		policies: &enteringPolicies{Policy: Policy{
			On: true, WhoMayCreate: createMembers, MaxPerOwner: 20, KeyLongestMs: 365 * enteringDay, RotationOverlapMs: enteringHour,
			SelfRotation: true, EnrolWithinMs: enteringHour, ConsoleEnrolWithinMs: enteringHour, TokenLastsSeconds: 600, AdminRoles: true,
		}},
		rules:   &enteringRules{kept: map[string]json.RawMessage{}},
		limiter: &enteringLimiter{tries: map[string]int{}},
		teller:  &enteringTeller{},
	}
	w.clock.Store(enteringNow)
	w.ending = &enteringEnding{sessions: store.NewSessions(db), now: w.clock.Load, ends: map[string]identity.End{}}
	w.tokens = &enteringTokens{sessions: store.NewSessions(db), limits: map[string]enteringLimits{}}
	w.Service = New(Deps{
		DB: db, Accounts: store.NewNonHumanAccounts(db), Keys: store.NewNonHumanKeys(db), Sessions: store.NewNonHumanSessions(db),
		Assertions: store.NewNonHumanAssertions(db), Receipts: store.NewNonHumanReceipts(db), Doors: store.NewNonHumanDoors(db),
		Events: event.New(event.Deps{
			DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
			Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Teller: w.teller, Meters: meters, Log: zap.NewNop(),
		}),
		Teller: w.teller, Rules: w.rules, Ending: w.ending, Policies: w.policies, Limiter: w.limiter, Tokens: w.tokens,
		Issuer: enteringIssuer,
	})
	w.now = w.clock.Load

	project := identity.ProjectOf(ctx)
	project.Ways.Times.TenantTokenSeconds = 300
	return w, enteringCalls(identity.WithProject(ctx, project), enteringFrom)
}

// enteringPool gives a test enough connections of its own for calls that wait for each other.
func enteringPool(c *pgxpool.Config) { c.MaxConns = 8 }

// enteringCalls is ctx for a program that calls from an address. It has no token yet, so nobody is known.
func enteringCalls(ctx context.Context, network string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Network: network, UserAgent: enteringUserAgent})
}

// passes moves the clock on.
func (w *enteringWorld) passes(ms int64) { w.clock.Add(ms) }

func (w *enteringWorld) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	tag, err := w.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected(), "a test changes one row at a time")
}

// person adds an active member of the project, and returns the id.
func (w *enteringWorld) person(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	id := projectID + "-" + name
	w.exec(ctx, t, `INSERT INTO users (id, project_id, name, identity_kind, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, $5)`, id, projectID, name, identity.UserKindHuman, enteringNow-400*enteringDay)
	return id
}

// company adds a company, and returns the id.
func (w *enteringWorld) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	id := projectID + "-" + name
	w.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', 'claimed', $4, $4)`, id, projectID, name, enteringNow-400*enteringDay)
	return id
}

// joins gives an account an active place in a company.
func (w *enteringWorld) joins(ctx context.Context, t *testing.T, tenantID, userID, role string, duties ...string) {
	t.Helper()
	added, err := store.NewMemberships(w.db).Insert(ctx, identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID,
		IdentifierID: makingNameOf(ctx, t, w.db, userID), Source: identity.ByAdding,
		Role: role, Status: identity.PlaceActive, Duties: append([]string{}, duties...),
		CreatedAtMs: enteringNow - 400*enteringDay, UpdatedAtMs: enteringNow - 400*enteringDay,
	})
	require.NoError(t, err)
	require.True(t, added)
}

// becomes changes a place in a company, such as "status = 'suspended'".
func (w *enteringWorld) becomes(ctx context.Context, t *testing.T, tenantID, userID, what string) {
	t.Helper()
	w.exec(ctx, t, `UPDATE tenant_memberships SET `+what+` WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID)
}

// outOf takes an account's place in a company away, and nothing else.
func (w *enteringWorld) outOf(ctx context.Context, tenantID, userID string) error {
	_, err := w.db.Exec(ctx, `DELETE FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID)
	return err
}

// leaves takes a person out of a company as the part that keeps places does: the company is held, the place goes, and
// then what the person leaves behind there.
func (w *enteringWorld) leaves(ctx context.Context, tenantID, userID string) error {
	return w.db.InTx(ctx, func(ctx context.Context) error {
		_, err := w.db.Exec(ctx, `SELECT 1 FROM tenants WHERE project_id = $1 AND id = $2 FOR UPDATE`, identity.ProjectOf(ctx).ID, tenantID)
		if err != nil {
			return err
		}
		if err := w.outOf(ctx, tenantID, userID); err != nil {
			return err
		}
		_, err = w.Left(ctx, tenantID, userID)
		return err
	})
}

// visits says that a person was in a company at a moment.
func (w *enteringWorld) visits(ctx context.Context, t *testing.T, tenantID, userID string, atMs int64) {
	t.Helper()
	w.exec(ctx, t, `
		INSERT INTO tenant_visits (project_id, sid, tenant_id, membership_id, entered_at_ms, last_used_at_ms)
		SELECT project_id, $4, tenant_id, id, $5, $5 FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID, identity.NewID(), atMs)
}

// machine adds an identity that was made long ago, and returns its id. whose says who owns it.
func (w *enteringWorld) machine(ctx context.Context, t *testing.T, name string, whose func(*store.NonHumanAccount)) string {
	t.Helper()
	who := store.NonHumanAccount{
		ID: identity.NewID(), Kind: identity.UserKindNonHuman, Name: name, Role: identity.RoleMember, Status: identity.StatusActive,
		CreatedAtMs: enteringNow - 400*enteringDay, UpdatedAtMs: enteringNow - 400*enteringDay,
	}
	whose(&who)
	require.NoError(t, w.d.Accounts.Insert(ctx, identity.ProjectOf(ctx).ID, who))
	return who.ID
}

// enteringOf makes an identity a person's.
func enteringOf(userID string) func(*store.NonHumanAccount) {
	return func(who *store.NonHumanAccount) { who.OwnerUserID = userID }
}

// enteringOwnOf makes an identity a company's own.
func enteringOwnOf(tenantID string) func(*store.NonHumanAccount) {
	return func(who *store.NonHumanAccount) { who.OwnerTenantID = tenantID }
}

// account is an account as the tables have it. It has to be there.
func (w *enteringWorld) account(ctx context.Context, t *testing.T, id string) store.NonHumanAccount {
	t.Helper()
	found, err := w.d.Accounts.Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, found)
	return *found
}

// suspended has an identity suspended, by its row alone.
func (w *enteringWorld) suspended(ctx context.Context, t *testing.T, id string) {
	t.Helper()
	w.exec(ctx, t, `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id)
}

// enteringKey is a key of an identity, with the private half its program holds.
type enteringKey struct {
	id, identityID string
	algorithm      string
	public         []byte
	private        crypto.Signer
}

// newEnteringKey makes a key for an identity that nobody has written anywhere yet.
func newEnteringKey(t *testing.T, identityID, algorithm string) enteringKey {
	t.Helper()
	k := enteringKey{id: identity.NewID(), identityID: identityID, algorithm: algorithm}
	switch algorithm {
	case "es256":
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		k.private = private
	case "eddsa":
		_, private, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		k.private = private
	default:
		require.Fail(t, "the test names an algorithm no key has")
	}
	var err error
	k.public, err = x509.MarshalPKIXPublicKey(k.private.Public())
	require.NoError(t, err)
	return k
}

// key gives an identity a key that adderID added an hour ago, changed by change.
func (w *enteringWorld) key(ctx context.Context, t *testing.T, identityID, adderID string, change ...func(*identity.NonHumanKey)) enteringKey {
	t.Helper()
	return w.holds(ctx, t, newEnteringKey(t, identityID, "eddsa"), adderID, change...)
}

// holds writes a key that adderID added an hour ago, changed by change, and returns it.
func (w *enteringWorld) holds(ctx context.Context, t *testing.T, k enteringKey, adderID string, change ...func(*identity.NonHumanKey)) enteringKey {
	t.Helper()
	now := w.clock.Load()
	row := identity.NonHumanKey{
		ProjectID: identity.ProjectOf(ctx).ID, ID: k.id, IdentityID: k.identityID, Name: "runtime", Algorithm: k.algorithm, PublicKey: k.public,
		CreatedBy: adderID, FirstAddedBy: adderID, FirstAddedAtMs: now - enteringHour, CreatedAtMs: now - enteringHour,
		ExpiresAtMs: now + 300*enteringDay,
	}
	for _, by := range change {
		by(&row)
	}
	added, err := w.d.Keys.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return k
}

// kept is a key as its table has it. It has to be there.
func (w *enteringWorld) kept(ctx context.Context, t *testing.T, keyID string) identity.NonHumanKey {
	t.Helper()
	found, err := w.d.Keys.Get(ctx, identity.ProjectOf(ctx).ID, keyID)
	require.NoError(t, err)
	require.NotNil(t, found)
	return *found
}

// revokes stops a key for good, by its row alone.
func (w *enteringWorld) revokes(ctx context.Context, k enteringKey) error {
	_, err := w.d.Keys.Revoke(ctx, identity.ProjectOf(ctx).ID, k.identityID, k.id, RevokedByHand, w.clock.Load())
	return err
}

// says is what a key's program says to sign in now, in no company and good for a minute, changed by change.
func (w *enteringWorld) says(ctx context.Context, t *testing.T, k enteringKey, change ...func(*jwt.NonHumanIdentityAssertion)) *jwt.NonHumanIdentityAssertion {
	t.Helper()
	jti, err := jwt.NewNonHumanIdentityJTI()
	require.NoError(t, err)
	now := w.clock.Load() / 1000
	claims := &jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: k.id, Issuer: k.identityID, Subject: k.identityID,
		Audience: jwt.NonHumanIdentityAudience(enteringIssuer, identity.ProjectOf(ctx).ID), IssuedAt: now, ExpiresAt: now + 60, JWTID: jti,
	}
	for _, by := range change {
		by(claims)
	}
	return claims
}

// assertion is what says says, signed with the key.
func (w *enteringWorld) assertion(ctx context.Context, t *testing.T, k enteringKey, change ...func(*jwt.NonHumanIdentityAssertion)) string {
	t.Helper()
	return enteringSigns(t, k, w.says(ctx, t, k, change...))
}

func enteringSigns(t *testing.T, k enteringKey, claims *jwt.NonHumanIdentityAssertion) string {
	t.Helper()
	compact, err := jwt.SignNonHumanIdentityAssertion(claims, k.private)
	require.NoError(t, err)
	return compact
}

// enteringInto has an assertion sign in to a company.
func enteringInto(tenantID string) func(*jwt.NonHumanIdentityAssertion) {
	return func(a *jwt.NonHumanIdentityAssertion) { a.Tenant = tenantID }
}

// enteringAgain has an assertion renew a session.
func enteringAgain(sid string) func(*jwt.NonHumanIdentityAssertion) {
	return func(a *jwt.NonHumanIdentityAssertion) { a.SessionID = sid }
}

// enteringNext has an assertion rotate to a key.
func enteringNext(next enteringKey) func(*jwt.NonHumanIdentityAssertion) {
	return func(a *jwt.NonHumanIdentityAssertion) {
		a.Type = jwt.NonHumanIdentityRotationType
		a.NewKey = &jwt.NonHumanIdentityNewKey{Name: "next", Algorithm: keyAlgorithms[next.algorithm], PublicKey: next.public}
	}
}

// enters signs in to a company, or to none, and returns the session. It has to be let in.
func (w *enteringWorld) enters(ctx context.Context, t *testing.T, k enteringKey, tenantID string) string {
	t.Helper()
	token, err := w.SignIn(ctx, w.assertion(ctx, t, k, enteringInto(tenantID)))
	require.NoError(t, err)
	return token.Session.SID
}

// tries signs in to a company, or to none.
func (w *enteringWorld) tries(ctx context.Context, t *testing.T, k enteringKey, tenantID string) error {
	t.Helper()
	_, err := w.SignIn(ctx, w.assertion(ctx, t, k, enteringInto(tenantID)))
	return err
}

// renews renews a session.
func (w *enteringWorld) renews(ctx context.Context, t *testing.T, k enteringKey, sid string) error {
	t.Helper()
	_, err := w.Renew(ctx, w.assertion(ctx, t, k, enteringAgain(sid)))
	return err
}

// rotates has an identity give itself its next key, and returns that one. It has to be let.
func (w *enteringWorld) rotates(ctx context.Context, t *testing.T, k enteringKey) enteringKey {
	t.Helper()
	next := newEnteringKey(t, k.identityID, "eddsa")
	added, _, err := w.Rotate(ctx, w.assertion(ctx, t, k, enteringNext(next)))
	require.NoError(t, err)
	next.id = added.ID
	return next
}

// session is a session as it is kept beside its row, or nil for one that is over.
func (w *enteringWorld) session(ctx context.Context, t *testing.T, sid string) *store.NonHumanSession {
	t.Helper()
	var owner string
	require.NoError(t, w.db.QueryRow(ctx, `SELECT user_id FROM sessions WHERE project_id = $1 AND sid = $2`,
		identity.ProjectOf(ctx).ID, sid).Scan(&owner))
	live, err := w.d.Sessions.Live(ctx, identity.ProjectOf(ctx).ID, store.NonHumanSessionsOf{IdentityIDs: []string{owner}, SID: sid}, w.clock.Load())
	require.NoError(t, err)
	if len(live) == 0 {
		return nil
	}
	return &live[0]
}

// why says why a session ended, or enteringOpen.
func (w *enteringWorld) why(ctx context.Context, t *testing.T, sid string) string {
	t.Helper()
	row, err := store.NewSessions(w.db).Get(ctx, sid)
	require.NoError(t, err)
	require.NotNil(t, row)
	if row.RevokedAtMs == 0 {
		return enteringOpen
	}
	return row.EndedWhy
}

// open says how many sessions of an account nobody ended.
func (w *enteringWorld) open(ctx context.Context, t *testing.T, userID string) (n int) {
	t.Helper()
	require.NoError(t, w.db.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE project_id = $1 AND user_id = $2 AND revoked_at_ms = 0`,
		identity.ProjectOf(ctx).ID, userID).Scan(&n))
	return n
}

// enteringLine is what these tests look at in an audit line.
type enteringLine struct {
	tenantID, actor, target string
	success                 bool
	network, agent          string
	details                 map[string]any
}

// lines are the audit lines of one kind, in no order that counts: two of one millisecond may come either way.
func (w *enteringWorld) lines(ctx context.Context, t *testing.T, kind audit.EventType) []enteringLine {
	t.Helper()
	found, err := store.NewAuditEvents(w.db).Page(ctx, store.ProjectAuditFilter{Type: string(kind), Limit: 100})
	require.NoError(t, err)
	lines := make([]enteringLine, 0, len(found))
	for i := range found {
		line := enteringLine{
			tenantID: found[i].TenantID, actor: found[i].Actor, target: found[i].Target, success: found[i].Success,
			network: found[i].IPAddress, agent: found[i].UserAgent,
		}
		require.NoError(t, json.Unmarshal(found[i].Details, &line.details))
		lines = append(lines, line)
	}
	return lines
}

// refusals are the reasons in the audit lines of what was refused, in no order that counts.
func (w *enteringWorld) refusals(ctx context.Context, t *testing.T) []refusal.Reason {
	t.Helper()
	reasons := []refusal.Reason{}
	for _, line := range w.lines(ctx, t, audit.EventNonHumanIdentitySignInRefused) {
		reason, _ := line.details["reason"].(string)
		reasons = append(reasons, refusal.Reason(reason))
	}
	return reasons
}

// enteringRefused checks that a program was refused for a reason, and told no more than what everybody is told for it.
func enteringRefused(t *testing.T, err error, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, answer(reason), refused)
}

// enteringReason is the reason a call was refused for, "" where it was not refused, and the words of any other error.
func enteringReason(err error) refusal.Reason {
	var refused *identity.Refusal
	switch {
	case err == nil:
		return ""
	case errors.As(err, &refused):
		return refused.Reason
	}
	return refusal.Reason("an error: " + err.Error())
}

// enteringScene is two companies and what works there. Alice is a member of Acme and of Beta, and Bob an admin of Acme
// with the duty for identities. Alice's identity works in both companies, and Acme's own in Acme, with a key Bob added.
type enteringScene struct {
	alice, bob string
	acme, beta string
	alices     enteringKey
	acmes      enteringKey
}

func (w *enteringWorld) scene(ctx context.Context, t *testing.T) enteringScene {
	t.Helper()
	s := enteringScene{
		alice: w.person(ctx, t, "Alice"), bob: w.person(ctx, t, "Bob"),
		acme: w.company(ctx, t, "Acme"), beta: w.company(ctx, t, "Beta"),
	}
	w.joins(ctx, t, s.acme, s.alice, identity.RoleMember)
	w.joins(ctx, t, s.beta, s.alice, identity.RoleMember)
	w.joins(ctx, t, s.acme, s.bob, identity.RoleAdmin, identity.DutyNonHuman)

	alices := w.machine(ctx, t, "reports", enteringOf(s.alice))
	w.joins(ctx, t, s.acme, alices, identity.RoleMember)
	w.joins(ctx, t, s.beta, alices, identity.RoleMember)
	s.alices = w.key(ctx, t, alices, s.alice)

	acmes := w.machine(ctx, t, "backup", enteringOwnOf(s.acme))
	w.joins(ctx, t, s.acme, acmes, identity.RoleMember)
	s.acmes = w.key(ctx, t, acmes, s.bob)
	return s
}

// meanwhile makes a change in a transaction, and a call while that is open. The transaction is committed once the call
// waits for it. It returns what the call answered. The world needs enteringPool.
func (w *enteringWorld) meanwhile(ctx context.Context, t *testing.T, change, call func(ctx context.Context) error) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, time.Minute) // A call that waits for ever is an error, and no test that hangs.
	defer cancel()
	answered := make(chan error, 1)
	require.NoError(t, w.db.InTx(ctx, func(inside context.Context) error {
		if err := change(inside); err != nil {
			return err
		}
		var pid int32
		if err := w.db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { answered <- call(ctx) }()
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

// enteringAtOnce runs these at the same moment, and returns the error of each.
func enteringAtOnce(do ...func() error) []error {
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

// enteringPolicies is what the project says of its identities.
type enteringPolicies struct{ Policy }

func (p *enteringPolicies) NonHuman(context.Context) (Policy, error) { return p.Policy, nil }

// enteringRules has for each company what it asks of identities, as its rule keeps it. A company without one asks
// nothing.
type enteringRules struct {
	identity.Rules
	kept map[string]json.RawMessage
}

func (r *enteringRules) Of(_ context.Context, tenantID string) (identity.TenantRule, error) {
	return identity.TenantRule{TenantID: tenantID, NonHuman: r.kept[tenantID]}, nil
}

// enteringLimiter lets each identity try as often as most says, or for 0 as often as it likes, and counts the tries.
type enteringLimiter struct {
	mu    sync.Mutex
	most  int
	tries map[string]int
}

func (l *enteringLimiter) Allow(key string, _ time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tries[key]++
	return l.most == 0 || l.tries[key] <= l.most
}

// counted says how many tries an identity of the project of ctx has made.
func (l *enteringLimiter) counted(ctx context.Context, identityID string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tries[identity.ProjectOf(ctx).ID+"\x00"+identityID]
}

// enteringTeller remembers what people are told of keys, once that is committed.
type enteringTeller struct {
	identity.Teller
	mu   sync.Mutex
	told []identity.Told
}

func (e *enteringTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	if kind != keyChanged {
		return nil
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.told = append(e.told, about)
	})
	return nil
}

// ofKeys is what people were told of keys so far.
func (e *enteringTeller) ofKeys() []identity.Told {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.told)
}

// enteringEnding ends sessions in their table, and remembers for whom.
type enteringEnding struct {
	identity.Ending
	sessions *store.Sessions
	now      func() int64
	mu       sync.Mutex
	ends     map[string]identity.End
}

func (e *enteringEnding) Session(ctx context.Context, sid string, end identity.End) error {
	if _, err := e.sessions.End(ctx, []string{sid}, end.Why, e.now()); err != nil {
		return err
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.ends[sid] = end
	})
	return nil
}

// all is each session that was ended, with why and by whom.
func (e *enteringEnding) all() map[string]identity.End {
	e.mu.Lock()
	defer e.mu.Unlock()
	return maps.Clone(e.ends)
}

// enteringLimits is how long a session may go without a renewal, and how long it may last in all.
type enteringLimits struct{ idleMs, longestMs int64 }

// enteringSigned is one token that was signed.
type enteringSigned struct {
	userID, sid  string
	claims       identity.Claims
	lastsSeconds int64
}

// enteringTokens opens sessions in their table, and remembers what it signed. limits are those of each company, and
// under "" those of a session in none.
type enteringTokens struct {
	sessions *store.Sessions
	limits   map[string]enteringLimits
	fault    error // of signing
	mu       sync.Mutex
	signed   []enteringSigned
}

func (k *enteringTokens) Begin(ctx context.Context, userID string, atMs int64) (string, error) {
	row := store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(), UserID: userID, CreatedAtMs: atMs,
	}
	return row.SID, k.sessions.Insert(ctx, row)
}

func (k *enteringTokens) Sign(_ context.Context, userID, sid string, claims identity.Claims, lastsSeconds int64) (string, error) {
	if k.fault != nil {
		return "", k.fault
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.signed = append(k.signed, enteringSigned{userID: userID, sid: sid, claims: claims, lastsSeconds: lastsSeconds})
	return "a token of " + sid, nil
}

func (k *enteringTokens) Limits(_ context.Context, tenantID string) (idleMs, longestMs int64, err error) {
	limits := k.limits[tenantID]
	return limits.idleMs, limits.longestMs, nil
}

// last is the token that was signed last.
func (k *enteringTokens) last(t *testing.T) enteringSigned {
	t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	require.NotEmpty(t, k.signed)
	return k.signed[len(k.signed)-1]
}
