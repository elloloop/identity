package nonhuman

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

// createMembers is the setting of a project whose members may each create identities of their own.
const createMembers = "members"

const (
	ownersHour   = int64(time.Hour / time.Millisecond)
	ownersDay    = 24 * ownersHour
	ownersIssuer = "https://id.example.com"
	// ownersFrom is the address every call comes from.
	ownersFrom = "192.0.2.1"
	// ownersOpen is what why says of a session that goes on.
	ownersOpen = "open"
)

// ownersBench is the service on the real tables, with the real writer of events and a project of its own. The parts
// that hold places, rules and sessions stand beside it, each no bigger than what these tests need of it.
//
// Its clock stands still until a test moves it, and everything is dated by it.
type ownersBench struct {
	*Service
	db       *store.DB
	places   *store.Memberships
	removals *store.MemberRemovals
	rules    *store.TenantRules
	events   *ownersEvents
	teller   *ownersTeller
	clock    atomic.Int64
	policy   Policy
}

func newOwnersBench(t *testing.T, change ...func(*pgxpool.Config)) (*ownersBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	meters, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	b := &ownersBench{
		db: db, places: store.NewMemberships(db), removals: store.NewMemberRemovals(db), rules: store.NewTenantRules(db),
		teller: &ownersTeller{},
		policy: Policy{
			On: true, WhoMayCreate: createMembers, MaxPerOwner: 20, KeyLongestMs: 365 * ownersDay, RotationOverlapMs: ownersHour,
			SelfRotation: true, TokenLastsSeconds: 300, AdminRoles: true,
			OwnerActions: []string{
				string(ActionDeactivate), string(ActionReactivate), string(ActionTransfer), string(ActionSuspendAll), string(ActionRevokeKey),
			},
		},
	}
	b.clock.Store(time.Now().UnixMilli())
	b.events = &ownersEvents{now: b.clock.Load, Events: event.New(event.Deps{
		DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
		Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Teller: b.teller, Meters: meters, Log: zap.NewNop(),
	})}
	sessions := store.NewSessions(db)
	b.Service = New(Deps{
		DB: db, Accounts: store.NewNonHumanAccounts(db), Keys: store.NewNonHumanKeys(db), Sessions: store.NewNonHumanSessions(db),
		Assertions: store.NewNonHumanAssertions(db), Receipts: store.NewNonHumanReceipts(db), Doors: store.NewNonHumanDoors(db),
		Events: b.events, Teller: b.teller, Rules: ownersRules{b: b}, Members: ownersMembers{b: b},
		Ending: ownersEnding{sessions: sessions, now: b.clock.Load}, Guardians: makingGuardians{ties: store.NewGuardians(db)},
		Places: ownersPlaces{b: b}, Policies: ownersPolicies{b: b}, Limiter: ownersLimiter{}, Tokens: ownersTokens{sessions: sessions}, Issuer: ownersIssuer,
	})
	b.now = b.clock.Load
	return b, ctx
}

// ownersPool gives a test enough connections of its own for calls that wait for each other.
func ownersPool(c *pgxpool.Config) { c.MaxConns = 8 }

// passes moves the clock on.
func (b *ownersBench) passes(ms int64) { b.clock.Add(ms) }

func (b *ownersBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	tag, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected(), "a test changes one row at a time")
}

// person adds an active member of the project, and returns the id.
func (b *ownersBench) person(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	id := projectID + "-" + name
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, identity_kind, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, $5)`, id, projectID, name, identity.UserKindHuman, b.clock.Load()-ownersHour)
	return id
}

// tied makes somebody the guardian of a child.
func (b *ownersBench) tied(ctx context.Context, t *testing.T, guardianID, childID string) {
	t.Helper()
	added, err := store.NewGuardians(b.db).Add(ctx, guardianID, childID, b.clock.Load())
	require.NoError(t, err)
	require.True(t, added)
}

// becomes changes the row of an account, such as "status = 'deactivated'".
func (b *ownersBench) becomes(ctx context.Context, t *testing.T, id, what string) {
	t.Helper()
	b.exec(ctx, t, `UPDATE users SET `+what+` WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id)
}

// gone deletes an account.
func (b *ownersBench) gone(ctx context.Context, t *testing.T, id string) {
	t.Helper()
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		b.exec(ctx, t, `DELETE FROM users WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id)
		return b.Erased(ctx, id)
	}))
}

// beside changes what is kept beside an identity, such as "last_active_at_ms = 5".
func (b *ownersBench) beside(ctx context.Context, t *testing.T, id, what string, args ...any) {
	t.Helper()
	b.exec(ctx, t, `UPDATE non_human_identity_states SET `+what+` WHERE project_id = $1 AND identity_id = $2`,
		append([]any{identity.ProjectOf(ctx).ID, id}, args...)...)
}

// company adds a company, and returns the id.
func (b *ownersBench) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	id := projectID + "-" + name
	b.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', 'claimed', $4, $4)`, id, projectID, name, b.clock.Load())
	return id
}

// place gives an account an active place in a company.
func (b *ownersBench) place(ctx context.Context, t *testing.T, tenantID, userID, role string, duties ...string) {
	t.Helper()
	added, err := b.places.Insert(ctx, identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID,
		IdentifierID: makingNameOf(ctx, t, b.db, userID), Source: identity.ByAdding,
		Role: role, Status: identity.PlaceActive, Duties: append([]string{}, duties...),
		CreatedAtMs: b.clock.Load(), UpdatedAtMs: b.clock.Load(),
	})
	require.NoError(t, err)
	require.True(t, added)
}

// placeIs is the status of a place, or "" for none.
func (b *ownersBench) placeIs(ctx context.Context, t *testing.T, tenantID, userID string) string {
	t.Helper()
	place, err := b.places.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	require.NoError(t, err)
	if place == nil {
		return ""
	}
	return place.Status
}

// changes writes a place anew with its company held, as the part that keeps places does.
func (b *ownersBench) changes(ctx context.Context, tenantID, userID string, change func(*identity.TenantMembership)) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := b.d.Places.Hold(ctx, tenantID); err != nil {
			return err
		}
		place, err := b.places.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
		if err != nil {
			return err
		}
		if place == nil {
			return errors.New("the test gave nobody this place")
		}
		was := place.Status
		change(place)
		place.UpdatedAtMs = b.clock.Load()
		written, err := b.places.Update(ctx, *place, was)
		if err == nil && !written {
			err = errors.New("the place changed although its company is held")
		}
		return err
	})
}

// stops is changes for a place that opens less than before. The part that keeps places says so with Stopped, in the
// same transaction.
func (b *ownersBench) stops(ctx context.Context, tenantID, userID string, change func(*identity.TenantMembership)) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		if err := b.changes(ctx, tenantID, userID, change); err != nil {
			return err
		}
		return b.Stopped(ctx, tenantID, userID)
	})
}

// leaves takes a person or an identity out of a company, as the part that keeps places does.
func (b *ownersBench) leaves(ctx context.Context, tenantID, userID string) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		if err := b.changes(ctx, tenantID, userID, ownersOut); err != nil {
			return err
		}
		projectID := identity.ProjectOf(ctx).ID
		if err := b.removals.Record(ctx, projectID, tenantID, userID, b.clock.Load()); err != nil {
			return err
		}
		if who, err := b.d.Accounts.Get(ctx, projectID, userID); err != nil {
			return err
		} else if who != nil && who.Kind != identity.UserKindHuman {
			return b.Stopped(ctx, tenantID, userID)
		}
		if err := b.Owned(ctx, tenantID, userID); err != nil {
			return err
		}
		_, err := b.Left(ctx, tenantID, userID)
		return err
	})
}

// The changes of a place the tests make.
func ownersIn(p *identity.TenantMembership)        { p.Status, p.PausedReason = identity.PlaceActive, "" }
func ownersOut(p *identity.TenantMembership)       { p.Status = identity.PlaceInactive }
func ownersSuspended(p *identity.TenantMembership) { p.Status = identity.PlaceSuspended }

func ownersPaused(p *identity.TenantMembership) {
	p.Status, p.PausedReason = identity.PlacePaused, identity.PausedEnded
}

func ownersDuties(duties ...string) func(*identity.TenantMembership) {
	return func(p *identity.TenantMembership) { p.Duties = duties }
}

// says has a company save who may bring in an identity of their own.
func (b *ownersBench) says(ctx context.Context, tenantID, mayAdd string) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := b.d.Places.Hold(ctx, tenantID); err != nil {
			return err
		}
		_, err := b.db.Exec(ctx, `
			INSERT INTO tenant_rules (project_id, tenant_id, members, guests, non_human, version, updated_by, updated_at_ms)
			VALUES ($1, $2, '{}', '{}', $3::jsonb, 1, 'a test', $4)
			ON CONFLICT (project_id, tenant_id) DO UPDATE SET non_human = excluded.non_human, version = tenant_rules.version + 1`,
			identity.ProjectOf(ctx).ID, tenantID, `{"may_add": "`+mayAdd+`"}`, b.clock.Load())
		return err
	})
}

// ruleOf is the rule a company has, or the project's word where it has none.
func (b *ownersBench) ruleOf(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	kept, err := b.rules.Of(ctx, tenantID)
	if err != nil {
		return identity.TenantRule{}, err
	}
	if kept != nil {
		return *kept, nil
	}
	return door.Default(identity.ProjectOf(ctx).Ways, tenantID)
}

// ownersWord is ctx with the project's word for companies that have none of their own.
func ownersWord(ctx context.Context, mayAdd string) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways.DefaultRule = json.RawMessage(`{"non_human": {"may_add": "` + mayAdd + `"}}`)
	return identity.WithProject(ctx, project)
}

// owned adds an identity of a person's, made long ago, and returns its id.
func (b *ownersBench) owned(ctx context.Context, t *testing.T, ownerID, name string) string {
	t.Helper()
	return b.made(ctx, t, store.NonHumanAccount{Name: name, OwnerUserID: ownerID})
}

// companys adds an identity that is a company's own, made long ago, with its place there, and returns its id.
func (b *ownersBench) companys(ctx context.Context, t *testing.T, tenantID, name string) string {
	t.Helper()
	id := b.made(ctx, t, store.NonHumanAccount{Name: name, OwnerTenantID: tenantID})
	b.place(ctx, t, tenantID, id, identity.RoleMember)
	return id
}

func (b *ownersBench) made(ctx context.Context, t *testing.T, who store.NonHumanAccount) string {
	t.Helper()
	who.ID, who.Kind, who.Role, who.Status = identity.NewID(), identity.UserKindNonHuman, identity.RoleMember, identity.StatusActive
	who.CreatedAtMs = b.clock.Load() - 400*ownersDay
	who.UpdatedAtMs = who.CreatedAtMs
	require.NoError(t, b.d.Accounts.Insert(ctx, identity.ProjectOf(ctx).ID, who))
	return who.ID
}

// offers has the owner of an identity offer it to somebody.
func (b *ownersBench) offers(ctx context.Context, t *testing.T, ownerID, id, newOwnerID string) {
	t.Helper()
	_, err := b.Transfer(ownersCaller(ctx, ownerID), SurfaceOwn, id, newOwnerID)
	require.NoError(t, err)
}

// row is an account as the tables have it. It has to be there.
func (b *ownersBench) row(ctx context.Context, t *testing.T, id string) store.NonHumanAccount {
	t.Helper()
	found, err := b.d.Accounts.Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, found)
	return *found
}

// suspendedBy says who holds an identity that is suspended, or "" where it is active.
func (b *ownersBench) suspendedBy(ctx context.Context, t *testing.T, id string) string {
	t.Helper()
	who := b.row(ctx, t, id)
	if identity.IsActiveStatus(who.Status) {
		assert.Zero(t, who.SuspendedAuthority, "an active identity is held by nobody")
		assert.Zero(t, who.DeactivatedMs)
		return ""
	}
	assert.Equal(t, identity.StatusDeactivated, who.Status)
	return identity.NonHumanIdentityAuthority(who.SuspendedAuthority).String()
}

// ownersKey is a key of an identity, with the private half its program holds.
type ownersKey struct {
	id, identityID string
	public         []byte
	private        ed25519.PrivateKey
}

func newOwnersKey(t *testing.T, identityID string) ownersKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	written, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	return ownersKey{id: identity.NewID(), identityID: identityID, public: written, private: private}
}

// key gives an identity a key that adderID added an hour ago, changed by change.
func (b *ownersBench) key(ctx context.Context, t *testing.T, identityID, adderID string, change ...func(*identity.NonHumanKey)) ownersKey {
	t.Helper()
	k := newOwnersKey(t, identityID)
	now := b.clock.Load()
	row := identity.NonHumanKey{
		ProjectID: identity.ProjectOf(ctx).ID, ID: k.id, IdentityID: identityID, Name: "runtime", Algorithm: "eddsa", PublicKey: k.public,
		CreatedBy: adderID, FirstAddedBy: adderID, FirstAddedAtMs: now - ownersHour, CreatedAtMs: now - ownersHour, ExpiresAtMs: now + 30*ownersDay,
	}
	for _, by := range change {
		by(&row)
	}
	added, err := b.d.Keys.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return k
}

// keyRow is a key as its table has it. It has to be there.
func (b *ownersBench) keyRow(ctx context.Context, t *testing.T, keyID string) identity.NonHumanKey {
	t.Helper()
	found, err := b.d.Keys.Get(ctx, identity.ProjectOf(ctx).ID, keyID)
	require.NoError(t, err)
	require.NotNil(t, found)
	return *found
}

// revokedFor is why each of these keys was revoked, "" for one that was not.
func (b *ownersBench) revokedFor(ctx context.Context, t *testing.T, keys ...ownersKey) []string {
	t.Helper()
	reasons := make([]string, 0, len(keys))
	for _, k := range keys {
		reasons = append(reasons, b.keyRow(ctx, t, k.id).RevocationReason)
	}
	return reasons
}

// neverAgain checks that the project takes none of these public keys for a new one.
func (b *ownersBench) neverAgain(ctx context.Context, t *testing.T, keys ...ownersKey) {
	t.Helper()
	for _, k := range keys {
		_, retired, err := b.d.Keys.ByPublicKey(ctx, identity.ProjectOf(ctx).ID, k.public)
		require.NoError(t, err)
		assert.True(t, retired, "a public key that stopped for good is retired")
	}
}

// session opens a session with a key in a company, or in none, as signing in does. It returns its id.
func (b *ownersBench) session(ctx context.Context, t *testing.T, k ownersKey, tenantID string, change ...func(*store.NonHumanSession)) string {
	t.Helper()
	now := b.clock.Load()
	row := store.NonHumanSession{
		ProjectID: identity.ProjectOf(ctx).ID, IdentityID: k.identityID, KeyID: k.id, TenantID: tenantID, IPAddress: ownersFrom,
		UserAgent: "test", CreatedAtMs: now - 1000, RenewedAtMs: now - 1000,
	}
	for _, by := range change {
		by(&row)
	}
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		if row.SID, err = b.d.Tokens.Begin(ctx, k.identityID, row.CreatedAtMs); err != nil {
			return err
		}
		return b.d.Sessions.Insert(ctx, row)
	}))
	return row.SID
}

// why says of each of these sessions why it ended, or ownersOpen.
func (b *ownersBench) why(ctx context.Context, t *testing.T, sids ...string) []string {
	t.Helper()
	reasons := make([]string, 0, len(sids))
	for _, sid := range sids {
		var reason string
		require.NoError(t, b.db.QueryRow(ctx, `
			SELECT CASE WHEN revoked_at_ms = 0 THEN 'open' ELSE ended_why END
			FROM sessions WHERE project_id = $1 AND sid = $2`, identity.ProjectOf(ctx).ID, sid).Scan(&reason))
		reasons = append(reasons, reason)
	}
	return reasons
}

// kept says whether anything of a session is still in the tables.
func (b *ownersBench) kept(ctx context.Context, t *testing.T, sid string) (is bool) {
	t.Helper()
	require.NoError(t, b.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sessions WHERE project_id = $1 AND sid = $2)`,
		identity.ProjectOf(ctx).ID, sid).Scan(&is))
	return is
}

// open says how many sessions of an identity go on.
func (b *ownersBench) open(ctx context.Context, t *testing.T, identityID string) (n int) {
	t.Helper()
	require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE project_id = $1 AND user_id = $2 AND revoked_at_ms = 0`,
		identity.ProjectOf(ctx).ID, identityID).Scan(&n))
	return n
}

// asserts signs an assertion with a key, for change to finish.
func (b *ownersBench) asserts(ctx context.Context, k ownersKey, change func(*jwt.NonHumanIdentityAssertion)) (string, error) {
	jti, err := jwt.NewNonHumanIdentityJTI()
	if err != nil {
		return "", err
	}
	nowS := b.clock.Load() / 1000
	claims := &jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: k.id, Issuer: k.identityID, Subject: k.identityID,
		Audience: jwt.NonHumanIdentityAudience(ownersIssuer, identity.ProjectOf(ctx).ID), IssuedAt: nowS, ExpiresAt: nowS + 60, JWTID: jti,
	}
	change(claims)
	return jwt.SignNonHumanIdentityAssertion(claims, k.private)
}

// signsIn has the program that holds a key sign in to a company, or to none, and returns the session.
func (b *ownersBench) signsIn(ctx context.Context, k ownersKey, tenantID string) (sid string, err error) {
	assertion, err := b.asserts(ctx, k, func(a *jwt.NonHumanIdentityAssertion) { a.Tenant = tenantID })
	if err != nil {
		return "", err
	}
	token, err := b.SignIn(ownersProgram(ctx), assertion)
	return token.Session.SID, err
}

// renews has the program that holds a key renew a session.
func (b *ownersBench) renews(ctx context.Context, k ownersKey, sid string) error {
	assertion, err := b.asserts(ctx, k, func(a *jwt.NonHumanIdentityAssertion) { a.SessionID = sid })
	if err != nil {
		return err
	}
	_, err = b.Renew(ownersProgram(ctx), assertion)
	return err
}

// rotates has the program that holds a key give itself the next one.
func (b *ownersBench) rotates(ctx context.Context, old, next ownersKey) (ownersKey, error) {
	assertion, err := b.asserts(ctx, old, func(a *jwt.NonHumanIdentityAssertion) {
		a.Type = jwt.NonHumanIdentityRotationType
		a.NewKey = &jwt.NonHumanIdentityNewKey{Name: "runtime", Algorithm: keyAlgorithms["eddsa"], PublicKey: next.public}
	})
	if err != nil {
		return ownersKey{}, err
	}
	added, _, err := b.Rotate(ownersProgram(ctx), assertion)
	next.id = added.ID
	return next, err
}

// heard are the types of the events about an account, in the order they were written.
func (b *ownersBench) heard(userID string) []string {
	kinds := []string{}
	for _, one := range b.events.all() {
		if one.UserID == userID && one.NonHumanID == "" {
			kinds = append(kinds, one.Type)
		}
	}
	return kinds
}

// keysHeard are the events that keys of identities stopped, in the order they were written.
func (b *ownersBench) keysHeard() []identity.Event {
	var found []identity.Event
	for _, one := range b.events.all() {
		if one.NonHumanID != "" {
			found = append(found, one)
		}
	}
	return found
}

// lines are the audit lines of one kind, the newest first.
func (b *ownersBench) lines(ctx context.Context, t *testing.T, kind audit.EventType) []identity.AuditEvent {
	t.Helper()
	found, err := store.NewAuditEvents(b.db).Page(ctx, store.ProjectAuditFilter{Type: string(kind), Limit: 100})
	require.NoError(t, err)
	return found
}

// line is the one audit line of a kind.
func (b *ownersBench) line(ctx context.Context, t *testing.T, kind audit.EventType) identity.AuditEvent {
	t.Helper()
	found := b.lines(ctx, t, kind)
	require.Len(t, found, 1, kind)
	return found[0]
}

// ownersDetails are the details of an audit line.
func ownersDetails(t *testing.T, line identity.AuditEvent) map[string]any {
	t.Helper()
	details := map[string]any{}
	require.NoError(t, json.Unmarshal(line.Details, &details))
	return details
}

// meanwhile makes a change in a transaction, and a call while that is open. The transaction is committed once the call
// waits for it. It returns what the call answered. The bench needs ownersPool.
func (b *ownersBench) meanwhile(ctx context.Context, t *testing.T, change, call func(ctx context.Context) error) error {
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

// ownersAtOnce runs these at the same moment, and returns the error of each.
func ownersAtOnce(do ...func() error) []error {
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

// ownersRefused checks that a call was refused, with this code and for this reason, and returns the words of it.
func ownersRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) string {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.NotEmpty(t, refused.Say)
	return refused.Say
}

// ownersReason is the reason a call was refused for, "" where it was not refused, and the words of any other error.
func ownersReason(err error) string {
	var refused *identity.Refusal
	switch {
	case err == nil:
		return ""
	case errors.As(err, &refused):
		return string(refused.Reason)
	default:
		return "an error: " + err.Error()
	}
}

// ownersCaller is ctx for a call of a member of the project, changed by change.
func ownersCaller(ctx context.Context, userID string, change ...func(*identity.Caller)) context.Context {
	c := identity.Caller{
		UserID: userID, SID: "session-of-" + userID, ProjectID: identity.ProjectOf(ctx).ID, Network: ownersFrom,
		Claims: identity.Claims{Role: identity.RoleMember, Kind: identity.ClaimPerson},
	}
	for _, by := range change {
		by(&c)
	}
	return identity.WithCaller(ctx, c)
}

// ownersStaff makes a caller an admin of the project.
func ownersStaff(c *identity.Caller) { c.Claims.Role = identity.RoleAdmin }

// ownersInside has a caller stand in a company with a role there.
func ownersInside(tenantID, role string) func(*identity.Caller) {
	return func(c *identity.Caller) { c.Claims.Tenant, c.Claims.TenantRole = tenantID, role }
}

// ownersConsole is ctx for a call of the project's console, whose people have their accounts in another project.
func ownersConsole(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: "carl", SID: "console", ProjectID: "the console's", Network: ownersFrom})
}

// ownersOperator is ctx for a call of one of the server's operators.
func ownersOperator(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: "olga", Operator: true, Network: ownersFrom})
}

// ownersProgram is ctx for a call of a program that shows nothing but an assertion.
func ownersProgram(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Network: ownersFrom})
}

// ownersSorted is a sorted copy of ids, as whatever returns many identities goes by their ids.
func ownersSorted(ids ...string) []string { return slices.Sorted(slices.Values(ids)) }

// ownersLong is a text of n characters.
func ownersLong(n int) string { return strings.Repeat("é", n) }

// ownersEvents writes with the real writer, and remembers the events whose transaction was committed. No two audit lines
// have the same time, so that a list of them is in the order they were written. order remembers what happened to the
// places of a company in the order it happened: whoever writes to it holds the company.
type ownersEvents struct {
	identity.Events
	now     func() int64
	mu      sync.Mutex
	lastMs  int64
	written []identity.Event
	order   []string
}

func (e *ownersEvents) Write(ctx context.Context, events ...identity.Event) error {
	kept := slices.Clone(events) // As they were given: the writer fills in more.
	if err := e.Events.Write(ctx, events...); err != nil {
		return err
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.written = append(e.written, kept...)
	})
	return nil
}

func (e *ownersEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	dated := slices.Clone(lines)
	for i := range dated {
		dated[i].OccurredAtMs = e.next()
		if dated[i].EventType == string(audit.EventNonHumanIdentityKillSwitch) {
			e.happened("switched")
		}
	}
	return e.Events.Audit(ctx, dated...)
}

func (e *ownersEvents) next() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastMs = max(e.lastMs+1, e.now())
	return e.lastMs
}

func (e *ownersEvents) all() []identity.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.written)
}

func (e *ownersEvents) happened(what string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.order = append(e.order, what)
}

// inOrder is what happened, in the order it happened, and forgets it.
func (e *ownersEvents) inOrder() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	order := e.order
	e.order = nil
	return order
}

// ownersTold is one thing somebody was told.
type ownersTold struct {
	kind string
	told identity.Told
}

// ownersTeller tells nobody anything, and remembers what it was to tell.
type ownersTeller struct {
	identity.Teller
	mu   sync.Mutex
	said []ownersTold
}

func (o *ownersTeller) Tell(ctx context.Context, kind string, told identity.Told) error {
	store.After(ctx, func(context.Context) {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.said = append(o.said, ownersTold{kind: kind, told: told})
	})
	return nil
}

// of is what was told of one kind.
func (o *ownersTeller) of(kind string) []identity.Told {
	o.mu.Lock()
	defer o.mu.Unlock()
	var found []identity.Told
	for _, one := range o.said {
		if one.kind == kind {
			found = append(found, one.told)
		}
	}
	return found
}

type ownersPolicies struct{ b *ownersBench }

func (p ownersPolicies) NonHuman(context.Context) (Policy, error) { return p.b.policy, nil }

type ownersRules struct {
	identity.Rules
	b *ownersBench
}

func (r ownersRules) Of(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	return r.b.ruleOf(ctx, tenantID)
}

// ownersPlaces holds companies and stops places as the parts for them do.
type ownersPlaces struct{ b *ownersBench }

func (p ownersPlaces) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	var status string
	err := p.b.db.QueryRow(ctx, `SELECT COALESCE((SELECT status FROM tenants WHERE project_id = $1 AND id = $2 FOR UPDATE), '')`,
		identity.ProjectOf(ctx).ID, tenantID).Scan(&status)
	switch {
	case err != nil:
		return identity.TenantRule{}, err
	case status == "":
		return identity.TenantRule{}, identity.Refuse(connect.CodeNotFound, refusal.TenantUnknown, "there is no such organisation")
	case status == "suspended":
		return identity.TenantRule{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.TenantSuspended, "the organisation is suspended")
	}
	return p.b.ruleOf(ctx, tenantID)
}

func (p ownersPlaces) Stop(ctx context.Context, tenantID, userID string) error {
	place, err := p.b.places.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	if err != nil {
		return err
	}
	if place == nil || place.Status == identity.PlaceSuspended {
		return nil
	}
	p.b.events.happened("stopped " + userID)
	return p.b.stops(ctx, tenantID, userID, ownersSuspended)
}

func (p ownersPlaces) Removed(ctx context.Context, tenantID, userID string) (bool, error) {
	return p.b.removals.Has(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
}

// ownersMembers gives places as the part that keeps them does: an active one stays as it is, one that was suspended is
// not opened this way, and one that ended begins anew.
type ownersMembers struct {
	identity.Members
	b *ownersBench
}

func (m ownersMembers) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	projectID, now := identity.ProjectOf(ctx).ID, m.b.clock.Load()
	had, err := m.b.places.Get(ctx, projectID, p.TenantID, p.UserID)
	if err != nil {
		return identity.TenantMembership{}, err
	}
	place := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: projectID, TenantID: p.TenantID, UserID: p.UserID, IdentifierID: p.IdentifierID,
		Source: p.Source, Role: p.Role, Status: identity.PlaceActive, Duties: []string{}, CreatedAtMs: now, UpdatedAtMs: now,
	}
	written := false
	switch {
	case had == nil:
		written, err = m.b.places.Insert(ctx, place)
	case had.Status == identity.PlaceActive:
		return *had, nil
	case had.Status == identity.PlaceSuspended:
		return identity.TenantMembership{}, identity.Refuse(connect.CodePermissionDenied, refusal.MemberSuspended,
			"the organisation suspended this member")
	default:
		place.ID, place.CreatedAtMs = had.ID, had.CreatedAtMs
		written, err = m.b.places.Update(ctx, place, had.Status)
	}
	if err != nil {
		return identity.TenantMembership{}, err
	}
	if !written {
		return identity.TenantMembership{}, errors.New("the place changed although its company is held")
	}
	m.b.events.happened("joined " + p.UserID)
	_, err = m.b.removals.Clear(ctx, projectID, p.TenantID, p.UserID)
	return place, err
}

// ownersEnding ends sessions in their table.
type ownersEnding struct {
	identity.Ending
	sessions *store.Sessions
	now      func() int64
}

func (e ownersEnding) Session(ctx context.Context, sid string, end identity.End) error {
	_, err := e.sessions.End(ctx, []string{sid}, end.Why, e.now())
	return err
}

// ownersTokens opens sessions in their table, and signs nothing.
type ownersTokens struct{ sessions *store.Sessions }

func (k ownersTokens) Begin(ctx context.Context, userID string, atMs int64) (string, error) {
	row := store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(), UserID: userID, CreatedAtMs: atMs,
	}
	return row.SID, k.sessions.Insert(ctx, row)
}

func (ownersTokens) Sign(_ context.Context, _, sid string, _ identity.Claims, _ int64) (string, error) {
	return "a token of " + sid, nil
}

func (ownersTokens) Limits(context.Context, string) (idleMs, longestMs int64, err error) {
	return 0, 0, nil
}

type ownersLimiter struct{}

func (ownersLimiter) Allow(string, time.Time) bool { return true }
