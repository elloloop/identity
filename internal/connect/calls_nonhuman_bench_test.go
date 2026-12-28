package connect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	nonHumanCallsIssuer = "https://id.example.com"
	// nonHumanCallsNetwork and nonHumanCallsUserAgent are where every call comes from, and with what.
	nonHumanCallsNetwork   = "192.0.2.7"
	nonHumanCallsUserAgent = "reports/2.1"
	nonHumanCallsHour      = int64(60 * 60 * 1000)
	// nonHumanCallsAnyMember is the rule of a company whose members may bring in their identities.
	nonHumanCallsAnyMember = `{"may_add": "members"}`
)

// nonHumanCallsBench is the calls about non-human identities on the real Service, the real tables and the real writer of
// events. Companies, places, sessions and tokens are other areas' and stand beside it, each no bigger than what an
// identity asks of it.
type nonHumanCallsBench struct {
	nonHumanCalls
	db        *store.DB
	log       *zap.Logger
	logged    *observer.ObservedLogs
	policies  *nonHumanCallsPolicies
	companies *nonHumanCallsCompanies
	members   nonHumanCallsMembers
	tokens    nonHumanCallsTokens
	events    *nonHumanCallsEvents
	teller    *nonHumanCallsTeller
}

func newNonHumanCallsBench(t *testing.T) *nonHumanCallsBench {
	t.Helper()
	db, _ := storetest.New(t)
	core, logged := observer.New(zapcore.DebugLevel)
	meters, err := event.NewMeters(metricnoop.Meter{})
	require.NoError(t, err)
	b := &nonHumanCallsBench{
		db: db, log: zap.New(core), logged: logged,
		policies:  &nonHumanCallsPolicies{changed: map[string]nonhuman.Policy{}},
		companies: &nonHumanCallsCompanies{db: db, rules: map[string]string{}, removed: map[string]bool{}},
		members:   nonHumanCallsMembers{places: store.NewMemberships(db)},
		tokens:    nonHumanCallsTokens{sessions: store.NewSessions(db)},
		teller:    &nonHumanCallsTeller{},
	}
	b.events = &nonHumanCallsEvents{written: map[string][]identity.Event{}, Events: event.New(event.Deps{
		DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
		Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Teller: b.teller, Meters: meters, Log: b.log,
	})}
	b.nonHumanCalls = nonHumanCalls{nonHumans: nonhuman.New(nonhuman.Deps{
		DB: db, Accounts: store.NewNonHumanAccounts(db), Keys: store.NewNonHumanKeys(db), Sessions: store.NewNonHumanSessions(db),
		Assertions: store.NewNonHumanAssertions(db), Receipts: store.NewNonHumanReceipts(db), Doors: store.NewNonHumanDoors(db),
		Events: b.events, Teller: b.teller, Rules: b.companies, Members: b.members, Ending: nonHumanCallsEnding{db: db},
		Guardians: nonHumanCallsGuardians{}, Places: b.companies, Policies: b.policies, Limiter: nonHumanCallsLimiter{},
		Tokens: b.tokens, Issuer: nonHumanCallsIssuer,
	})}
	return b
}

// fresh is a project of this test's own that has nobody yet.
func (b *nonHumanCallsBench) fresh(t *testing.T) context.Context {
	t.Helper()
	return nonHumanCallsServed(storetest.Project(t, b.db))
}

// nonHumanCallsServed is ctx with what the server says of its project, where a call reads it.
func nonHumanCallsServed(ctx context.Context) context.Context {
	return identity.WithProject(ctx, identity.Project{
		ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{Times: identity.Times{TenantTokenSeconds: 60}},
	})
}

// nonHumanCallsBy is ctx for a call of a member of the project, who signed in with two steps a moment ago.
func nonHumanCallsBy(ctx context.Context, userID string, change ...func(*identity.Caller)) context.Context {
	c := nonHumanCallsHuman(userID)
	c.ProjectID, c.Claims.Role = identity.ProjectOf(ctx).ID, identity.RoleMember
	for _, by := range change {
		by(&c)
	}
	return identity.WithCaller(ctx, c)
}

func nonHumanCallsHuman(userID string) identity.Caller {
	return identity.Caller{
		UserID: userID, SID: "the session of " + userID, Network: nonHumanCallsNetwork, UserAgent: nonHumanCallsUserAgent,
		Claims: identity.Claims{Kind: identity.ClaimPerson, AMR: []string{"pwd", "mfa"}, AuthTime: time.Now().Unix()},
	}
}

func nonHumanCallsAdmin(c *identity.Caller) { c.Claims.Role = identity.RoleAdmin }

// nonHumanCallsInside has a caller stand in a company as one of its owners.
func nonHumanCallsInside(tenantID string) func(*identity.Caller) {
	return func(c *identity.Caller) { c.Claims.Tenant, c.Claims.TenantRole = tenantID, identity.RoleOwner }
}

// nonHumanCallsStaff is one of the two kinds of staff: who calls and how high they stand, what a receipt of theirs is
// kept under, and ctx for a call of theirs.
type nonHumanCallsStaff struct {
	actor   string
	level   identity.NonHumanIdentityAuthority
	receipt string
	as      func(ctx context.Context) context.Context
}

// nonHumanCallsConsole is olivia, who runs the project from its console and has an account in another project.
func nonHumanCallsConsole() nonHumanCallsStaff {
	return nonHumanCallsStaff{
		actor: "olivia", level: identity.NonHumanIdentityAuthorityProjectAdmin, receipt: "console:olivia",
		as: func(ctx context.Context) context.Context {
			c := nonHumanCallsHuman("olivia")
			c.ProjectID = "the project of the console"
			return identity.WithCaller(ctx, c)
		},
	}
}

// nonHumanCallsOperator is oscar, who runs the server.
func nonHumanCallsOperator() nonHumanCallsStaff {
	return nonHumanCallsStaff{
		actor: "oscar", level: identity.NonHumanIdentityAuthorityOperator, receipt: "operator:oscar",
		as: func(ctx context.Context) context.Context {
			c := nonHumanCallsHuman("oscar")
			c.ProjectID, c.Operator = "the project of the staff", true
			return identity.WithCaller(ctx, c)
		},
	}
}

// nonHumanCallsProgram is ctx for a call of a program, which is nobody until its assertion is read.
func nonHumanCallsProgram(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Network: nonHumanCallsNetwork, UserAgent: nonHumanCallsUserAgent})
}

// nonHumanCallsAsk makes one call, and returns what it answered. The answer of a refused one is nil, which reads as
// empty.
func nonHumanCallsAsk[Q, A any](
	ctx context.Context, call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), msg *Q,
) (*A, error) {
	res, err := call(ctx, connect.NewRequest(msg))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// nonHumanCallsEachCounts checks that every field of the requests changes what comes of them, and that between them they
// have every field of the contract. do sends a request and says what came of it.
func nonHumanCallsEachCounts[M proto.Message](t *testing.T, do func(asked M) string, whole ...M) {
	t.Helper()
	counted := map[protoreflect.Name]bool{}
	for _, asked := range whole {
		comes := do(asked)
		asked.ProtoReflect().Range(func(field protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
			without := proto.CloneOf(asked)
			without.ProtoReflect().Clear(field)
			assert.NotEqual(t, comes, do(without), "without %s", field.Name())
			counted[field.Name()] = true
			return true
		})
	}
	fields := whole[0].ProtoReflect().Descriptor().Fields()
	for i := range fields.Len() {
		assert.True(t, counted[fields.Get(i).Name()], "no request has %s", fields.Get(i).Name())
	}
}

// person adds an active member of the project, and returns the id.
func (b *nonHumanCallsBench) person(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	id := projectID + "-" + name
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, identity_kind, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, $5)`, id, projectID, name, identity.UserKindHuman, time.Now().UnixMilli()-nonHumanCallsHour)
	storetest.Address(ctx, t, b.db, id, id+"@acme.example", 1)
	return id
}

// company adds a company, and returns the id.
func (b *nonHumanCallsBench) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	id := projectID + "-" + name
	b.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', 'claimed', $4, $4)`, id, projectID, name, time.Now().UnixMilli()-nonHumanCallsHour)
	return id
}

// place gives an account an active place in a company. A person's hangs on their address, and a non-human identity has
// none.
func (b *nonHumanCallsBench) place(ctx context.Context, t *testing.T, tenantID, userID, role string) {
	t.Helper()
	place := identity.NewPlace{TenantID: tenantID, UserID: userID, Source: identity.ByCreating, Role: role}
	require.NoError(t, b.db.QueryRow(ctx, `SELECT COALESCE((SELECT id FROM identifiers WHERE project_id = $1 AND user_id = $2), '')`,
		identity.ProjectOf(ctx).ID, userID).Scan(&place.IdentifierID))
	_, err := b.members.Join(ctx, place)
	require.NoError(t, err)
}

// exec changes one row.
func (b *nonHumanCallsBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	tag, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected(), "a test changes one row at a time")
}

// count is what a query that counts found.
func (b *nonHumanCallsBench) count(ctx context.Context, t *testing.T, sql string, args ...any) (n int) {
	t.Helper()
	require.NoError(t, b.db.QueryRow(ctx, sql, args...).Scan(&n))
	return n
}

// gone deletes the account of a person, which leaves what they own without an owner.
func (b *nonHumanCallsBench) gone(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	b.exec(ctx, t, `DELETE FROM users WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, userID)
}

// existing adds an identity as if it had been made an hour ago, and returns its id. It is ownerID's, unless change gives
// it to somebody else.
func (b *nonHumanCallsBench) existing(ctx context.Context, t *testing.T, ownerID, name string, change ...func(*store.NonHumanAccount)) string {
	t.Helper()
	at := time.Now().UnixMilli() - nonHumanCallsHour
	who := store.NonHumanAccount{
		ID: identity.NewID(), Kind: identity.UserKindNonHuman, Name: name, Role: identity.RoleMember, Status: identity.StatusActive,
		CreatedAtMs: at, UpdatedAtMs: at, OwnerUserID: ownerID, AllowedNetworks: json.RawMessage("[]"),
	}
	for _, by := range change {
		by(&who)
	}
	require.NoError(t, store.NewNonHumanAccounts(b.db).Insert(ctx, identity.ProjectOf(ctx).ID, who))
	return who.ID
}

// nonHumanCallsOwnOf has an identity be a company's own.
func nonHumanCallsOwnOf(tenantID string) func(*store.NonHumanAccount) {
	return func(who *store.NonHumanAccount) { who.OwnerUserID, who.OwnerTenantID = "", tenantID }
}

// nonHumanCallsLater has an identity be made half an hour after the others.
func nonHumanCallsLater(who *store.NonHumanAccount) {
	who.CreatedAtMs += nonHumanCallsHour / 2
	who.UpdatedAtMs = who.CreatedAtMs
}

// aHumans adds alice with one identity of their own, and returns both ids.
func (b *nonHumanCallsBench) aHumans(ctx context.Context, t *testing.T) (alice, reports string) {
	t.Helper()
	alice = b.person(ctx, t, "alice")
	return alice, b.existing(ctx, t, alice, "Reports")
}

// aCompanys adds the company Acme with one identity of its own, and returns both ids.
func (b *nonHumanCallsBench) aCompanys(ctx context.Context, t *testing.T) (acme, payroll string) {
	t.Helper()
	acme = b.company(ctx, t, "acme")
	payroll = b.existing(ctx, t, "", "Payroll", nonHumanCallsOwnOf(acme))
	b.place(ctx, t, acme, payroll, identity.RoleMember)
	return acme, payroll
}

// suspended suspends an identity on somebody's authority.
func (b *nonHumanCallsBench) suspended(ctx context.Context, t *testing.T, id string, by identity.NonHumanIdentityAuthority) {
	t.Helper()
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		_, err := store.NewNonHumanAccounts(b.db).Suspend(ctx, identity.ProjectOf(ctx).ID, store.NonHumanSuspension{
			ID: id, Authority: int16(by), AtMs: time.Now().UnixMilli(), //nolint:gosec // G115: there are four such ranks.
		})
		return err
	}))
}

// offered offers an identity to somebody.
func (b *nonHumanCallsBench) offered(ctx context.Context, t *testing.T, id, userID string) {
	t.Helper()
	require.NoError(t, store.NewNonHumanAccounts(b.db).SetOffer(ctx, identity.ProjectOf(ctx).ID, id, userID, time.Now().UnixMilli()))
}

// row is an account as the tables have it, or nil.
func (b *nonHumanCallsBench) row(ctx context.Context, t *testing.T, id string) *store.NonHumanAccount {
	t.Helper()
	found, err := store.NewNonHumanAccounts(b.db).Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	return found
}

// held says who holds an identity suspended, and nobody of one that is active.
func (b *nonHumanCallsBench) held(ctx context.Context, t *testing.T, id string) identity.NonHumanIdentityAuthority {
	t.Helper()
	found := b.row(ctx, t, id)
	require.NotNil(t, found)
	by := identity.NonHumanIdentityAuthority(found.SuspendedAuthority)
	require.Equal(t, by != identity.NonHumanIdentityAuthorityNone, found.Status == identity.StatusDeactivated, "status %s, held by %s", found.Status, by)
	return by
}

// placeOf is the place of an account in a company, or nil.
func (b *nonHumanCallsBench) placeOf(ctx context.Context, t *testing.T, tenantID, userID string) *identity.TenantMembership {
	t.Helper()
	found, err := b.members.places.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	require.NoError(t, err)
	return found
}

// nonHumanCallsKey is a key of an identity, with the private half its program holds.
type nonHumanCallsKey struct {
	id, identityID string
	public         []byte
	private        ed25519.PrivateKey
}

// nonHumanCallsPair makes a pair of keys, the public one as a request sends it.
func nonHumanCallsPair(t *testing.T) (public []byte, private ed25519.PrivateKey) {
	t.Helper()
	made, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	public, err = x509.MarshalPKIXPublicKey(made)
	require.NoError(t, err)
	return public, private
}

// key gives an identity a key that adderID added an hour ago and that works for another day.
func (b *nonHumanCallsBench) key(ctx context.Context, t *testing.T, identityID, adderID string, change ...func(*identity.NonHumanKey)) nonHumanCallsKey {
	t.Helper()
	k := nonHumanCallsKey{id: identity.NewID(), identityID: identityID}
	k.public, k.private = nonHumanCallsPair(t)
	now := time.Now().UnixMilli()
	row := identity.NonHumanKey{
		ProjectID: identity.ProjectOf(ctx).ID, ID: k.id, IdentityID: identityID, Name: "runtime", Algorithm: "eddsa", PublicKey: k.public,
		CreatedBy: adderID, FirstAddedBy: adderID, FirstAddedAtMs: now - nonHumanCallsHour, CreatedAtMs: now - nonHumanCallsHour,
		ExpiresAtMs: now + 24*nonHumanCallsHour,
	}
	for _, by := range change {
		by(&row)
	}
	added, err := store.NewNonHumanKeys(b.db).Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return k
}

// stops revokes a key as its table keeps it, and leaves its sessions alone.
func (b *nonHumanCallsBench) stops(ctx context.Context, t *testing.T, k nonHumanCallsKey, reason string) {
	t.Helper()
	stopped, err := store.NewNonHumanKeys(b.db).Revoke(ctx, identity.ProjectOf(ctx).ID, k.identityID, k.id, reason, time.Now().UnixMilli())
	require.NoError(t, err)
	require.True(t, stopped)
}

// keys are an identity's keys as the table has them, the newest first.
func (b *nonHumanCallsBench) keys(ctx context.Context, t *testing.T, identityID string) []identity.NonHumanKey {
	t.Helper()
	found, err := store.NewNonHumanKeys(b.db).Of(ctx, identity.ProjectOf(ctx).ID, identityID)
	require.NoError(t, err)
	return found
}

// signs is an assertion to sign in with, good for a minute, changed by change.
func (k nonHumanCallsKey) signs(ctx context.Context, t *testing.T, change ...func(*jwt.NonHumanIdentityAssertion)) string {
	t.Helper()
	jti, err := jwt.NewNonHumanIdentityJTI()
	require.NoError(t, err)
	now := time.Now().Unix()
	says := &jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: k.id, Issuer: k.identityID, Subject: k.identityID,
		Audience: jwt.NonHumanIdentityAudience(nonHumanCallsIssuer, identity.ProjectOf(ctx).ID),
		IssuedAt: now, ExpiresAt: now + 60, JWTID: jti,
	}
	for _, by := range change {
		by(says)
	}
	assertion, err := jwt.SignNonHumanIdentityAssertion(says, k.private)
	require.NoError(t, err)
	return assertion
}

// nonHumanCallsRenewing makes an assertion one to renew a session with.
func nonHumanCallsRenewing(sid string) func(*jwt.NonHumanIdentityAssertion) {
	return func(says *jwt.NonHumanIdentityAssertion) { says.SessionID = sid }
}

// nonHumanCallsIn makes an assertion one to sign in to a company with.
func nonHumanCallsIn(tenantID string) func(*jwt.NonHumanIdentityAssertion) {
	return func(says *jwt.NonHumanIdentityAssertion) { says.Tenant = tenantID }
}

// nonHumanCallsRotating makes an assertion one to rotate to a new key with.
func nonHumanCallsRotating(name string, public []byte) func(*jwt.NonHumanIdentityAssertion) {
	return func(says *jwt.NonHumanIdentityAssertion) {
		says.Type = jwt.NonHumanIdentityRotationType
		says.NewKey = &jwt.NonHumanIdentityNewKey{Name: name, Algorithm: jwt.NonHumanIdentityAlgEdDSA, PublicKey: public}
	}
}

// session opens a session of the identity of a key some time ago, in a company or in none, and returns its id.
func (b *nonHumanCallsBench) session(ctx context.Context, t *testing.T, k nonHumanCallsKey, tenantID string, agoMs int64) string {
	t.Helper()
	at := time.Now().UnixMilli() - agoMs
	var sid string
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		if sid, err = b.tokens.Begin(ctx, k.identityID, at); err != nil {
			return err
		}
		return store.NewNonHumanSessions(b.db).Insert(ctx, store.NonHumanSession{
			ProjectID: identity.ProjectOf(ctx).ID, SID: sid, IdentityID: k.identityID, KeyID: k.id, TenantID: tenantID,
			IPAddress: nonHumanCallsNetwork, UserAgent: nonHumanCallsUserAgent, CreatedAtMs: at, RenewedAtMs: at,
			ExpiresAtMs: at + 24*nonHumanCallsHour, IdleTimeoutMs: nonHumanCallsHour,
		})
	}))
	return sid
}

// open says how many of an identity's sessions are open.
func (b *nonHumanCallsBench) open(ctx context.Context, t *testing.T, identityID string) int {
	t.Helper()
	return b.count(ctx, t, `SELECT count(*) FROM sessions WHERE project_id = $1 AND user_id = $2 AND revoked_at_ms = 0`,
		identity.ProjectOf(ctx).ID, identityID)
}

// lines are the audit lines of one kind in the project of ctx, or of every kind for none, the newest first.
func (b *nonHumanCallsBench) lines(ctx context.Context, t *testing.T, kind audit.EventType) []identity.AuditEvent {
	t.Helper()
	found, err := store.NewAuditEvents(b.db).Page(ctx, store.ProjectAuditFilter{Type: string(kind), Limit: 100})
	require.NoError(t, err)
	return found
}

// line is the one audit line of a kind in the project of ctx.
func (b *nonHumanCallsBench) line(ctx context.Context, t *testing.T, kind audit.EventType) identity.AuditEvent {
	t.Helper()
	found := b.lines(ctx, t, kind)
	require.Len(t, found, 1)
	return found[0]
}

// nonHumanCallsDetail is one of the details of an audit line.
func nonHumanCallsDetail(t *testing.T, line identity.AuditEvent, name string) any {
	t.Helper()
	var details map[string]any
	require.NoError(t, json.Unmarshal(line.Details, &details))
	return details[name]
}

// said is all that was written of the project of ctx so far: its audit lines, its events and its messages, and beside
// them the whole log.
func (b *nonHumanCallsBench) said(ctx context.Context, t *testing.T) string {
	t.Helper()
	var all strings.Builder
	var lines string
	require.NoError(t, b.db.QueryRow(ctx, `SELECT COALESCE(string_agg(l::text, E'\n'), '') FROM audit_events AS l WHERE l.project_id = $1`,
		identity.ProjectOf(ctx).ID).Scan(&lines))
	fmt.Fprintln(&all, lines)
	for _, one := range b.events.of(ctx) {
		fmt.Fprintf(&all, "%+v\n", one)
	}
	for _, one := range b.teller.of(ctx) {
		fmt.Fprintf(&all, "%s %+v\n", one.kind, one.about)
	}
	for _, one := range b.logged.All() {
		fmt.Fprintln(&all, one.Message, one.ContextMap())
	}
	return all.String()
}

// nonHumanCallsWhy is why a call was refused, and what its caller is told.
func nonHumanCallsWhy(t *testing.T, err error) string {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	return refused.Code.String() + " " + string(refused.Reason) + ": " + refused.Say
}

// nonHumanCallsCompanysOwn checks the refusal of what only a company does with its own identity.
func nonHumanCallsCompanysOwn(t *testing.T, err error) {
	t.Helper()
	tenantCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
}

// nonHumanCallsPolicies says of every project the same of its identities, but for those a test changed.
type nonHumanCallsPolicies struct {
	mu      sync.Mutex
	changed map[string]nonhuman.Policy
}

func (p *nonHumanCallsPolicies) NonHuman(ctx context.Context) (nonhuman.Policy, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.of(identity.ProjectOf(ctx).ID), nil
}

// change changes what the project of ctx says from now on.
func (p *nonHumanCallsPolicies) change(ctx context.Context, by func(*nonhuman.Policy)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	projectID := identity.ProjectOf(ctx).ID
	policy := p.of(projectID)
	by(&policy)
	p.changed[projectID] = policy
}

// of lets everybody make identities, and the console do everything with them.
func (p *nonHumanCallsPolicies) of(projectID string) nonhuman.Policy {
	if policy, there := p.changed[projectID]; there {
		return policy
	}
	return nonhuman.Policy{
		On: true, WhoMayCreate: "members", MaxPerOwner: 20, KeyLongestMs: 365 * 24 * nonHumanCallsHour, RotationOverlapMs: nonHumanCallsHour,
		SelfRotation: true, EnrolWithinMs: nonHumanCallsHour, ConsoleEnrolWithinMs: nonHumanCallsHour, TokenLastsSeconds: 300,
		AdminRoles: true, OwnerActions: nonHumanCallsActions(),
	}
}

// nonHumanCallsActions are all the actions a project may let its console take.
func nonHumanCallsActions() []string {
	return []string{
		string(nonhuman.ActionCreate), string(nonhuman.ActionUpdate), string(nonhuman.ActionDeactivate), string(nonhuman.ActionReactivate),
		string(nonhuman.ActionDelete), string(nonhuman.ActionTransfer), string(nonhuman.ActionAddKey), string(nonhuman.ActionRevokeKey),
		string(nonhuman.ActionRevokeSessions), string(nonhuman.ActionSetRole), string(nonhuman.ActionSetNetworks), string(nonhuman.ActionSuspendAll),
	}
}

// nonHumanCallsNoAction takes every action from the console.
func nonHumanCallsNoAction(p *nonhuman.Policy) { p.OwnerActions = nil }

func nonHumanCallsNoAdminRole(p *nonhuman.Policy) { p.AdminRoles = false }

// nonHumanCallsCompanies is what identities ask of companies: their rules, and what is done with places there.
type nonHumanCallsCompanies struct {
	identity.Rules
	db *store.DB

	mu      sync.Mutex
	rules   map[string]string
	removed map[string]bool
}

// says gives a company its rule for identities.
func (c *nonHumanCallsCompanies) says(tenantID, rule string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rules[tenantID] = rule
}

// removes has a company have removed an account.
func (c *nonHumanCallsCompanies) removes(tenantID, userID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removed[tenantID+" "+userID] = true
}

func (c *nonHumanCallsCompanies) Of(_ context.Context, tenantID string) (identity.TenantRule, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return identity.TenantRule{TenantID: tenantID, NonHuman: json.RawMessage(c.rules[tenantID])}, nil
}

func (c *nonHumanCallsCompanies) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	var status string
	err := c.db.QueryRow(ctx, `SELECT COALESCE((SELECT status FROM tenants WHERE project_id = $1 AND id = $2 FOR UPDATE), '')`,
		identity.ProjectOf(ctx).ID, tenantID).Scan(&status)
	switch {
	case err != nil:
		return identity.TenantRule{}, err
	case status == "":
		return identity.TenantRule{}, identity.Refuse(connect.CodeNotFound, refusal.TenantUnknown, "there is no such organisation")
	}
	return c.Of(ctx, tenantID)
}

func (c *nonHumanCallsCompanies) Stop(ctx context.Context, tenantID, userID string) error {
	_, err := c.db.Exec(ctx, `UPDATE tenant_memberships SET status = 'suspended'
		WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3 AND status = 'active'`, identity.ProjectOf(ctx).ID, tenantID, userID)
	return err
}

func (c *nonHumanCallsCompanies) Removed(_ context.Context, tenantID, userID string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.removed[tenantID+" "+userID], nil
}

// nonHumanCallsGuardians has nobody in anybody's care.
type nonHumanCallsGuardians struct{ identity.Guardians }

func (nonHumanCallsGuardians) Managed(context.Context, string) (bool, error) { return false, nil }

// nonHumanCallsMembers gives places.
type nonHumanCallsMembers struct {
	identity.Members
	places *store.Memberships
}

func (m nonHumanCallsMembers) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	projectID, now := identity.ProjectOf(ctx).ID, time.Now().UnixMilli()
	row := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: projectID, TenantID: p.TenantID, UserID: p.UserID, IdentifierID: p.IdentifierID,
		Source: p.Source, Role: p.Role, Status: identity.PlaceActive, Duties: []string{}, CreatedAtMs: now, UpdatedAtMs: now,
	}
	added, err := m.places.Insert(ctx, row)
	if err != nil || added {
		return row, err
	}
	had, err := m.places.Get(ctx, projectID, p.TenantID, p.UserID)
	if err != nil {
		return identity.TenantMembership{}, err
	}
	return *had, nil
}

type nonHumanCallsLimiter struct{}

func (nonHumanCallsLimiter) Allow(string, time.Time) bool { return true }

// nonHumanCallsEnding ends sessions in their table.
type nonHumanCallsEnding struct {
	identity.Ending
	db *store.DB
}

func (e nonHumanCallsEnding) Session(ctx context.Context, sid string, end identity.End) error {
	_, err := e.db.Exec(ctx, `UPDATE sessions SET ended_why = $3, revoked_at_ms = $4 WHERE project_id = $1 AND sid = $2 AND revoked_at_ms = 0`,
		identity.ProjectOf(ctx).ID, sid, end.Why, time.Now().UnixMilli())
	return err
}

// nonHumanCallsTokens opens sessions in their table, and signs tokens nobody else accepts. A session ends after an hour
// in which it was not renewed, and after a day in any case.
type nonHumanCallsTokens struct{ sessions *store.Sessions }

// nonHumanCallsTokenOf is the access token of a session.
func nonHumanCallsTokenOf(sid string) string { return "the token of " + sid }

func (k nonHumanCallsTokens) Begin(ctx context.Context, userID string, atMs int64) (string, error) {
	row := store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(), UserID: userID, CreatedAtMs: atMs,
	}
	return row.SID, k.sessions.Insert(ctx, row)
}

func (nonHumanCallsTokens) Sign(_ context.Context, _, sid string, _ identity.Claims, _ int64) (string, error) {
	return nonHumanCallsTokenOf(sid), nil
}

func (nonHumanCallsTokens) Limits(context.Context, string) (idleMs, longestMs int64, err error) {
	return nonHumanCallsHour, 24 * nonHumanCallsHour, nil
}

// nonHumanCallsEvents writes with the real writer, and remembers what was committed.
type nonHumanCallsEvents struct {
	identity.Events
	mu      sync.Mutex
	written map[string][]identity.Event
}

func (e *nonHumanCallsEvents) Write(ctx context.Context, events ...identity.Event) error {
	if err := e.Events.Write(ctx, events...); err != nil {
		return err
	}
	projectID := identity.ProjectOf(ctx).ID
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.written[projectID] = append(e.written[projectID], events...)
	})
	return nil
}

// of are the events of the project of ctx.
func (e *nonHumanCallsEvents) of(ctx context.Context) []identity.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.written[identity.ProjectOf(ctx).ID])
}

// nonHumanCallsTold is one message somebody was sent.
type nonHumanCallsTold struct {
	kind  string
	about identity.Told
}

// nonHumanCallsTeller remembers who is told what, and tells nobody.
type nonHumanCallsTeller struct {
	identity.Teller
	mu   sync.Mutex
	told []nonHumanCallsTold
}

func (n *nonHumanCallsTeller) Tell(_ context.Context, kind string, about identity.Told) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.told = append(n.told, nonHumanCallsTold{kind: kind, about: about})
	return nil
}

// of are the messages of the project of ctx.
func (n *nonHumanCallsTeller) of(ctx context.Context) []nonHumanCallsTold {
	n.mu.Lock()
	defer n.mu.Unlock()
	var told []nonHumanCallsTold
	for _, one := range n.told {
		if one.about.ProjectID == identity.ProjectOf(ctx).ID {
			told = append(told, one)
		}
	}
	return told
}
