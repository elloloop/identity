package family

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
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

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// ageNoon is the moment these tests begin at.
var ageNoon = time.Date(2027, time.January, 15, 12, 0, 0, 0, time.UTC)

// errAge is what a part that a test breaks fails with.
var errAge = errors.New("the test broke this")

const ageMinute = int64(60_000)

// ageBench is the service with the rules of a project that has two markets. The clock and the other areas are fakes. A
// bench with a database has the real stores too.
type ageBench struct {
	*Service
	db       *store.DB
	clock    *atomic.Int64
	settings *ageSettings
	key      *ageKey
	users    *ageUsers
	rows     *store.Sessions
	proofs   *store.SessionProofs
	opening  *ageOpening
	ending   *ageEnding
	events   *ageEvents
	logs     *observer.ObservedLogs
}

// ageMarkets are two markets whose lines differ: somebody of 13, 14 or 15 is a child in DE and a teenager in US.
func ageMarkets() map[string]Thresholds {
	return map[string]Thresholds{"DE": {ChildMaxAge: 15, AdultAge: 18}, "US": {ChildMaxAge: 12, AdultAge: 18}}
}

// ageAsks are the rules of a project that tells ages apart and lets nobody in before it has their date of birth.
func ageAsks() AgeRules {
	return AgeRules{Bands: true, DateOfBirthRequired: true, Markets: ageMarkets(), DefaultMarket: "US"}
}

// newAgeBench returns the service without a database, for the calls that keep nothing.
func newAgeBench(t *testing.T, rules AgeRules) (*ageBench, context.Context) {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	b := &ageBench{clock: &atomic.Int64{}, settings: &ageSettings{rules: rules}, key: &ageKey{Signer: ageSigner(t)}, logs: logs}
	b.clock.Store(ageNoon.UnixMilli())
	b.Service = New(Deps{Settings: b.settings, Tickets: ageTickets(b.key, zap.New(core)), Now: b.clock.Load, Log: zap.New(core)})
	return b, identity.WithProject(t.Context(), identity.Project{ID: "project"})
}

// newAgeOffice returns the service over a real database, and a context with a project of its own for a call nobody is
// signed in on.
func newAgeOffice(t *testing.T, rules AgeRules, change ...func(*pgxpool.Config)) (*ageBench, context.Context) {
	t.Helper()
	db, ctx := guardDB(t, change...)
	b, _ := newAgeBench(t, rules)
	b.db, b.rows, b.proofs = db, store.NewSessions(db), store.NewSessionProofs(db)
	b.users = &ageUsers{Users: store.NewUsers(db)}
	b.events = &ageEvents{lines: store.NewAuditEvents(db), now: b.clock.Load}
	b.opening, b.ending = &ageOpening{b: b}, &ageEnding{b: b}
	b.DB, b.Users, b.Guardians, b.Consents = db, b.users, store.NewGuardians(db), store.NewParentalConsents(db)
	b.Sessions, b.Ending, b.Events = b.opening, b.ending, b.events
	return b, ctx
}

// ageMost lets a few calls of one test be in a transaction at once.
func ageMost(c *pgxpool.Config) { c.MaxConns = 4 }

// ageKeyMade is the key of all tests that do not change theirs. It is made once, as making one takes long.
var ageKeyMade struct {
	once   sync.Once
	signer *jwttest.Signer
}

func ageSigner(tb testing.TB) *jwttest.Signer {
	tb.Helper()
	ageKeyMade.once.Do(func() { ageKeyMade.signer = jwttest.NewSigner(tb, "age") })
	return ageKeyMade.signer
}

// ageKey signs with the real key, unless it is told that the key cannot be reached. It keeps what it signed.
type ageKey struct {
	*jwttest.Signer
	fault  error
	mu     sync.Mutex
	signed []jwt.Claims
}

func (k *ageKey) SignAccessToken(ctx context.Context, claims jwt.Claims, expiry time.Duration) (string, error) {
	if k.fault != nil {
		return "", k.fault
	}
	k.mu.Lock()
	k.signed = append(k.signed, claims)
	k.mu.Unlock()
	return k.Signer.SignAccessToken(ctx, claims, expiry)
}

// ageTickets are the tickets of a server that says everything a token can say of it.
func ageTickets(signer jwt.Signer, log *zap.Logger) SignedTickets {
	return SignedTickets{
		Signer: signer, Tenant: "default", Issuer: "https://auth.example.com", Audience: "app",
		AudienceRequired: true, ProjectAudience: true, Log: log,
	}
}

// ageSettings are the rules of the project. reads counts how often they were read.
type ageSettings struct {
	rules AgeRules
	fault error
	reads atomic.Int64
}

func (s *ageSettings) Ages(context.Context) (AgeRules, error) {
	s.reads.Add(1)
	if s.fault != nil {
		return AgeRules{}, s.fault
	}
	return s.rules, nil
}

// ageUsers are the real accounts. The method that broken names fails. Before the second Lock, between runs: that is
// where something else can happen to an account between the two transactions of a call.
type ageUsers struct {
	*store.Users
	broken  string
	between func()
	locks   atomic.Int64
}

func (u *ageUsers) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if u.broken == "Lock" {
		return nil, errAge
	}
	if u.locks.Add(1) == 2 && u.between != nil {
		u.between()
	}
	return u.Users.Lock(ctx, userIDs...)
}

func (u *ageUsers) SetStatus(ctx context.Context, userID, from, to string, atMs int64) (bool, error) {
	if u.broken == "SetStatus" {
		return false, errAge
	}
	return u.Users.SetStatus(ctx, userID, from, to, atMs)
}

func (u *ageUsers) SetDateOfBirth(ctx context.Context, userID string, dateOfBirthMs int64, status string, atMs int64) (bool, error) {
	if u.broken == "SetDateOfBirth" {
		return false, errAge
	}
	return u.Users.SetDateOfBirth(ctx, userID, dateOfBirthMs, status, atMs)
}

// ageEvents writes the lines of the audit list to its table.
type ageEvents struct {
	identity.Events
	lines *store.AuditEvents
	now   func() int64
	fault error
	news  guardNews
}

func (e *ageEvents) Write(ctx context.Context, list ...identity.Event) error {
	return e.news.write(ctx, list)
}

func (e *ageEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.fault != nil {
		return e.fault
	}
	rows := slices.Clone(lines)
	for i := range rows {
		rows[i].ID, rows[i].ProjectID, rows[i].OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, e.now()
		if rows[i].Details == nil {
			rows[i].Details = json.RawMessage(`{}`)
		}
	}
	return e.lines.Insert(ctx, rows)
}

// ageOpening opens sessions as the session area does: it asks the account's status, then what the project asks, and
// calls off a deletion the account waited for.
type ageOpening struct {
	identity.Sessions
	b      *ageBench
	fault  error
	mu     sync.Mutex
	opened []identity.NewSession
}

func (o *ageOpening) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	if o.fault != nil {
		return identity.SignedIn{}, o.fault
	}
	in, err := o.b.rows.HoldAccount(ctx, n.UserID)
	if err != nil {
		return identity.SignedIn{}, err
	}
	if !in {
		return identity.SignedIn{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotActive, "account is not active")
	}
	u, err := o.b.Users.Get(ctx, n.UserID)
	if err != nil {
		return identity.SignedIn{}, err
	}
	if err := o.b.Enter(ctx, u, n); err != nil {
		return identity.SignedIn{}, err
	}
	if u.Status == identity.StatusPendingDeletion {
		if _, err := o.b.users.SetDeletion(ctx, u.ID, 0, o.b.clock.Load()); err != nil {
			return identity.SignedIn{}, err
		}
	}
	sid, err := o.b.write(ctx, n)
	if err != nil {
		return identity.SignedIn{}, err
	}
	store.After(ctx, func(context.Context) {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.opened = append(o.opened, n)
	})
	return identity.SignedIn{UserID: n.UserID, SID: sid, AccessToken: "access token of " + sid, NewAccount: n.NewAccount}, nil
}

// all are the sessions that were opened, in the words they were asked for in.
func (o *ageOpening) all() []identity.NewSession {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.opened)
}

// ageEnding ends the real sessions, and writes who ended each.
type ageEnding struct {
	identity.Ending
	b     *ageBench
	fault error
}

func (e *ageEnding) Sessions(ctx context.Context, projectID, userID string, end identity.End) (int, error) {
	if e.fault != nil {
		return 0, e.fault
	}
	if projectID != identity.ProjectOf(ctx).ID {
		return 0, errors.New("the sessions of another project")
	}
	gone, err := e.b.rows.EndOf(ctx, userID, end.Why, e.b.clock.Load())
	if err != nil {
		return 0, err
	}
	for _, one := range gone {
		line := identity.AuditEvent{EventType: "session_ended", Actor: end.By, Target: one.UserID, Success: true}
		if err := e.b.events.Audit(ctx, line); err != nil {
			return 0, err
		}
	}
	return len(gone), nil
}

// write keeps a session and what it proved, and returns its id.
func (b *ageBench) write(ctx context.Context, n identity.NewSession) (string, error) {
	sid, project := identity.NewID(), identity.ProjectOf(ctx).ID
	err := b.rows.Insert(ctx, store.SessionRow{ID: identity.NewID(), ProjectID: project, SID: sid, UserID: n.UserID, CreatedAtMs: b.clock.Load()})
	if err != nil {
		return "", err
	}
	proved := slices.Clone(n.Proved)
	for i := range proved {
		proved[i].ProjectID, proved[i].SID = project, sid
	}
	return sid, b.proofs.Insert(ctx, proved)
}

// ageHuman is an account as a test needs it. An empty status is an active one.
type ageHuman struct {
	status, market string
	born           *int64
	merged         string
}

// person adds an account that last changed a minute ago, and returns its id.
func (b *ageBench) person(ctx context.Context, t *testing.T, p ageHuman) string {
	t.Helper()
	id, before := identity.NewID(), b.clock.Load()-ageMinute
	if p.status == "" {
		p.status = identity.StatusActive
	}
	born, dueAt := int64(0), int64(0)
	if p.born != nil {
		born = *p.born
	}
	if p.status == identity.StatusPendingDeletion {
		dueAt = before + 60*24*60*ageMinute
	}
	_, err := b.db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, status, market, date_of_birth_ms, date_of_birth_present, merged_into_user_id,
			deletion_scheduled_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Alice Example', $3, $4, $5, $6, $7, $8, $9, $9)`,
		id, identity.ProjectOf(ctx).ID, p.status, p.market, born, p.born != nil, p.merged, dueAt, before)
	require.NoError(t, err)
	return id
}

// account reads an account as it is kept.
func (b *ageBench) account(ctx context.Context, t *testing.T, userID string) identity.User {
	t.Helper()
	u, err := b.users.Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return *u
}

// signedIn gives an account a session from before the project asked for anything, and returns its id.
func (b *ageBench) signedIn(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	sid, err := b.write(ctx, identity.NewSession{UserID: userID, Proved: ageProofs()})
	require.NoError(t, err)
	return sid
}

// live are the sessions of an account that are open.
func (b *ageBench) live(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	rows, err := storetest.LiveSessions(ctx, b.db, userID)
	require.NoError(t, err)
	sids := make([]string, 0, len(rows))
	for _, row := range rows {
		sids = append(sids, row.SID)
	}
	return sids
}

// ended returns why a session ended, empty for one that is open, and who ended it.
func (b *ageBench) ended(ctx context.Context, t *testing.T, sid string) (why, by string) {
	t.Helper()
	row, err := b.rows.Get(ctx, sid)
	require.NoError(t, err)
	require.NotNil(t, row)
	for _, line := range b.lines(ctx, t, "session_ended") {
		if line.Target == row.UserID {
			by = line.Actor
		}
	}
	return row.EndedWhy, by
}

// lines are the lines of one type in the project's audit list, or all of them for an empty one.
func (b *ageBench) lines(ctx context.Context, t *testing.T, eventType string) []identity.AuditEvent {
	t.Helper()
	lines, err := b.events.lines.Page(ctx, store.ProjectAuditFilter{Type: eventType, Limit: 100})
	require.NoError(t, err)
	return lines
}

// consent keeps a consent a new guardian gave for a child, taken back at a moment, 0 for one in force. It returns the
// guardian, who is the child's until then.
func (b *ageBench) consent(ctx context.Context, t *testing.T, childID string, revokedAtMs int64) string {
	t.Helper()
	guardian, at := b.person(ctx, t, ageHuman{born: ageBorn(40, 0)}), b.clock.Load()-2*ageMinute
	c := store.ParentalConsent{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, ChildUserID: childID, ConsentingUserID: guardian,
		PolicyVersion: "2027-01", Factors: FactorPasskey, SteppedUp: true, GrantedAtMs: at, RevokedAtMs: revokedAtMs,
	}
	if revokedAtMs != 0 {
		c.RevokedByUserID = guardian
	}
	require.NoError(t, b.Consents.Insert(ctx, c))
	if revokedAtMs == 0 {
		_, err := b.Guardians.Add(ctx, guardian, childID, at)
		require.NoError(t, err)
	}
	return guardian
}

// closed deletes an account, and with it its ties.
func (b *ageBench) closed(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	gone, err := b.users.Delete(ctx, userID, "")
	require.NoError(t, err)
	require.True(t, gone)
}

// asked has somebody without a date of birth stopped at their sign-in, and returns the ticket they get.
func (b *ageBench) asked(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	u := b.account(ctx, t, userID)
	return ageTicket(t, b.Enter(ctx, &u, ageSignIn(userID)))
}

// regate runs Regate in a transaction, as whoever changes a market does.
func (b *ageBench) regate(ctx context.Context, userID string) error {
	return b.DB.InTx(ctx, func(ctx context.Context) error { return b.Regate(ctx, userID) })
}

// keep gives an account a date of birth in a transaction, as the ticket of a sign-in that stopped just now does.
func (b *ageBench) keep(ctx context.Context, t *testing.T, userID string, dateOfBirthMs *int64) (identity.User, error) {
	t.Helper()
	carried := interrupted{Proved: ageProofs(), ChangedAt: b.account(ctx, t, userID).UpdatedAt.UnixMilli()}
	var u identity.User
	err := b.DB.InTx(ctx, func(ctx context.Context) (err error) {
		u, err = b.keepDateOfBirth(ctx, b.settings.rules, userID, carried, *dateOfBirthMs)
		return err
	})
	return u, err
}

// ageProofs are what somebody proved with a code to their address and with a passkey, some minutes before they are
// asked for a date of birth.
func ageProofs() []identity.SessionProof {
	at := ageNoon.UnixMilli()
	return []identity.SessionProof{
		{AttemptID: "attempt-1", IdentifierID: "identifier-1", Way: identity.WayEmailCode, ProvedAtMs: at - 5*ageMinute},
		{AttemptID: "attempt-2", CredentialID: "credential-1", Way: identity.WayPasskey, TwoSteps: true, ProvedAtMs: at - 4*ageMinute},
	}
}

// ageSignIn is the session a sign-in with ageProofs would open.
func ageSignIn(userID string) identity.NewSession {
	return identity.NewSession{UserID: userID, Proved: ageProofs(), TenantID: "acme", NewAccount: true}
}

// ageBorn is the date of birth of somebody who turned an age some days before the tests begin.
func ageBorn(years, days int) *int64 {
	return new(time.Date(ageNoon.Year()-years, ageNoon.Month(), ageNoon.Day()-days, 0, 0, 0, 0, time.UTC).UnixMilli())
}

// ageOn is a date of birth, at the beginning of the day in UTC.
func ageOn(year int, month time.Month, day int) *int64 {
	return new(time.Date(year, month, day, 0, 0, 0, 0, time.UTC).UnixMilli())
}

// ageTicket is the ticket in the refusal that asks for a date of birth.
func ageTicket(t *testing.T, err error) string {
	t.Helper()
	ageRefused(t, err, connect.CodeFailedPrecondition, refusal.DOBRequired)
	var why *identity.Refusal
	require.ErrorAs(t, err, &why)
	detail, ok := why.Detail.(*identitypb.DOBRequiredDetails)
	require.True(t, ok)
	return detail.GetCompletionToken()
}

// ageRefused checks that a call was refused, with a code and a reason.
func ageRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var why *identity.Refusal
	require.ErrorAs(t, err, &why)
	require.Equal(t, reason, why.Reason)
	require.Equal(t, code, why.Code)
}

// ageFault checks that a call failed through a fault of ours, and that nobody is told so as a refusal.
func ageFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var why *identity.Refusal
	require.NotErrorAs(t, err, &why)
}

// ageAtOnce runs these at the same moment and waits for all of them.
func ageAtOnce(all ...func()) {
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
