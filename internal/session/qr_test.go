package session

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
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
)

const (
	// qrStart is the moment the tests of this file begin at.
	qrStart = int64(1_800_000_000_000)
	// qrRecent is how many seconds a proof is recent for, and qrWaits how many a request waits.
	qrRecent = int64(900)
	qrWaits  = int64(75)
)

// qrBench is the service over a real database. The clock, the other areas and the outside are fakes.
type qrBench struct {
	*Service
	db     *store.DB
	clock  *atomic.Int64
	events *qrEvents
	people *qrPeople
	signer *qrSigner
	logs   *observer.ObservedLogs
}

// newQRBench returns the service and the context of the new device, on which nobody is signed in.
func newQRBench(t *testing.T, change ...func(*Deps)) (*qrBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	return qrBenchOn(db, change...), qrProject(ctx)
}

func qrBenchOn(db *store.DB, change ...func(*Deps)) *qrBench {
	core, logs := observer.New(zapcore.DebugLevel)
	signer := &qrSigner{}
	b := &qrBench{
		db: db, clock: &atomic.Int64{}, events: &qrEvents{}, signer: signer, logs: logs,
		people: &qrPeople{users: store.NewUsers(db), signer: signer},
	}
	b.clock.Store(qrStart)
	d := Deps{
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
		Events:     b.events,
		Apps:       qrApps{},
		People:     b.people,
		Access:     &enteringAccess{},
		PublicMail: qrPublicMail{},
		Signer:     signer,
		Cache:      qrCache{},
		Settings:   func(context.Context) (Settings, error) { return qrSettings(), nil },
		Log:        zap.New(core),
	}
	for _, c := range change {
		c(&d)
	}
	b.Service = New(d)
	b.now = b.clock.Load
	return b
}

func qrSettings() Settings {
	return Settings{
		OwnTokenSeconds: 900, RenewSeconds: 30 * 24 * 3600, QRSeconds: qrWaits,
		Issuer: "https://auth.example.com", Audience: "app", AppBase: "https://app.example.com",
	}
}

// qrProject gives the project of ctx the ways these tests sign in with, and the call the new device as its caller.
func qrProject(ctx context.Context) context.Context {
	ctx = identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: identity.ProjectWays{
		Allowed: []string{identity.WayEmailCode, identity.WayPassword},
		Times:   identity.Times{RecentSeconds: qrRecent, TenantTokenSeconds: 300, RecoveryHoldDays: 7},
	}})
	return identity.WithCaller(ctx, identity.Caller{Network: "198.51.100.4", UserAgent: "new device"})
}

// qrEvents keeps the lines of transactions that were kept.
type qrEvents struct {
	identity.Events
	mu    sync.Mutex
	lines []identity.AuditEvent
}

func (e *qrEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.lines = append(e.lines, lines...)
	})
	return nil
}

func (e *qrEvents) Write(context.Context, ...identity.Event) error { return nil }

func (e *qrEvents) of(eventType string) []identity.AuditEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(e.lines), func(l identity.AuditEvent) bool { return l.EventType != eventType })
}

// qrPeople knows every account by its id alone, and writes when it was used as the service does: that takes the lock on
// the account's row that a sign-in has to take in the right order. With unreadable no account can be read once a token
// was signed.
type qrPeople struct {
	People
	users      *store.Users
	signer     *qrSigner
	unreadable atomic.Bool
}

func (p *qrPeople) User(_ context.Context, userID string) (*identity.User, error) {
	if p.unreadable.Load() && p.signer.signed.Load() > 0 {
		return nil, errors.New("no account can be read")
	}
	return &identity.User{ID: userID, Name: "Alice"}, nil
}

func (p *qrPeople) Seen(ctx context.Context, userID string, signIn bool, atMs int64) error {
	return p.users.Seen(ctx, userID, signIn, atMs)
}

// qrSigner signs nothing: a token of it only names its session. It fails as often as failures says.
type qrSigner struct {
	signed   atomic.Int64
	failures atomic.Int64
}

func (s *qrSigner) SignAccessToken(_ context.Context, claims jwt.Claims, _ time.Duration) (string, error) {
	if s.failures.Add(-1) >= 0 {
		return "", errors.New("the key cannot be reached")
	}
	s.signed.Add(1)
	return "access token of " + claims.SID, nil
}

type qrApps struct{ identity.Apps }

func (qrApps) End(context.Context, identity.Which, string) (int, error) { return 0, nil }

type qrPublicMail struct{}

func (qrPublicMail) IsPublicEmailDomain(string) bool { return false }

type qrCache struct{}

func (qrCache) Invalidate(string) {}

type qrGate func(n identity.NewSession) error

func (g qrGate) Enter(_ context.Context, _ *identity.User, n identity.NewSession) error { return g(n) }

func (b *qrBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// account adds somebody with one address of their own, which they sign in with, and returns both ids.
func (b *qrBench) account(ctx context.Context, t *testing.T, name string) (userID, identifierID string) {
	t.Helper()
	userID = identity.NewID()
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $4)`, userID, identity.ProjectOf(ctx).ID, name, qrStart-1)
	return userID, b.address(ctx, t, userID, name+"@example.com", identity.ForSignIn)
}

// address adds a proved address to an account and returns its id.
func (b *qrBench) address(ctx context.Context, t *testing.T, userID, address, use string) string {
	t.Helper()
	id := identity.NewID()
	_, domain, _ := strings.Cut(address, "@")
	b.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, added_at_ms, proved_at_ms, hold_started_at_ms)
		VALUES ($1, $2, $3, 'email', $4, $4, $5, $6, 'active', $7, $7, CASE WHEN $6 = 'recovery' THEN $7::bigint ELSE 0 END)`,
		id, identity.ProjectOf(ctx).ID, userID, address, domain, use, qrStart-1)
	return id
}

// company adds a company with a verified domain and gives an account a place in it by an address there. It returns the
// ids of the company and of the address.
func (b *qrBench) company(ctx context.Context, t *testing.T, userID, name, address string) (tenantID, identifierID string) {
	t.Helper()
	project, tenantID := identity.ProjectOf(ctx).ID, identity.NewID()
	_, domain, _ := strings.Cut(address, "@")
	identifierID = b.address(ctx, t, userID, address, identity.ForSignIn)
	verified := qrStart - time.Hour.Milliseconds()
	b.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'claimed', $5, $5)`, tenantID, project, name, domain, verified)
	b.exec(ctx, t, `INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', $5, $5, $5)`, identity.NewID(), project, tenantID, domain, verified)
	b.exec(ctx, t, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, $4, $5, 'domain', 'member', 'active', $6, $6)`, identity.NewID(), project, tenantID, userID, identifierID, qrStart-1)
	return tenantID, identifierID
}

// session signs an account in with a code to each of its addresses named, a moment ago, and returns the context of the
// calls of that session.
func (b *qrBench) session(ctx context.Context, t *testing.T, userID string, identifierIDs ...string) context.Context {
	t.Helper()
	project, sid := identity.ProjectOf(ctx).ID, identity.NewID()
	require.NoError(t, b.d.Sessions.Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: project, SID: sid, UserID: userID, CreatedAtMs: qrStart - 1,
	}))
	var proofs []identity.SessionProof
	for _, id := range identifierIDs {
		proofs = append(proofs, identity.SessionProof{
			ProjectID: project, SID: sid, AttemptID: "attempt-" + id, IdentifierID: id, Way: identity.WayEmailCode, ProvedAtMs: qrStart - 1,
		})
	}
	require.NoError(t, b.d.Proofs.Insert(ctx, proofs))
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: sid, Network: "192.0.2.7", UserAgent: "phone",
		Claims: identity.Claims{Kind: identity.ClaimPerson, Opens: identity.OpensAccount},
	})
}

// person adds somebody and signs them in with their own address.
func (b *qrBench) person(ctx context.Context, t *testing.T, name string) context.Context {
	t.Helper()
	userID, identifierID := b.account(ctx, t, name)
	return b.session(ctx, t, userID, identifierID)
}

func (b *qrBench) start(ctx context.Context, t *testing.T) QRStarted {
	t.Helper()
	started, err := b.StartQR(ctx, "Tablet", "tablet/1")
	require.NoError(t, err)
	return started
}

// approved starts a request on the new device and has the session of approver approve it.
func (b *qrBench) approved(ctx context.Context, t *testing.T, approver context.Context) QRStarted { //nolint:revive // Two people take part, each with a context of their own.
	t.Helper()
	started := b.start(ctx, t)
	status, err := b.DecideQR(approver, started.SessionID, true, started.Number)
	require.NoError(t, err)
	require.Equal(t, qrApproved, status)
	return started
}

func (b *qrBench) row(ctx context.Context, t *testing.T, sessionID string) store.QRLoginRow {
	t.Helper()
	row, err := b.d.Handoffs.Get(ctx, sessionID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// sessionsOf counts the live sessions of an account.
func (b *qrBench) sessionsOf(ctx context.Context, t *testing.T, userID string) int {
	t.Helper()
	rows, err := storetest.LiveSessions(ctx, b.db, userID)
	require.NoError(t, err)
	return len(rows)
}

// lastSignIn is when an account last signed in, or 0.
func (b *qrBench) lastSignIn(ctx context.Context, t *testing.T, userID string) int64 {
	t.Helper()
	var atMs int64
	err := b.db.QueryRow(ctx, `SELECT last_login_at_ms FROM users WHERE id = $1`, userID).Scan(&atMs)
	require.NoError(t, err)
	return atMs
}

// qrAtOnce runs these at the same moment and waits for all of them.
func qrAtOnce(all ...func()) {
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

// qrOtherNumber is two digits that are not number.
func qrOtherNumber(number string) string {
	if number == "42" {
		return "43"
	}
	return "42"
}

func TestStartQR(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)

	started, err := b.StartQR(ctx, strings.Repeat("é", userAgentMost), "tablet/1")
	require.NoError(t, err)
	assert.Equal(t, "https://app.example.com/qr-login/"+started.SessionID, started.URL,
		"and nothing in it of the secret or the number")
	assert.Equal(t, qrWaits, started.ExpiresIn)
	assert.GreaterOrEqual(t, len(started.PollSecret), 43, "32 bytes")

	row := b.row(ctx, t, started.SessionID)
	assert.Equal(t, digestOf(started.PollSecret), row.PollSecretHash)
	assert.NotContains(t, []string{row.ID, row.SessionID, row.NewDeviceInfo, row.NewDeviceUserAgent}, started.PollSecret)
	assert.Equal(t, store.QRLoginRow{
		ID: row.ID, ProjectID: identity.ProjectOf(ctx).ID, SessionID: started.SessionID, Status: qrPending,
		NewDeviceInfo: strings.Repeat("é", userAgentMost/2), NewDeviceIP: "198.51.100.4", NewDeviceUserAgent: "tablet/1",
		PollSecretHash: digestOf(started.PollSecret), Number: started.Number,
		ExpiresAtMs: qrStart + qrWaits*1000, CreatedAtMs: qrStart, UpdatedAtMs: qrStart,
	}, row)

	again := b.start(ctx, t)
	assert.NotEqual(t, started.SessionID, again.SessionID)
	assert.NotEqual(t, started.PollSecret, again.PollSecret)
}

func TestStartQRWithoutAPage(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t, func(d *Deps) {
		d.Settings = func(context.Context) (Settings, error) {
			set := qrSettings()
			set.AppBase = ""
			return set, nil
		}
	})
	_, err := b.StartQR(ctx, "Tablet", "tablet/1")
	assert.Equal(t, refusal.QRLoginNotSetUp, reasonOf(err))
	dropped, err := b.d.Handoffs.DropOld(ctx, qrStart*2, 10)
	require.NoError(t, err)
	assert.Zero(t, dropped, "nothing was written")
}

func TestStartQRWithoutSettings(t *testing.T) {
	t.Parallel()
	unread := errors.New("no settings")
	b, ctx := newQRBench(t, func(d *Deps) {
		d.Settings = func(context.Context) (Settings, error) { return Settings{}, unread }
	})
	_, err := b.StartQR(ctx, "Tablet", "tablet/1")
	require.ErrorIs(t, err, unread)
	assert.Empty(t, reasonOf(err), "a fault is no refusal")
}

func TestShowQR(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	started := b.start(ctx, t)

	shown, err := b.ShowQR(alice, started.SessionID)
	require.NoError(t, err)
	assert.Equal(t, QRShown{
		Status: qrPending, DeviceInfo: "Tablet", DeviceIP: "198.51.100.4", ExpiresAtMs: qrStart + qrWaits*1000,
	}, shown, "and there is nothing in it of the number")

	approved := b.approved(ctx, t, alice)
	shown, err = b.ShowQR(alice, approved.SessionID)
	require.NoError(t, err)
	assert.Equal(t, qrApproved, shown.Status)

	b.clock.Add(qrWaits * 1000)
	shown, err = b.ShowQR(alice, started.SessionID)
	require.NoError(t, err)
	assert.Equal(t, qrExpired, shown.Status)
	row := b.row(ctx, t, started.SessionID)
	assert.Equal(t, qrExpired, row.Status, "it is kept as that")
	assert.Equal(t, qrStart+qrWaits*1000, row.UpdatedAtMs)

	// An approved one is over only once the time to collect it is.
	b.clock.Add(qrCollectMs - 1)
	shown, err = b.ShowQR(alice, approved.SessionID)
	require.NoError(t, err)
	assert.Equal(t, qrApproved, shown.Status)
	b.clock.Add(1)
	shown, err = b.ShowQR(alice, approved.SessionID)
	require.NoError(t, err)
	assert.Equal(t, qrExpired, shown.Status)
	assert.Equal(t, qrExpired, b.row(ctx, t, approved.SessionID).Status)
}

func TestShowQRRefuses(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	elsewhere := qrProject(storetest.Project(t, b.db))
	for name, c := range map[string]struct {
		sessionID string
		reason    refusal.Reason
	}{
		"none named":           {"", refusal.QRLoginNotNamed},
		"unknown":              {identity.NewID(), refusal.QRLoginUnknown},
		"of another project's": {b.start(elsewhere, t).SessionID, refusal.QRLoginUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := b.ShowQR(alice, c.sessionID)
			assert.Equal(t, c.reason, reasonOf(err))
		})
	}
}

func TestDecideQR(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	caller := identity.CallerOf(alice)

	started := b.approved(ctx, t, alice)
	row := b.row(ctx, t, started.SessionID)
	assert.Equal(t, qrApproved, row.Status)
	assert.Equal(t, caller.UserID, row.UserID)
	assert.Equal(t, caller.SID, row.ApprovedBySID)
	assert.Equal(t, "phone", row.ApprovedDeviceInfo)
	assert.Equal(t, []identity.AuditEvent{{EventType: auditQRApproved, Target: caller.UserID, Success: true}}, b.events.of(auditQRApproved))
	assert.Equal(t, 1, b.sessionsOf(ctx, t, caller.UserID), "an approval alone opens nothing")

	turned := b.start(ctx, t)
	status, err := b.DecideQR(alice, turned.SessionID, false, "")
	require.NoError(t, err)
	assert.Equal(t, qrRejected, status)
	assert.Equal(t, qrRejected, b.row(ctx, t, turned.SessionID).Status)
	assert.Equal(t, []identity.AuditEvent{{EventType: auditQRRejected, Target: caller.UserID, Success: true}}, b.events.of(auditQRRejected))
}

func TestDecideQRTakesOneTry(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	for name, typed := range map[string]func(number string) string{
		"a wrong number": qrOtherNumber,
		"no number":      func(string) string { return "" },
		"one digit":      func(number string) string { return number[:1] },
		"with a space":   func(number string) string { return number + " " },
	} {
		t.Run(name, func(t *testing.T) {
			started := b.start(ctx, t)
			before := len(b.events.of(auditQRRejected))
			_, err := b.DecideQR(alice, started.SessionID, true, typed(started.Number))
			assert.Equal(t, refusal.QRLoginNumberWrong, reasonOf(err))
			assert.NotContains(t, err.Error(), started.Number)
			assert.Equal(t, qrRejected, b.row(ctx, t, started.SessionID).Status, "it stands though the call was refused")

			_, err = b.DecideQR(alice, started.SessionID, true, started.Number)
			assert.Equal(t, refusal.QRLoginNotPending, reasonOf(err), "the right one comes too late")

			lines := b.events.of(auditQRRejected)
			require.Len(t, lines, before+1)
			assert.False(t, lines[before].Success)
			assert.JSONEq(t, `{"reason":"wrong_number"}`, string(lines[before].Details))
		})
	}
	assert.Empty(t, b.events.of(auditQRApproved))
}

// A request the release before wrote has no number, and nobody can have read one.
func TestDecideQRWithoutANumberToType(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	started := b.start(ctx, t)
	b.exec(ctx, t, `UPDATE qr_login_sessions SET number = '' WHERE session_id = $1`, started.SessionID)
	_, err := b.DecideQR(alice, started.SessionID, true, "")
	assert.Equal(t, refusal.QRLoginNumberWrong, reasonOf(err))
}

func TestDecideQRRefuses(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	for name, c := range map[string]struct {
		before func(t *testing.T, started QRStarted)
		reason refusal.Reason
		status string
	}{
		"run out": {func(*testing.T, QRStarted) { b.clock.Add(qrWaits * 1000) }, refusal.QRLoginExpired, qrExpired},
		"approved already": {func(t *testing.T, started QRStarted) {
			t.Helper()
			_, err := b.DecideQR(alice, started.SessionID, true, started.Number)
			require.NoError(t, err)
		}, refusal.QRLoginNotPending, qrApproved},
		"turned away already": {func(t *testing.T, started QRStarted) {
			t.Helper()
			_, err := b.DecideQR(alice, started.SessionID, false, "")
			require.NoError(t, err)
		}, refusal.QRLoginNotPending, qrRejected},
		"expired already": {func(t *testing.T, started QRStarted) {
			t.Helper()
			require.NoError(t, b.d.Handoffs.Expire(ctx, started.SessionID, qrStart, qrStart*2))
		}, refusal.QRLoginExpired, qrExpired},
	} {
		t.Run(name, func(t *testing.T) {
			started := b.start(ctx, t)
			c.before(t, started)
			for _, approve := range []bool{true, false} {
				status, err := b.DecideQR(alice, started.SessionID, approve, started.Number)
				assert.Equal(t, c.reason, reasonOf(err))
				assert.Empty(t, status)
			}
			assert.Equal(t, c.status, b.row(ctx, t, started.SessionID).Status)
		})
	}
	_, err := b.DecideQR(alice, identity.NewID(), true, "42")
	assert.Equal(t, refusal.QRLoginUnknown, reasonOf(err))
	_, err = b.DecideQR(alice, "", true, "42")
	assert.Equal(t, refusal.QRLoginNotNamed, reasonOf(err))
}

func TestDecideQRAsksWhoApproves(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	for name, c := range map[string]struct {
		change string
		reason refusal.Reason
	}{
		"switched off a minute ago":       {`UPDATE users SET status = 'suspended' WHERE id = $1`, refusal.AccountNotActive},
		"signed out a minute ago":         {`UPDATE sessions SET revoked_at_ms = 1, ended_why = 'signed_out' WHERE user_id = $1`, refusal.SessionOver},
		"signed in by a recovery address": {`UPDATE identifiers SET use = 'recovery', hold_started_at_ms = proved_at_ms WHERE user_id = $1`, refusal.QRLoginInHold},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			caller := b.person(ctx, t, "p"+identity.NewID())
			started := b.start(ctx, t)
			b.exec(ctx, t, c.change, identity.CallerOf(caller).UserID)

			_, err := b.DecideQR(caller, started.SessionID, true, started.Number)
			assert.Equal(t, c.reason, reasonOf(err))
			assert.Equal(t, qrPending, b.row(ctx, t, started.SessionID).Status, "the number was not even looked at")

			status, err := b.DecideQR(caller, started.SessionID, false, "")
			require.NoError(t, err, "whoever sees a stranger's request may always turn it away")
			assert.Equal(t, qrRejected, status)
		})
	}
}

func TestDecideQRAsksForARecentWay(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	userID, home := b.account(ctx, t, "alice")
	other := b.address(ctx, t, userID, "alice.other@example.com", identity.ForSignIn)
	alice := b.session(ctx, t, userID, home)
	proves := func(identifierID string) {
		require.NoError(t, b.d.Proofs.Insert(ctx, []identity.SessionProof{{
			ProjectID: identity.ProjectOf(ctx).ID, SID: identity.CallerOf(alice).SID, AttemptID: identity.NewID(),
			IdentifierID: identifierID, Way: identity.WayEmailCode, ProvedAtMs: b.now(),
		}}))
	}
	b.clock.Add(qrRecent * 1000)
	started := b.start(ctx, t)

	for _, number := range []string{started.Number, qrOtherNumber(started.Number), ""} {
		_, err := b.DecideQR(alice, started.SessionID, true, number)
		var why *identity.Refusal
		require.ErrorAs(t, err, &why)
		assert.Equal(t, refusal.MoreProofNeeded, why.Reason)
		assert.Equal(t, connect.CodeFailedPrecondition, why.Code)
		assert.Equal(t, identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: home}}}, why.Missing, "the way of this session, and not %s", other)
	}
	assert.Equal(t, qrPending, b.row(ctx, t, started.SessionID).Status, "a wrong number was not even looked at")
	assert.Empty(t, b.events.of(auditQRRejected))

	proves(home)
	status, err := b.DecideQR(alice, started.SessionID, true, started.Number)
	require.NoError(t, err, "the same call, after the proof")
	assert.Equal(t, qrApproved, status)

	b.clock.Add(qrRecent*1000 + 1)
	turned := b.start(ctx, t)
	status, err = b.DecideQR(alice, turned.SessionID, false, "")
	require.NoError(t, err, "turning a device away asks for nothing")
	assert.Equal(t, qrRejected, status)
}

func TestDecideQROfTwoOneWins(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	callers := []context.Context{b.person(ctx, t, "alice"), b.person(ctx, t, "bob")}
	started := b.start(ctx, t)
	statuses, errs := make([]string, 2), make([]error, 2)
	decide := func(n int) func() {
		return func() { statuses[n], errs[n] = b.DecideQR(callers[n], started.SessionID, true, started.Number) }
	}
	qrAtOnce(decide(0), decide(1))

	won := slices.Index(statuses, qrApproved)
	require.NotEqual(t, -1, won, "%v", errs)
	require.NoError(t, errs[won])
	assert.Equal(t, refusal.QRLoginNotPending, reasonOf(errs[1-won]))
	assert.Equal(t, identity.CallerOf(callers[won]).UserID, b.row(ctx, t, started.SessionID).UserID)
	assert.Len(t, b.events.of(auditQRApproved), 1)
}

func TestPollQR(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	userID := identity.CallerOf(alice).UserID

	started := b.start(ctx, t)
	polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, QRPolled{Status: qrPending}, polled)

	_, err = b.DecideQR(alice, started.SessionID, true, started.Number)
	require.NoError(t, err)
	polled, err = b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, qrApproved, polled.Status)
	require.NotNil(t, polled.SignedIn)
	assert.Equal(t, userID, polled.SignedIn.UserID)
	assert.NotEmpty(t, polled.SignedIn.AccessToken)
	assert.NotEmpty(t, polled.SignedIn.RefreshToken)
	assert.NotEqual(t, identity.CallerOf(alice).SID, polled.SignedIn.SID)
	require.NotNil(t, polled.User)
	assert.Equal(t, userID, polled.User.ID)

	polled, err = b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, QRPolled{Status: qrConsumed}, polled, "it signs in one device once")
	assert.Equal(t, 2, b.sessionsOf(ctx, t, userID))
}

func TestPollQRWithTheCodeAlone(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	started := b.approved(ctx, t, b.person(ctx, t, "alice"))
	for name, c := range map[string]struct{ sessionID, secret string }{
		"a wrong secret":  {started.SessionID, b.start(ctx, t).PollSecret},
		"no secret":       {started.SessionID, ""},
		"the digest":      {started.SessionID, digestOf(started.PollSecret)},
		"an unknown code": {identity.NewID(), started.PollSecret},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			polled, err := b.PollQR(ctx, c.sessionID, c.secret)
			require.NoError(t, err)
			assert.Equal(t, QRPolled{Status: qrExpired}, polled)
			assert.Equal(t, qrApproved, b.row(ctx, t, started.SessionID).Status, "nothing is ended by it")
		})
	}
	_, err := b.PollQR(ctx, "", started.PollSecret)
	assert.Equal(t, refusal.QRLoginNotNamed, reasonOf(err))
}

func TestPollQROfOneThatIsOver(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")

	turned := b.start(ctx, t)
	_, err := b.DecideQR(alice, turned.SessionID, false, "")
	require.NoError(t, err)
	polled, err := b.PollQR(ctx, turned.SessionID, turned.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, QRPolled{Status: qrRejected}, polled)

	started := b.start(ctx, t)
	b.clock.Add(qrWaits*1000 - 1)
	polled, err = b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, QRPolled{Status: qrPending}, polled, "its last millisecond")
	b.clock.Add(1)
	polled, err = b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, QRPolled{Status: qrExpired}, polled)
	assert.Equal(t, qrExpired, b.row(ctx, t, started.SessionID).Status)
}

func TestPollQRJustAfterTheEnd(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	inTime, late := b.start(ctx, t), b.start(ctx, t)
	b.clock.Add(qrWaits*1000 - 1)
	for _, started := range []QRStarted{inTime, late} {
		_, err := b.DecideQR(alice, started.SessionID, true, started.Number)
		require.NoError(t, err, "a millisecond before its end")
	}

	b.clock.Add(qrCollectMs)
	polled, err := b.PollQR(ctx, inTime.SessionID, inTime.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, qrApproved, polled.Status, "the last millisecond to collect")
	assert.NotNil(t, polled.SignedIn)

	b.clock.Add(1)
	polled, err = b.PollQR(ctx, late.SessionID, late.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, QRPolled{Status: qrExpired}, polled)
	assert.Equal(t, qrExpired, b.row(ctx, t, late.SessionID).Status)
}

func TestPollQRWaitsForWhatCanBePutRight(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t, func(d *Deps) {
		d.Settings = func(context.Context) (Settings, error) {
			set := qrSettings()
			set.ProvedAddress = true
			return set, nil
		}
	})
	alice := b.person(ctx, t, "alice")
	userID := identity.CallerOf(alice).UserID
	started := b.approved(ctx, t, alice)
	b.exec(ctx, t, `UPDATE identifiers SET state = 'unproved' WHERE user_id = $1`, userID)

	for range 3 {
		_, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
		assert.Equal(t, refusal.EmailNotVerified, reasonOf(err))
	}
	assert.Equal(t, qrApproved, b.row(ctx, t, started.SessionID).Status)
	lines := b.events.of(auditNotIn)
	require.Len(t, lines, 1, "a device asks every few seconds, and one line says it")
	assert.Equal(t, userID, lines[0].Actor)
	assert.Equal(t, userID, lines[0].Target)
	assert.False(t, lines[0].Success)
	assert.JSONEq(t, `{"reason":"`+string(refusal.EmailNotVerified)+`"}`, string(lines[0].Details))

	b.exec(ctx, t, `UPDATE identifiers SET state = 'active' WHERE user_id = $1`, userID)
	polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, qrApproved, polled.Status)
	assert.NotNil(t, polled.SignedIn)
}

func TestPollQRAsksWhoMayBeInTheProject(t *testing.T) {
	t.Parallel()
	access := &enteringAccess{}
	b, ctx := newQRBench(t, func(d *Deps) { d.Access = access })
	alice := b.person(ctx, t, "alice")
	caller := identity.CallerOf(alice)
	started := b.approved(ctx, t, alice)
	access.onlyNamed = true
	b.exec(ctx, t, `UPDATE identifiers SET state = 'taken_back' WHERE user_id = $1`, caller.UserID)

	for range 2 {
		polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
		assert.Equal(t, refusal.ProjectAccessDenied, reasonOf(err))
		assert.Zero(t, polled)
	}
	assert.Zero(t, b.sessionsOf(ctx, t, caller.UserID), "the session that approved is over too")
	assert.Len(t, b.events.of(auditNotIn), 1)
	assert.Empty(t, b.events.of(auditSignedIn))

	b.exec(ctx, t, `UPDATE identifiers SET state = 'active' WHERE user_id = $1`, caller.UserID)
	polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.NoError(t, err)
	assert.Equal(t, QRPolled{Status: qrExpired}, polled, "it was approved by a session that is over")
}

func TestPollQRLosesNothingToAFault(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	userID := identity.CallerOf(alice).UserID
	started := b.approved(ctx, t, alice)

	b.people.unreadable.Store(true)
	_, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.Error(t, err, "the answer has nobody to name")
	assert.Empty(t, reasonOf(err))
	assert.Equal(t, 1, b.sessionsOf(ctx, t, userID), "no session is left that nobody has the tokens of")
	assert.Equal(t, qrApproved, b.row(ctx, t, started.SessionID).Status)
	assert.Empty(t, b.events.of(auditSignedIn))

	b.people.unreadable.Store(false)
	polled, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.NoError(t, err)
	assert.NotNil(t, polled.SignedIn)
}

func TestPollQROfAnApprovalWithoutAnAccount(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	started := b.approved(ctx, t, b.person(ctx, t, "alice"))
	b.exec(ctx, t, `UPDATE qr_login_sessions SET user_id = '' WHERE session_id = $1`, started.SessionID)
	_, err := b.PollQR(ctx, started.SessionID, started.PollSecret)
	require.Error(t, err)
	assert.Empty(t, reasonOf(err))
}

func TestPollQRTwiceAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	started := b.approved(ctx, t, alice)
	polled, errs := make([]QRPolled, 2), make([]error, 2)
	poll := func(n int) func() {
		return func() { polled[n], errs[n] = b.PollQR(ctx, started.SessionID, started.PollSecret) }
	}
	qrAtOnce(poll(0), poll(1))

	require.NoError(t, errors.Join(errs...))
	assert.ElementsMatch(t, []string{qrApproved, qrConsumed}, []string{polled[0].Status, polled[1].Status})
	assert.NotEqual(t, polled[0].SignedIn == nil, polled[1].SignedIn == nil)
	assert.Equal(t, 2, b.sessionsOf(ctx, t, identity.CallerOf(alice).UserID))
}

func TestCollect(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	started := b.approved(ctx, t, alice)
	b.clock.Add(1000)

	status, in, err := b.collect(ctx, b.row(ctx, t, started.SessionID))
	require.NoError(t, err)
	assert.Equal(t, qrApproved, status)
	require.NotNil(t, in)
	assert.Equal(t, identity.OpensAccount, in.Opens, "the own space, as the approver's session does")
	assert.Equal(t, qrConsumed, b.row(ctx, t, started.SessionID).Status)
	assert.Equal(t, qrStart+1000, b.lastSignIn(ctx, t, in.UserID))

	missing, err := b.Own(ctx, in.SID, false)
	require.NoError(t, err)
	assert.Empty(t, missing)
	missing, err = b.Own(ctx, in.SID, true)
	require.NoError(t, err)
	assert.NotEmpty(t, missing, "nothing in it is recent")
	missing, err = b.Own(ctx, identity.CallerOf(alice).SID, true)
	require.NoError(t, err)
	assert.Empty(t, missing, "and the approver's own proof still is")

	b.clock.Add(1000)
	userID := in.UserID
	status, in, err = b.collect(ctx, b.row(ctx, t, started.SessionID))
	require.NoError(t, err)
	assert.Equal(t, qrConsumed, status)
	assert.Nil(t, in)
	assert.Equal(t, qrStart+1000, b.lastSignIn(ctx, t, userID), "the second time nobody signed in")
}

func TestCollectOpensNoMoreThanTheApprovers(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	userID, _ := b.account(ctx, t, "alice")
	tenantID, work := b.company(ctx, t, userID, "Acme", "alice@acme.example")
	b.company(ctx, t, userID, "Beta", "alice@beta.example")
	started := b.approved(ctx, t, b.session(ctx, t, userID, work))

	_, in, err := b.collect(ctx, b.row(ctx, t, started.SessionID))
	require.NoError(t, err)
	require.NotNil(t, in)
	assert.Equal(t, identity.OpensTenants, in.Opens)
	assert.NotEmpty(t, in.Own)
	assert.Empty(t, in.TenantID, "it is in no company until it enters one")
	open := map[string]bool{}
	for _, p := range in.Places {
		open[p.Name] = p.Door == ""
	}
	assert.Equal(t, map[string]bool{"Acme": true}, open, "nothing is told of Beta, whose address this session never proved")
	_, err = b.Enter(identity.WithCaller(ctx, identity.Caller{UserID: userID, SID: in.SID}), in.SID, tenantID)
	require.NoError(t, err)
}

func TestCollectAfterTheApproverSignedOut(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	for name, change := range map[string]string{
		"signed out": `UPDATE sessions SET revoked_at_ms = 1, ended_why = 'signed_out' WHERE sid = $1`,
		"forgotten":  `DELETE FROM sessions WHERE sid = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			approver := b.person(ctx, t, "p"+identity.NewID())
			caller := identity.CallerOf(approver)
			started := b.approved(ctx, t, approver)
			b.exec(ctx, t, change, caller.SID)

			status, in, err := b.collect(ctx, b.row(ctx, t, started.SessionID))
			require.NoError(t, err)
			assert.Equal(t, qrExpired, status)
			assert.Nil(t, in)
			assert.Equal(t, qrExpired, b.row(ctx, t, started.SessionID).Status, "it is kept as that")
			assert.Zero(t, b.sessionsOf(ctx, t, caller.UserID))
			assert.Zero(t, b.lastSignIn(ctx, t, caller.UserID), "nobody signed in")
		})
	}
}

func TestCollectRefused(t *testing.T) {
	t.Parallel()
	closed := identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotActive, "not today")
	var shut atomic.Bool
	b, ctx := newQRBench(t, func(d *Deps) {
		d.Gates = []Gate{qrGate(func(identity.NewSession) error {
			if shut.Load() {
				return closed
			}
			return nil
		})}
	})
	alice := b.person(ctx, t, "alice")
	userID := identity.CallerOf(alice).UserID
	started := b.approved(ctx, t, alice)
	row := b.row(ctx, t, started.SessionID)

	shut.Store(true)
	status, in, err := b.collect(ctx, row)
	assert.Equal(t, refusal.AccountNotActive, reasonOf(err))
	assert.Equal(t, closed.Error(), err.Error())
	assert.Empty(t, status)
	assert.Nil(t, in)
	assert.Equal(t, qrApproved, b.row(ctx, t, started.SessionID).Status, "it may still be collected")
	assert.Equal(t, 1, b.sessionsOf(ctx, t, userID))

	shut.Store(false)
	b.exec(ctx, t, `UPDATE users SET status = 'suspended' WHERE id = $1`, userID)
	_, _, err = b.collect(ctx, row)
	assert.Equal(t, refusal.AccountNotActive, reasonOf(err))
	assert.Equal(t, qrApproved, b.row(ctx, t, started.SessionID).Status)
}

func TestCollectTwiceAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newQRBench(t)
	alice := b.person(ctx, t, "alice")
	row := b.row(ctx, t, b.approved(ctx, t, alice).SessionID)
	statuses, errs := make([]string, 2), make([]error, 2)
	collect := func(n int) func() {
		return func() { statuses[n], _, errs[n] = b.collect(ctx, row) }
	}
	qrAtOnce(collect(0), collect(1))
	require.NoError(t, errors.Join(errs...))
	assert.ElementsMatch(t, []string{qrApproved, qrConsumed}, statuses)
	assert.Equal(t, 2, b.sessionsOf(ctx, t, identity.CallerOf(alice).UserID))
}

func TestCopied(t *testing.T) {
	t.Parallel()
	const day = 24 * 3600 * 1000
	newest := qrStart - qrRecent*1000 - 1
	code := identity.SessionProof{
		ProjectID: "project", SID: "approver", AttemptID: "attempt", IdentifierID: "address", Way: identity.WayEmailCode, ProvedAtMs: qrStart - 1000,
	}
	passkey := identity.SessionProof{
		ProjectID: "project", SID: "approver", AttemptID: "another", CredentialID: "key", Way: identity.WayPasskey,
		Source: "source", TwoSteps: true, ProvedAtMs: qrStart - day,
	}
	atTheLimit := code
	atTheLimit.ProvedAtMs = newest + 1

	want := func(p identity.SessionProof, provedAtMs int64) identity.SessionProof {
		p.SID, p.ProvedAtMs = "", provedAtMs
		return p
	}
	for name, c := range map[string]struct{ proofs, want []identity.SessionProof }{
		"a second ago":               {[]identity.SessionProof{code}, []identity.SessionProof{want(code, newest)}},
		"just recent":                {[]identity.SessionProof{atTheLimit}, []identity.SessionProof{want(code, newest)}},
		"yesterday's keeps its time": {[]identity.SessionProof{passkey}, []identity.SessionProof{want(passkey, qrStart-day)}},
		"two steps stay two":         {[]identity.SessionProof{passkey, code}, []identity.SessionProof{want(passkey, qrStart-day), want(code, newest)}},
		"none":                       {nil, []identity.SessionProof{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := slices.Clone(c.proofs)
			assert.Equal(t, c.want, copied(c.proofs, qrStart, qrRecent))
			assert.Equal(t, before, c.proofs, "the approver's are left as they were")
		})
	}
}

func TestQRState(t *testing.T) {
	t.Parallel()
	const end = qrStart
	for name, c := range map[string]struct {
		status string
		nowMs  int64
		want   string
	}{
		"waiting":                           {qrPending, end - 1000, qrPending},
		"waiting at its last millisecond":   {qrPending, end - 1, qrPending},
		"waiting at its end":                {qrPending, end, qrExpired},
		"approved":                          {qrApproved, end - 1, qrApproved},
		"approved, at its end":              {qrApproved, end, qrApproved},
		"approved, the last to collect":     {qrApproved, end + qrCollectMs - 1, qrApproved},
		"approved, and past that":           {qrApproved, end + qrCollectMs, qrExpired},
		"turned away":                       {qrRejected, end - 1, qrRejected},
		"turned away, long ago":             {qrRejected, end + qrCollectMs, qrRejected},
		"collected":                         {qrConsumed, end - 1, qrConsumed},
		"collected, long ago":               {qrConsumed, end + qrCollectMs, qrConsumed},
		"expired, though the time is there": {qrExpired, end - 1, qrExpired},
		"expired":                           {qrExpired, end + qrCollectMs, qrExpired},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, qrState(store.QRLoginRow{Status: c.status, ExpiresAtMs: end}, c.nowMs))
		})
	}
}

func TestNewNumber(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	// So many draws miss one of the ninety less often than once in 10^46 runs.
	for range 10_000 {
		number, err := newNumber()
		require.NoError(t, err)
		require.Regexp(t, `^[1-9][0-9]$`, number)
		seen[number] = true
	}
	assert.Len(t, seen, 90)
}

func TestNewPollSecret(t *testing.T) {
	t.Parallel()
	one, another := newPollSecret(), newPollSecret()
	assert.NotEqual(t, one, another)
	assert.Regexp(t, `^[A-Za-z0-9_-]{43}$`, one)
}

func TestSameSecret(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		secret, digest string
		want           bool
	}{
		"right":               {"secret", digestOf("secret"), true},
		"wrong":               {"Secret", digestOf("secret"), false},
		"the digest itself":   {digestOf("secret"), digestOf("secret"), false},
		"empty":               {"", digestOf("secret"), false},
		"empty, kept as such": {"", digestOf(""), false},
		"an empty digest":     {"secret", "", false},
		"neither":             {"", "", false},
		"half of the digest":  {"secret", digestOf("secret")[:32], false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, sameSecret(c.secret, c.digest))
		})
	}
}

func TestSameNumber(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		typed, shown string
		want         bool
	}{
		"the same":       {"42", "42", true},
		"another":        {"43", "42", false},
		"none typed":     {"", "42", false},
		"none shown":     {"42", "", false},
		"neither":        {"", "", false},
		"one digit":      {"4", "42", false},
		"more than that": {"420", "42", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, sameNumber(c.typed, c.shown))
		})
	}
}

func TestQRBecause(t *testing.T) {
	t.Parallel()
	for _, why := range []string{qrWrongNumber, `a "quoted" word`} {
		var details struct {
			Reason string `json:"reason"`
		}
		require.NoError(t, json.Unmarshal(qrBecause(why), &details))
		assert.Equal(t, why, details.Reason)
	}
}
