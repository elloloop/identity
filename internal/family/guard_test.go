package family

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	// guardNow is the time these tests take it to be, 2 January 2026, and guardDay one day.
	guardNow = int64(1_767_312_000_000)
	guardDay = int64(24 * 60 * 60 * 1000)

	// guardPassword is every guardian's password, and guardGuesses how many wrong ones lock an account.
	guardPassword = "correct horse battery"
	guardGuesses  = 10

	// guardSigned is what a passkey answers a challenge with.
	guardSigned = `{"signed":true}`

	// guardUnknown is the age of somebody whose date of birth is not known.
	guardUnknown = -1
)

// errGuard is what goes wrong where a test makes something fail.
var errGuard = errors.New("it is out of order")

// guardRight is a step-up with the right password.
var guardRight = StepUp{Password: guardPassword}

// guardAges tells children, teenagers and adults apart at 13 and at 18, everywhere alike.
var guardAges = AgeRules{Bands: true, Otherwise: Thresholds{ChildMaxAge: 12, AdultAge: 18}}

// guardBorn is the date of birth of somebody who has their birthday today.
func guardBorn(years int) *int64 {
	if years == guardUnknown {
		return nil
	}
	return new(time.UnixMilli(guardNow).UTC().AddDate(-years, 0, 0).UnixMilli())
}

// guardSettings is what the project says of ages.
type guardSettings struct {
	rules AgeRules
	fails error
}

func (s *guardSettings) Ages(context.Context) (AgeRules, error) { return s.rules, s.fails }

// guardCredentials knows the passwords and who has a passkey. It counts wrong passwords and locks an account as the
// accounts area does: a right one is then answered like a wrong one.
type guardCredentials struct {
	Credentials
	mu        sync.Mutex
	passwords map[string]string
	passkeys  map[string]bool
	wrong     map[string]int
	checked   int
	fails     error
}

func (c *guardCredentials) CheckPassword(ctx context.Context, userID, password string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fails != nil {
		return false, c.fails
	}
	if store.Inside(ctx) {
		return false, errors.New("a password was checked in a transaction")
	}
	right, has := c.passwords[userID]
	if !has {
		return false, nil
	}
	c.checked++
	if c.wrong[userID] < guardGuesses && password == right {
		c.wrong[userID] = 0
		return true, nil
	}
	c.wrong[userID]++
	return true, identity.Refuse(connect.CodePermissionDenied, refusal.PasswordWrong, "The password is not right.")
}

func (c *guardCredentials) HasPasskey(_ context.Context, userID string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.passkeys[userID], c.fails
}

// guardApprovals makes challenges for passkeys. Each is for one person, one action and one child, and serves once.
type guardApprovals struct {
	mu    sync.Mutex
	open  map[string]string
	made  int
	fails error
}

// ask makes a challenge, and returns what the passkey of userID answers.
func (a *guardApprovals) ask(userID string, act action, childID string) StepUp {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.made++
	id := "challenge-" + strconv.Itoa(a.made)
	a.open[id] = userID + " " + act.stepUp + " " + childID
	return StepUp{Passkey: &PasskeyAnswer{ChallengeID: id, CredentialJSON: guardSigned}}
}

func (a *guardApprovals) Approve(ctx context.Context, challengeID, credentialJSON, action, resourceID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fails != nil {
		return a.fails
	}
	made := a.open[challengeID]
	delete(a.open, challengeID)
	if made != identity.CallerOf(ctx).UserID+" "+action+" "+resourceID || credentialJSON != guardSigned {
		return identity.Refuse(connect.CodeUnauthenticated, refusal.ReauthenticationFailed, "The passkey did not verify.")
	}
	return nil
}

// guardEvents writes the audit list to its table, in the transaction there is, with who the caller is.
type guardEvents struct {
	identity.Events
	lines *store.AuditEvents
	fails error
	news  guardNews
}

func (e *guardEvents) Write(ctx context.Context, list ...identity.Event) error {
	return e.news.write(ctx, list)
}

// guardNews is what the project's listeners were told of accounts: the type of each event and the account.
type guardNews struct {
	mu    sync.Mutex
	fails error
	told  []string
}

// write keeps news once the transaction of the change is there to stay.
func (n *guardNews) write(ctx context.Context, list []identity.Event) error {
	if n.fails != nil {
		return n.fails
	}
	if !store.Inside(ctx) {
		return errors.New("news of a change is written outside of its transaction")
	}
	store.After(ctx, func(context.Context) {
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, e := range list {
			n.told = append(n.told, e.Type+" "+e.UserID)
		}
	})
	return nil
}

// took returns what was told since the last time.
func (n *guardNews) took() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	told := n.told
	n.told = nil
	return told
}

func (e *guardEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.fails != nil {
		return e.fails
	}
	for i := range lines {
		lines[i].ID, lines[i].ProjectID = identity.NewID(), identity.ProjectOf(ctx).ID
		lines[i].Actor, lines[i].OccurredAtMs = identity.CallerOf(ctx).By(), guardNow
		if len(lines[i].Details) == 0 {
			lines[i].Details = json.RawMessage(`{}`)
		}
	}
	if err := e.lines.Insert(ctx, lines); err != nil {
		return err
	}
	return guardPause(ctx)
}

// guardHeld is the key a context carries under what a test does while a transaction has written and is not over.
type guardHeld struct{}

func guardPause(ctx context.Context) error {
	held, ok := ctx.Value(guardHeld{}).(func(context.Context) error)
	if !ok || !store.Inside(ctx) {
		return nil
	}
	return held(ctx)
}

// guardEnd is what the sessions area was told of the end of somebody's sessions.
type guardEnd struct {
	UserID, Why, By string
	Sessions        int
}

// guardEnding ends sessions in their table, and keeps what it was told once the transaction is there to stay.
type guardEnding struct {
	identity.Ending
	sessions *store.Sessions
	mu       sync.Mutex
	told     []guardEnd
	fails    error
}

func (e *guardEnding) Sessions(ctx context.Context, projectID, userID string, end identity.End) (int, error) {
	if e.fails != nil {
		return 0, e.fails
	}
	if !store.Inside(ctx) || projectID != identity.ProjectOf(ctx).ID || !slices.Contains(identity.EndReasons, end.Why) {
		return 0, fmt.Errorf("sessions cannot end like this: %+v", end)
	}
	ended, err := e.sessions.EndOf(ctx, userID, end.Why, guardNow)
	if err != nil {
		return 0, err
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.told = append(e.told, guardEnd{UserID: userID, Why: end.Why, By: end.By, Sessions: len(ended)})
	})
	return len(ended), nil
}

// Unproved ends nothing, as no session here says what opened it.
func (e *guardEnding) Unproved(ctx context.Context, projectID string, ids []string, end identity.End) (int, error) {
	if !store.Inside(ctx) || projectID != identity.ProjectOf(ctx).ID || !slices.Contains(identity.EndReasons, end.Why) {
		return 0, fmt.Errorf("proofs cannot go like this: %v, %+v", ids, end)
	}
	return 0, e.fails
}

// guardBench is the Service over a project of its own. Accounts, ties, consents, sessions and the audit list are rows
// there. Passwords, passkeys, and what the project says of ages are the test's.
//
// The id of an account begins with the project's, so that no two tests have the same.
type guardBench struct {
	*Service
	t        *testing.T
	ctx      context.Context
	project  string
	users    *store.Users
	sessions *store.Sessions
	lines    *store.AuditEvents
	settings *guardSettings
	keys     *guardCredentials
	answers  *guardApprovals
	audits   *guardEvents
	ends     *guardEnding
	mails    *secondTeller
	logs     *observer.ObservedLogs
	clock    atomic.Int64
	phones   int
	seen     map[string]bool
}

// guardConns is for a test in which one transaction waits for another: it takes no connection from the other tests.
func guardConns(c *pgxpool.Config) { c.MaxConns = 6 }

// guardPools is taken by every test that has a pool of its own, for as long as it runs.
var guardPools = make(chan struct{}, 4)

// guardDB is storetest.New. A test that changes the connections has a pool of its own, and waits here while enough
// others have one: a server gives a role only so many connections, and the tests of other packages want some too.
func guardDB(t *testing.T, change ...func(*pgxpool.Config)) (*store.DB, context.Context) {
	t.Helper()
	if len(change) > 0 {
		guardPools <- struct{}{}
		t.Cleanup(func() { <-guardPools })
		change = append([]func(*pgxpool.Config){guardConns}, change...)
	}
	return storetest.New(t, change...)
}

func newGuardBench(t *testing.T, change ...func(*pgxpool.Config)) *guardBench {
	t.Helper()
	db, ctx := guardDB(t, change...)
	core, logs := observer.New(zapcore.DebugLevel)
	b := &guardBench{
		t: t, ctx: ctx, project: identity.ProjectOf(ctx).ID, logs: logs, seen: map[string]bool{},
		users: store.NewUsers(db), sessions: store.NewSessions(db), lines: store.NewAuditEvents(db),
		settings: &guardSettings{rules: guardAges},
		keys:     &guardCredentials{passwords: map[string]string{}, passkeys: map[string]bool{}, wrong: map[string]int{}},
		answers:  &guardApprovals{open: map[string]string{}},
	}
	b.audits, b.ends, b.mails = &guardEvents{lines: b.lines}, &guardEnding{sessions: b.sessions}, &secondTeller{}
	b.clock.Store(guardNow)
	b.Service = New(Deps{
		DB: db, Guardians: store.NewGuardians(db), Consents: store.NewParentalConsents(db), Users: b.users, Credentials: b.keys,
		Approvals: b.answers, Settings: b.settings, Ending: b.ends, Events: b.audits, Now: b.clock.Load, Log: zap.New(core),
		Invitations: store.NewGuardianInvitations(db), Challenges: store.NewPasskeyChallenges(db), Teller: b.mails,
	})
	return b
}

func (b *guardBench) id(name string) string { return b.project + "/" + name }

// as is the context of a call that somebody makes.
func (b *guardBench) as(userID string) context.Context { return b.by(b.ctx, userID) }

func (b *guardBench) by(ctx context.Context, userID string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, ProjectID: b.project, Network: "192.0.2.7", UserAgent: "an app"})
}

// account adds somebody who has their birthday today.
func (b *guardBench) account(name string, years int, status string, change ...func(*identity.User)) string {
	b.t.Helper()
	made := time.UnixMilli(guardNow - guardDay).UTC()
	u := identity.User{
		ID: b.id(name), Name: name, Role: identity.RoleMember, Status: status, Kind: identity.UserKindHuman,
		DateOfBirthMs: guardBorn(years), CreatedAt: made, UpdatedAt: made,
	}
	for _, c := range change {
		c(&u)
	}
	require.NoError(b.t, b.users.Insert(b.ctx, u))
	return u.ID
}

// adult adds somebody of 40 who has a password and a number they have proved.
func (b *guardBench) adult(name string, change ...func(*identity.User)) string {
	b.t.Helper()
	id := b.account(name, 40, identity.StatusActive,
		append([]func(*identity.User){func(u *identity.User) { u.PasswordHash = "a hash" }}, change...)...)
	b.keys.passwords[id] = guardPassword
	b.name(id, identity.KindPhone, b.number())
	return id
}

// number is a phone number nobody else has.
func (b *guardBench) number() string {
	b.phones++
	return fmt.Sprintf("+155501%02d", b.phones)
}

// name gives somebody a name they have proved to have.
func (b *guardBench) name(userID, kind, value string) {
	b.t.Helper()
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: b.project, UserID: userID, Kind: kind, Value: value, Use: identity.ForSignIn,
		State: identity.IdentifierActive, AddedAtMs: guardNow, ProvedAtMs: guardNow,
	}
	if _, domain, ok := strings.Cut(value, "@"); ok {
		row.Address, row.Domain, row.IsMain = value, domain, true
	}
	added, err := store.NewIdentifiers(b.DB).Insert(b.ctx, row)
	require.NoError(b.t, err)
	require.True(b.t, added)
}

// tie makes somebody a child's guardian.
func (b *guardBench) tie(guardianID, childID string) {
	b.t.Helper()
	added, err := b.Guardians.Add(b.ctx, guardianID, childID, guardNow)
	require.NoError(b.t, err)
	require.True(b.t, added)
}

// consent keeps a consent that somebody gave for a child, whose guardian they are with it.
func (b *guardBench) consent(guardianID, childID string) store.ParentalConsent {
	b.t.Helper()
	c := consentOf(b.as(guardianID), childID, guardianID, "2026-01", "", []string{FactorVerifiedPhone}, true, guardNow-guardDay)
	require.NoError(b.t, b.Consents.Insert(b.ctx, c))
	b.tie(guardianID, childID)
	return c
}

// user returns an account as it is now, or nil.
func (b *guardBench) user(userID string) *identity.User {
	b.t.Helper()
	u, err := b.users.Get(b.ctx, userID)
	require.NoError(b.t, err)
	return u
}

// status is that of an account that is there.
func (b *guardBench) status(userID string) string {
	b.t.Helper()
	u := b.user(userID)
	require.NotNil(b.t, u)
	return u.Status
}

// turn gives an account another status.
func (b *guardBench) turn(userID, to string) {
	b.t.Helper()
	moved, err := b.users.SetStatus(b.ctx, userID, b.status(userID), to, guardNow)
	require.NoError(b.t, err)
	require.True(b.t, moved)
}

// gone deletes an account, and with it everything that hangs on it.
func (b *guardBench) gone(userID string) {
	b.t.Helper()
	deleted, err := b.users.Delete(b.ctx, userID, "")
	require.NoError(b.t, err)
	require.True(b.t, deleted)
}

// session opens a session, whatever the account is like.
func (b *guardBench) session(userID string) {
	b.t.Helper()
	require.NoError(b.t, b.opened(b.ctx, userID))
}

func (b *guardBench) opened(ctx context.Context, userID string) error {
	id := identity.NewID()
	return b.sessions.Insert(ctx, store.SessionRow{ID: id, ProjectID: b.project, SID: id, UserID: userID, CreatedAtMs: guardNow})
}

// live is how many sessions somebody has open.
func (b *guardBench) live(userID string) int {
	b.t.Helper()
	open, err := storetest.LiveSessions(b.ctx, b.DB, userID)
	require.NoError(b.t, err)
	return len(open)
}

// guards says whether somebody is a child's guardian.
func (b *guardBench) guards(guardianID, childID string) bool {
	b.t.Helper()
	is, err := b.Guardians.Is(b.ctx, guardianID, childID)
	require.NoError(b.t, err)
	return is
}

// kept returns every consent on record for a child, the oldest first.
func (b *guardBench) kept(childID string) []store.ParentalConsent {
	b.t.Helper()
	rows, err := b.DB.Query(b.ctx, `
		SELECT id, project_id, child_user_id, consenting_user_id, policy_version, factors, stepped_up, consent_ip, consent_user_agent,
			granted_at_ms, revoked_at_ms, revoked_by_user_id, market
		FROM parental_consents
		WHERE project_id = $1 AND child_user_id = $2 ORDER BY granted_at_ms, id`, b.project, childID)
	require.NoError(b.t, err)
	kept, err := pgx.CollectRows(rows, pgx.RowToStructByName[store.ParentalConsent])
	require.NoError(b.t, err)
	return kept
}

// guardLine is a line of the audit list.
type guardLine struct {
	Event   audit.EventType
	By, Of  string
	Success bool
	Details map[string]any
}

// guardNo is the line of an action that was refused at a step.
func guardNo(a action, by, childID, step string) guardLine {
	return guardLine{Event: a.audit, By: by, Of: childID, Details: map[string]any{"step": step}}
}

// took returns the lines that were written since it was called last, in no order.
func (b *guardBench) took() []guardLine {
	b.t.Helper()
	rows, err := b.lines.Page(b.ctx, store.ProjectAuditFilter{Limit: 1000})
	require.NoError(b.t, err)
	var lines []guardLine
	for _, row := range rows {
		if b.seen[row.ID] {
			continue
		}
		b.seen[row.ID] = true
		line := guardLine{Event: audit.EventType(row.EventType), By: row.Actor, Of: row.Target, Success: row.Success}
		require.NoError(b.t, json.Unmarshal(row.Details, &line.Details))
		lines = append(lines, line)
	}
	return lines
}

// waitedFor returns once another transaction waits for the one of ctx. That the other is over before is an error.
func (b *guardBench) waitedFor(ctx context.Context, other <-chan error) error {
	var pid int32
	if err := b.DB.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		return err
	}
	for waits := false; !waits; {
		if len(other) > 0 {
			return errors.New("the second did not wait for the first")
		}
		//nolint:contextcheck // It looks from outside the transaction, which the context would bring it into.
		err := b.DB.QueryRow(b.ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
		if err != nil {
			return err
		}
	}
	return nil
}

// inOrder makes two calls of which the second comes while the transaction of the first has written and is not over.
// Where the first writes nothing, the second comes after it.
func (b *guardBench) inOrder(first, second func(ctx context.Context) error) (firstErr, secondErr error) {
	after := make(chan error, 1)
	var once sync.Once
	firstErr = first(context.WithValue(b.ctx, guardHeld{}, func(ctx context.Context) (err error) {
		once.Do(func() {
			go func() { after <- second(b.ctx) }()
			err = b.waitedFor(ctx, after)
		})
		return err
	}))
	once.Do(func() { after <- second(b.ctx) })
	return firstErr, <-after
}

// guardAtOnce starts the calls at the same moment, and returns what each came to.
func guardAtOnce(calls ...func() error) []error {
	errs := make([]error, len(calls))
	start := make(chan struct{})
	var done sync.WaitGroup
	for i, call := range calls {
		done.Go(func() {
			<-start
			errs[i] = call()
		})
	}
	close(start)
	done.Wait()
	return errs
}

// guardRefused checks what the caller hears.
func guardRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var no *identity.Refusal
	if assert.ErrorAs(t, err, &no) {
		assert.Equal(t, reason, no.Reason)
		assert.Equal(t, code, no.Code)
	}
}

// guardFault checks that something went wrong that is not the caller's doing.
func guardFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var no *identity.Refusal
	assert.NotErrorAs(t, err, &no)
}

func TestGuardianFor(t *testing.T) {
	t.Parallel()

	t.Run("an adult with a password", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat := b.adult("pat")
		guardian, proved, err := b.guardianFor(b.as(pat), guardAges, viewChild, "robin", guardRight)
		require.NoError(t, err)
		require.NotNil(t, guardian)
		assert.Equal(t, pat, guardian.ID)
		assert.True(t, guardian.PhoneVerified, "with what they have proved")
		assert.True(t, proved)
		assert.Empty(t, b.took())
	})

	for name, tc := range map[string]struct {
		years  int
		change func(*identity.User)
		rules  func(*AgeRules)
		given  StepUp
		code   connect.Code
		reason refusal.Reason
		step   string
		// checked is how many passwords were compared.
		checked int
	}{
		"closed": {
			years: 40, change: func(u *identity.User) { u.Status = identity.StatusDeactivated }, given: guardRight,
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive, step: "guardian_inactive",
		},
		"waits for a consent of their own": {
			years: 9, change: func(u *identity.User) { u.Status = identity.StatusPendingParentalConsent }, given: guardRight,
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive, step: "guardian_inactive",
		},
		"a teenager": {
			years: 15, given: guardRight,
			code: connect.CodePermissionDenied, reason: refusal.GuardianNotAdult, step: "guardian_minor",
		},
		"nobody knows how old, where that is asked for": {
			years: guardUnknown, rules: func(r *AgeRules) { r.GuardianKnownAdult = true }, given: guardRight,
			code: connect.CodePermissionDenied, reason: refusal.GuardianNotAdult, step: "adult_profile",
		},
		"a wrong password": {
			years: 40, given: StepUp{Password: "a guess"},
			code: connect.CodeUnauthenticated, reason: refusal.GuardianStepUpFailed, step: "step_up", checked: 1,
		},
		"no password": {
			years: 40, code: connect.CodeUnauthenticated, reason: refusal.GuardianStepUpFailed, step: "step_up",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newGuardBench(t)
			rules := guardAges
			if tc.rules != nil {
				tc.rules(&rules)
			}
			pat := b.account("pat", tc.years, identity.StatusActive, func(u *identity.User) {
				u.PasswordHash = "a hash"
				if tc.change != nil {
					tc.change(u)
				}
			})
			b.keys.passwords[pat] = guardPassword
			guardian, proved, err := b.guardianFor(b.as(pat), rules, viewChild, "robin", tc.given)
			guardRefused(t, err, tc.code, tc.reason)
			assert.Nil(t, guardian)
			assert.False(t, proved)
			assert.Equal(t, []guardLine{guardNo(viewChild, pat, "robin", tc.step)}, b.took())
			assert.Equal(t, tc.checked, b.keys.checked, "the step-up is not read before the account was judged")
		})
	}

	t.Run("an account that is gone", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		_, _, err := b.guardianFor(b.as("nobody"), guardAges, viewChild, "robin", guardRight)
		guardRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountNotActive)
		assert.Equal(t, []guardLine{guardNo(viewChild, "nobody", "robin", "guardian_inactive")}, b.took())
	})

	t.Run("faults leave no line", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat := b.adult("pat")
		_, _, err := b.guardianFor(b.as(pat), AgeRules{Bands: true, Otherwise: Thresholds{ChildMaxAge: 18, AdultAge: 12}}, viewChild, "robin", guardRight)
		guardFault(t, err)
		b.keys.fails = errGuard
		_, _, err = b.guardianFor(b.as(pat), guardAges, viewChild, "robin", guardRight)
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
		assert.Empty(t, b.took())
	})
}

func TestGuardianStep(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		years  int
		reason refusal.Reason
		want   string
	}{
		"not active":                   {40, refusal.AccountNotActive, "guardian_inactive"},
		"a child":                      {9, refusal.GuardianNotAdult, "guardian_minor"},
		"a teenager":                   {15, refusal.GuardianNotAdult, "guardian_minor"},
		"not known":                    {guardUnknown, refusal.GuardianNotAdult, "adult_profile"},
		"a teenager who is not active": {15, refusal.AccountNotActive, "guardian_inactive"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			step, err := guardianStep(guardAges, &identity.User{DateOfBirthMs: guardBorn(tc.years)},
				identity.Refuse(connect.CodePermissionDenied, tc.reason, "no"), guardNow)
			require.NoError(t, err)
			assert.Equal(t, tc.want, step)
		})
	}
	step, err := guardianStep(guardAges, nil, errAccountInactive, guardNow)
	require.NoError(t, err)
	assert.Equal(t, "guardian_inactive", step, "an account that is gone")

	_, err = guardianStep(guardAges, &identity.User{}, errGuard, guardNow)
	assert.Equal(t, errGuard, err, "a fault is none of the steps")
	_, err = guardianStep(AgeRules{Bands: true}, &identity.User{}, identity.Refuse(connect.CodePermissionDenied, refusal.GuardianNotAdult, "no"), guardNow)
	guardFault(t, err)
}

func TestStepUp(t *testing.T) {
	t.Parallel()
	const pat, robin = "pat", "robin"
	// world is a Service without a database, which a step-up needs none of.
	world := func(t *testing.T) (*Service, *guardCredentials, *guardApprovals, context.Context) {
		t.Helper()
		keys := &guardCredentials{passwords: map[string]string{pat: guardPassword}, wrong: map[string]int{}}
		answers := &guardApprovals{open: map[string]string{}}
		s := New(Deps{Credentials: keys, Approvals: answers, Now: func() int64 { return guardNow }})
		return s, keys, answers, identity.WithCaller(t.Context(), identity.Caller{UserID: pat})
	}
	guardian := func(years int, hash string) *identity.User {
		return &identity.User{ID: pat, Status: identity.StatusActive, DateOfBirthMs: guardBorn(years), PasswordHash: hash}
	}

	for name, tc := range map[string]struct {
		years int
		given func(*guardApprovals) StepUp
		want  bool
		// guessed is how many wrong passwords are counted, and open how many challenges can still be answered.
		guessed, open int
	}{
		"the right password": {40, func(*guardApprovals) StepUp { return guardRight }, true, 0, 0},
		"a wrong password":   {40, func(*guardApprovals) StepUp { return StepUp{Password: "a guess"} }, false, 1, 0},
		"nothing":            {40, func(*guardApprovals) StepUp { return StepUp{} }, false, 0, 0},
		"both": {40, func(a *guardApprovals) StepUp {
			given := a.ask(pat, setPassword, robin)
			given.Password = guardPassword
			return given
		}, false, 0, 1},
		"a passkey": {40, func(a *guardApprovals) StepUp { return a.ask(pat, setPassword, robin) }, true, 0, 0},
		"a passkey, for another child": {40, func(a *guardApprovals) StepUp {
			return a.ask(pat, setPassword, "alex")
		}, false, 0, 0},
		"a passkey, for another action": {40, func(a *guardApprovals) StepUp {
			return a.ask(pat, deleteChild, robin)
		}, false, 0, 0},
		"somebody else's passkey": {40, func(a *guardApprovals) StepUp { return a.ask("sam", setPassword, robin) }, false, 0, 0},
		"a passkey of somebody whose age is not known": {guardUnknown, func(a *guardApprovals) StepUp {
			return a.ask(pat, setPassword, robin)
		}, false, 0, 1},
		"a password of somebody whose age is not known": {guardUnknown, func(*guardApprovals) StepUp { return guardRight }, true, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, keys, answers, ctx := world(t)
			proved, err := s.stepUp(ctx, guardAges, guardian(tc.years, "a hash"), tc.given(answers), setPassword, robin)
			assert.Equal(t, tc.want, proved)
			if tc.want {
				require.NoError(t, err)
			} else {
				assert.Equal(t, errStepUpFailed, err)
			}
			assert.Equal(t, tc.guessed, keys.wrong[pat])
			assert.Len(t, answers.open, tc.open)
		})
	}

	t.Run("a passkey's answer used before", func(t *testing.T) {
		t.Parallel()
		s, _, answers, ctx := world(t)
		given := answers.ask(pat, setPassword, robin)
		proved, err := s.stepUp(ctx, guardAges, guardian(40, "a hash"), given, setPassword, robin)
		require.NoError(t, err)
		require.True(t, proved)
		proved, err = s.stepUp(ctx, guardAges, guardian(40, "a hash"), given, setPassword, robin)
		assert.Equal(t, errStepUpFailed, err)
		assert.False(t, proved)
	})

	t.Run("a guardian without a password", func(t *testing.T) {
		t.Parallel()
		for name, given := range map[string]StepUp{"none typed": {}, "one typed": guardRight} {
			s, keys, _, ctx := world(t)
			delete(keys.passwords, pat)
			unproved := guardAges
			unproved.GuardianUnproved = true
			proved, err := s.stepUp(ctx, unproved, guardian(40, ""), given, setPassword, robin)
			require.NoError(t, err, name)
			assert.False(t, proved, "%s: it is not said to be proved", name)

			proved, err = s.stepUp(ctx, guardAges, guardian(40, ""), given, setPassword, robin)
			assert.Equal(t, errStepUpFailed, err, "%s: the project does not say so", name)
			assert.False(t, proved, name)
		}
	})

	t.Run("a guardian with a password shows it, whatever the project says", func(t *testing.T) {
		t.Parallel()
		s, keys, _, ctx := world(t)
		unproved := guardAges
		unproved.GuardianUnproved = true
		for _, given := range []StepUp{{}, {Password: "a guess"}} {
			proved, err := s.stepUp(ctx, unproved, guardian(40, "a hash"), given, setPassword, robin)
			assert.Equal(t, errStepUpFailed, err)
			assert.False(t, proved)
		}
		assert.Equal(t, 1, keys.wrong[pat], "who types none made no guess")
	})

	t.Run("ten wrong ones lock the account", func(t *testing.T) {
		t.Parallel()
		s, _, _, ctx := world(t)
		for range guardGuesses {
			_, err := s.stepUp(ctx, guardAges, guardian(40, "a hash"), StepUp{Password: "a guess"}, setPassword, robin)
			require.Equal(t, errStepUpFailed, err)
		}
		proved, err := s.stepUp(ctx, guardAges, guardian(40, "a hash"), guardRight, setPassword, robin)
		assert.Equal(t, errStepUpFailed, err, "the right one is refused as at a sign-in, and in the same words")
		assert.False(t, proved)
	})

	t.Run("faults", func(t *testing.T) {
		t.Parallel()
		s, keys, answers, ctx := world(t)
		given := answers.ask(pat, setPassword, robin)
		keys.fails, answers.fails = errGuard, errGuard
		for _, given := range []StepUp{guardRight, given} {
			proved, err := s.stepUp(ctx, guardAges, guardian(40, "a hash"), given, setPassword, robin)
			guardFault(t, err)
			require.ErrorIs(t, err, errGuard)
			assert.False(t, proved)
		}
		_, err := s.stepUp(ctx, AgeRules{Bands: true}, guardian(40, "a hash"), given, setPassword, robin)
		guardFault(t, err)
	})
}

func TestStepUpError(t *testing.T) {
	t.Parallel()
	wrong := identity.Refuse(connect.CodePermissionDenied, refusal.PasswordWrong, "no")
	assert.Equal(t, errStepUpFailed, stepUpError(wrong, refusal.PasswordWrong))
	assert.Equal(t, errStepUpFailed, stepUpError(fmt.Errorf("comparing: %w", wrong), refusal.PasswordWrong))
	assert.Equal(t, wrong, stepUpError(wrong, refusal.ReauthenticationFailed), "another refusal comes back as it was")
	err := stepUpError(errGuard, refusal.PasswordWrong)
	guardFault(t, err)
	assert.ErrorIs(t, err, errGuard)
}

func TestMayAct(t *testing.T) {
	t.Parallel()

	for name, years := range map[string]int{"a child": 9, "a teenager": 15, "nobody knows how old": guardUnknown} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newGuardBench(t)
			pat, robin := b.adult("pat"), b.account("robin", years, identity.StatusActive)
			b.tie(pat, robin)
			child, err := b.mayAct(b.as(pat), viewChild, " "+robin+"\n", guardRight)
			require.NoError(t, err)
			require.NotNil(t, child)
			assert.Equal(t, robin, child.ID)
			assert.Empty(t, b.took(), "the line of the action is not this one's to write")
		})
	}

	t.Run("until the day they are an adult", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat := b.adult("pat")
		robin := b.account("robin", 18, identity.StatusActive, func(u *identity.User) { *u.DateOfBirthMs += guardDay })
		b.tie(pat, robin)
		_, err := b.mayAct(b.as(pat), viewChild, robin, guardRight)
		require.NoError(t, err, "tomorrow is their birthday")
		b.clock.Store(guardNow + guardDay)
		child, err := b.mayAct(b.as(pat), viewChild, robin, guardRight)
		guardRefused(t, err, connect.CodeFailedPrecondition, refusal.GuardianRightsOver)
		assert.Nil(t, child)
		assert.Equal(t, []guardLine{guardNo(viewChild, pat, robin, "aged_out")}, b.took())
	})

	t.Run("no child of theirs", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, sam := b.adult("pat"), b.adult("sam")
		sams, deleted := b.account("robin", 9, identity.StatusActive), b.account("alex", 9, identity.StatusActive)
		b.tie(sam, sams)
		b.tie(pat, deleted)
		b.gone(deleted)
		given := b.answers.ask(pat, viewChild, sams)
		for _, childID := range []string{sams, deleted, "nobody", sam, pat} {
			child, err := b.mayAct(b.as(pat), viewChild, childID, given)
			assert.Equal(t, errNotGuardian, err, childID)
			assert.Nil(t, child, childID)
			assert.Equal(t, []guardLine{guardNo(viewChild, pat, childID, "not_guardian")}, b.took())
		}
		assert.Len(t, b.answers.open, 1, "no answer of a passkey was used up")
	})

	t.Run("ids no account has", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		for _, childID := range []string{"", " \t", strings.Repeat("a", 129), "ro\x00bin", "ro\xffbin"} {
			_, err := b.mayAct(b.as(b.id("pat")), viewChild, childID, guardRight)
			guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
		}
		assert.Empty(t, b.took())
	})

	t.Run("a guardian who may not decide", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.account("robin", 9, identity.StatusActive)
		b.tie(pat, robin)
		_, err := b.mayAct(b.as(pat), viewChild, robin, StepUp{Password: "a guess"})
		assert.Equal(t, errStepUpFailed, err)
		assert.Equal(t, []guardLine{guardNo(viewChild, pat, robin, "step_up")}, b.took())
		b.turn(pat, identity.StatusDeactivated)
		_, err = b.mayAct(b.as(pat), viewChild, robin, guardRight)
		assert.Equal(t, errAccountInactive, err)
		assert.Equal(t, []guardLine{guardNo(viewChild, pat, robin, "guardian_inactive")}, b.took())
	})

	t.Run("the settings cannot be read", func(t *testing.T) {
		t.Parallel()
		b := newGuardBench(t)
		pat, robin := b.adult("pat"), b.account("robin", 9, identity.StatusActive)
		b.tie(pat, robin)
		b.settings.fails = errGuard
		_, err := b.mayAct(b.as(pat), viewChild, robin, guardRight)
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
		assert.Empty(t, b.took())
	})
}

func TestWithin(t *testing.T) {
	t.Parallel()
	// family is a guardian and their child.
	family := func(t *testing.T, change ...func(*pgxpool.Config)) (b *guardBench, pat, robin string) {
		t.Helper()
		b = newGuardBench(t, change...)
		pat, robin = b.adult("pat"), b.account("robin", 9, identity.StatusActive)
		b.consent(pat, robin)
		return b, pat, robin
	}
	// off switches a child off, as an action does.
	off := func(b *guardBench) func(context.Context, *identity.User) (map[string]any, error) {
		return func(ctx context.Context, child *identity.User) (map[string]any, error) {
			_, err := b.users.SetStatus(ctx, child.ID, child.Status, identity.StatusDeactivated, guardNow)
			return map[string]any{"reason": "a break"}, err
		}
	}

	t.Run("the line is written with the change", func(t *testing.T) {
		t.Parallel()
		b, pat, robin := family(t)
		require.NoError(t, b.within(b.as(pat), deactivate, robin, off(b)))
		assert.Equal(t, identity.StatusDeactivated, b.status(robin))
		assert.Equal(t, []guardLine{
			{Event: audit.EventGuardianChildDeactivated, By: pat, Of: robin, Success: true, Details: map[string]any{"reason": "a break"}},
		}, b.took())
	})

	t.Run("nothing to say beside who and whom", func(t *testing.T) {
		t.Parallel()
		b, pat, robin := family(t)
		require.NoError(t, b.within(b.as(pat), viewChild, robin, func(_ context.Context, child *identity.User) (map[string]any, error) {
			assert.Equal(t, robin, child.ID)
			return nil, nil
		}))
		assert.Equal(t, []guardLine{
			{Event: audit.EventGuardianChildProfileViewed, By: pat, Of: robin, Success: true, Details: map[string]any{}},
		}, b.took())
	})

	t.Run("the change is refused", func(t *testing.T) {
		t.Parallel()
		b, pat, robin := family(t)
		no := identity.Refuse(connect.CodeFailedPrecondition, refusal.ChildStatusUnsuited, "not now")
		err := b.within(b.as(pat), deactivate, robin, func(ctx context.Context, child *identity.User) (map[string]any, error) {
			if _, err := off(b)(ctx, child); err != nil {
				return nil, err
			}
			return nil, no
		})
		assert.Equal(t, no, err)
		assert.Equal(t, identity.StatusActive, b.status(robin), "what was written before it is undone")
		assert.Equal(t, []guardLine{guardNo(deactivate, pat, robin, "child_status")}, b.took())
	})

	t.Run("something went wrong", func(t *testing.T) {
		t.Parallel()
		b, pat, robin := family(t)
		err := b.within(b.as(pat), deactivate, robin, func(ctx context.Context, child *identity.User) (map[string]any, error) {
			if _, err := off(b)(ctx, child); err != nil {
				return nil, err
			}
			return nil, errGuard
		})
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
		assert.ErrorContains(t, err, "guardian.deactivate_child")
		assert.Equal(t, identity.StatusActive, b.status(robin))
		assert.Empty(t, b.took())
	})

	t.Run("the line cannot be written", func(t *testing.T) {
		t.Parallel()
		b, pat, robin := family(t)
		b.audits.fails = errGuard
		err := b.within(b.as(pat), deactivate, robin, off(b))
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
		assert.Equal(t, identity.StatusActive, b.status(robin), "what no line tells of did not happen")
	})

	for name, tc := range map[string]struct {
		meanwhile func(t *testing.T, b *guardBench, pat, robin string)
		want      *identity.Refusal
		step      string
	}{
		"the consent was taken back": {func(t *testing.T, b *guardBench, pat, robin string) {
			t.Helper()
			_, err := b.Revoke(b.as(pat), robin, "")
			require.NoError(t, err)
		}, errNotGuardian, "not_guardian"},
		"the child was deleted":   {func(_ *testing.T, b *guardBench, _, robin string) { b.gone(robin) }, errNotGuardian, "not_guardian"},
		"the guardian was closed": {func(_ *testing.T, b *guardBench, pat, _ string) { b.turn(pat, identity.StatusDeactivated) }, errAccountInactive, "guardian_inactive"},
	} {
		t.Run(name+" between the two", func(t *testing.T) {
			t.Parallel()
			b, pat, robin := family(t)
			_, err := b.mayAct(b.as(pat), deactivate, robin, guardRight)
			require.NoError(t, err)
			tc.meanwhile(t, b, pat, robin)
			b.took()
			err = b.within(b.as(pat), deactivate, robin, func(context.Context, *identity.User) (map[string]any, error) {
				t.Error("the action was done")
				return nil, nil
			})
			assert.Equal(t, tc.want, err)
			assert.Equal(t, []guardLine{guardNo(deactivate, pat, robin, tc.step)}, b.took())
		})
	}

	t.Run("two at once run one after the other", func(t *testing.T) {
		t.Parallel()
		b, pat, robin := family(t, guardConns)
		sam := b.adult("sam")
		b.tie(sam, robin)
		first, second := b.inOrder(
			func(ctx context.Context) error { return b.within(b.by(ctx, pat), deactivate, robin, off(b)) },
			func(ctx context.Context) error {
				return b.within(b.by(ctx, sam), setPassword, robin, func(_ context.Context, child *identity.User) (map[string]any, error) {
					return map[string]any{"found": child.Status}, nil
				})
			})
		require.NoError(t, first)
		require.NoError(t, second)
		assert.ElementsMatch(t, []guardLine{
			{Event: audit.EventGuardianChildDeactivated, By: pat, Of: robin, Success: true, Details: map[string]any{"reason": "a break"}},
			{Event: audit.EventGuardianChildPasswordSet, By: sam, Of: robin, Success: true, Details: map[string]any{"found": "deactivated"}},
		}, b.took(), "the second finds what the first left")
	})
}

func TestStepInside(t *testing.T) {
	t.Parallel()
	for reason, want := range map[refusal.Reason]string{
		refusal.ChildStatusUnsuited:     "child_status",
		refusal.ParentalConsentRequired: "child_status",
		refusal.ConsentNotAwaited:       "child_status",
		refusal.UsernameTaken:           "duplicate_username",
		refusal.IdentifierHeld:          "duplicate_username",
		refusal.AccountNotActive:        "guardian_inactive",
		refusal.GuardianNotAdult:        "adult_profile",
		refusal.NotGuardian:             "not_guardian",
		refusal.ChildRequestInvalid:     "child_request_invalid",
	} {
		assert.Equal(t, want, stepInside(identity.Refuse(connect.CodeFailedPrecondition, reason, "no")), string(reason))
	}
}

func TestRefused(t *testing.T) {
	t.Parallel()
	b := newGuardBench(t)
	pat := b.adult("pat")

	assert.Equal(t, errStepUpFailed, b.refused(b.as(pat), setPassword, "robin", refusedAtStepUp, errStepUpFailed))
	wrapped := fmt.Errorf("doing it: %w", errNotGuardian)
	assert.Equal(t, wrapped, b.refused(b.as(pat), viewChild, "robin", refusedAtTie, wrapped), "it comes back as it was")
	assert.ElementsMatch(t, []guardLine{
		guardNo(setPassword, pat, "robin", "step_up"),
		guardNo(viewChild, pat, "robin", "not_guardian"),
	}, b.took(), "with the step, and with nothing the guardian typed")

	assert.Equal(t, errGuard, b.refused(b.as(pat), viewChild, "robin", refusedAtTie, errGuard))
	assert.Empty(t, b.took(), "a fault is not a refusal")

	b.audits.fails = errGuard
	err := b.refused(b.as(pat), viewChild, "robin", refusedAtTie, errNotGuardian)
	guardFault(t, err)
	assert.ErrorIs(t, err, errGuard, "a refusal that cannot be kept is a fault")
}

// guardListener keeps the audit lines it is given, as they are given.
type guardListener struct {
	identity.Events
	got []identity.AuditEvent
}

func (l *guardListener) Audit(_ context.Context, lines ...identity.AuditEvent) error {
	l.got = append(l.got, lines...)
	return nil
}

func TestAuditAbout(t *testing.T) {
	t.Parallel()
	heard := &guardListener{}
	s := New(Deps{Events: heard})
	require.NoError(t, s.auditAbout(t.Context(), audit.EventGuardianChildDeleted, "robin", true, nil))
	require.NoError(t, s.auditAbout(t.Context(), audit.EventGuardianChildDeleted, "alex", false, map[string]any{"step": "step_up"}))
	assert.Equal(t, []identity.AuditEvent{
		{EventType: "guardian_child_deleted", Target: "robin", Success: true},
		{EventType: "guardian_child_deleted", Target: "alex", Details: json.RawMessage(`{"step":"step_up"}`)},
	}, heard.got, "one without details has none, as null is no object")

	guardFault(t, s.auditAbout(t.Context(), audit.EventGuardianChildDeleted, "robin", true, map[string]any{"step": func() {}}))
	assert.Len(t, heard.got, 2)
}

func TestAccountIn(t *testing.T) {
	t.Parallel()
	accounts := []identity.User{{ID: "pat", Name: "Pat"}, {ID: "robin", Name: "Robin"}}
	assert.Equal(t, &accounts[1], accountIn(accounts, "robin"))
	assert.Nil(t, accountIn(accounts, "alex"))
	assert.Nil(t, accountIn(nil, "robin"))
}

func TestGrownUp(t *testing.T) {
	t.Parallel()
	for years, want := range map[int]bool{9: false, 13: false, 17: false, 18: true, 40: true, guardUnknown: false} {
		over, err := grownUp(guardAges, &identity.User{DateOfBirthMs: guardBorn(years)}, guardNow)
		require.NoError(t, err)
		assert.Equal(t, want, over, "at %d", years)
	}
	over, err := grownUp(AgeRules{}, &identity.User{DateOfBirthMs: guardBorn(40)}, guardNow)
	require.NoError(t, err)
	assert.False(t, over, "nobody is known to be an adult where ages are not told apart")

	byMarket := AgeRules{Bands: true, Markets: map[string]Thresholds{"GB": {ChildMaxAge: 12, AdultAge: 18}, "US": {ChildMaxAge: 12, AdultAge: 21}}}
	for market, want := range map[string]bool{"GB": true, "US": false} {
		over, err := grownUp(byMarket, &identity.User{DateOfBirthMs: guardBorn(19), Market: market}, guardNow)
		require.NoError(t, err)
		assert.Equal(t, want, over, market)
	}
	_, err = grownUp(AgeRules{Bands: true}, &identity.User{DateOfBirthMs: guardBorn(9)}, guardNow)
	guardFault(t, err)
}
