package account

import (
	"context"
	"encoding/json"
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
	"github.com/elloloop/identity/pkg/emailaddr"
)

const (
	profileDay   = int64(24 * 60 * 60 * 1000)
	profileYear  = 365 * profileDay
	profileStart = 60 * profileYear // The time the tests begin at.
)

// profileWorld is the service on the real tables, with what other areas do for it done in memory. What they are asked
// inside a transaction they take in only where it commits, as the real ones do.
type profileWorld struct {
	db        *store.DB
	s         *Service
	clock     atomic.Int64
	policy    Policy
	events    *profileEvents
	sessions  *profileSessions
	languages *profileLanguages
	family    *profileFamily
	rules     *profileRules
	access    *profileAccess
	digests   *profileDigests
	teller    *profileTeller
	ended     *profileEnded
	logs      *observer.ObservedLogs
	nonHumans *profileNonHumans
}

// profileNonHumans dates what is nobody's by the clock of the test, or fails with broken.
type profileNonHumans struct {
	rows   *store.NonHumanAccounts
	now    func() int64
	broken error
}

func (n *profileNonHumans) Erased(ctx context.Context, userID string) error {
	if n.broken != nil {
		return n.broken
	}
	return n.rows.Unowned(ctx, identity.ProjectOf(ctx).ID, userID, n.now())
}

// newProfileWorld makes the service in a project of its own. change is what a test sets otherwise, before the service
// is used.
func newProfileWorld(t *testing.T, change ...func(*Deps)) (*profileWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	return profileWorldOn(db, change...), identity.WithProject(ctx, profileProject(ctx))
}

// profileProject is the project of ctx with settings that ask little: it keeps every address.
func profileProject(ctx context.Context) identity.Project {
	return identity.Project{
		ID: identity.ProjectOf(ctx).ID,
		Ways: identity.ProjectWays{
			MaxEmails: 5, MaxPhones: 5, MaxProviders: 5, OwnAddresses: "any", AddressesKept: "all", AttachedUnusedDays: 90,
			Times: identity.Times{RecentSeconds: 900, NewAddressDays: 30, RecoveryHoldDays: 7},
		},
	}
}

// profileWorldOn makes the service on a database somebody opened.
func profileWorldOn(db *store.DB, change ...func(*Deps)) *profileWorld {
	users := store.NewUsers(db)
	core, logs := observer.New(zapcore.DebugLevel)
	w := &profileWorld{
		db: db,
		policy: Policy{
			PasswordMinLength: 8, ByEmail: true, ByUsername: true, DeletionWaitMs: 30 * profileDay, ExportLinesMost: 100,
		},
		sessions:  &profileSessions{users: users, open: map[string]profileSession{}},
		languages: &profileLanguages{chosen: map[string]string{}},
		rules:     &profileRules{by: map[string]*identity.Controller{}},
		access:    &profileAccess{},
		digests:   &profileDigests{keys: []string{"first-key"}, newest: 1},
		teller:    &profileTeller{},
		ended:     &profileEnded{},
		logs:      logs,
	}
	w.clock.Store(profileStart)
	w.events = &profileEvents{lines: store.NewAuditEvents(db), now: w.clock.Load}
	w.family = &profileFamily{
		users: users, now: w.clock.Load, managed: map[string]bool{}, consented: map[string]bool{},
		takenBack: map[string]bool{}, guards: map[string][]string{},
	}
	w.nonHumans = &profileNonHumans{rows: store.NewNonHumanAccounts(db), now: w.clock.Load}
	d := Deps{
		DB: db, Users: users,
		Identifiers:    store.NewIdentifiers(db),
		Marks:          store.NewCredentialsUnderTenant(db),
		Passkeys:       store.NewPasskeys(db),
		Authenticators: store.NewTotpSecrets(db),
		RecoveryCodes:  store.NewRecoveryCodes(db),
		Resets:         store.NewPasswordResetTokens(db),
		Visitors:       store.NewVisitors(db),
		Renewals:       store.NewRefreshTokens(db),
		Proved:         store.NewSessionProofs(db),
		Lines:          store.NewAuditEvents(db),
		Places:         store.NewMemberships(db),
		Companies:      store.NewTenants(db),
		Domains:        store.NewDomains(db),
		Events:         w.events,
		Teller:         w.teller,
		Sessions:       profileOwn{open: w.sessions},
		Members:        profileMembers{db: db},
		Rules:          w.rules,
		AppPasswords:   profileAppPasswords{ended: w.ended},
		Proofs:         profileProofs{ended: w.ended},
		Ending:         profileEnding{open: w.sessions, ended: w.ended},
		Attaching:      profileAttaching{},
		Languages:      w.languages,
		Reading:        profileReading{open: w.sessions},
		Digests:        w.digests,
		PublicMail:     profilePublicMail{},
		Access:         w.access,
		Family:         w.family,
		NonHumans:      w.nonHumans,
		Policies:       func(context.Context) (Policy, error) { return w.policy, nil },
		Later: func(ctx context.Context, do func(ctx context.Context)) bool {
			do(ctx)
			return true
		},
		Log: zap.New(core),
	}
	for _, set := range change {
		set(&d)
	}
	w.s = New(d)
	w.s.now = w.clock.Load
	return w
}

// passes moves the clock on.
func (w *profileWorld) passes(ms int64) { w.clock.Add(ms) }

// person puts an account into the tables, with the names it is known by, and returns its id. What u leaves out is what
// an ordinary active person has. The first name is the main one.
func (w *profileWorld) person(ctx context.Context, t *testing.T, u identity.User, names ...identity.Identifier) string {
	t.Helper()
	if u.ID == "" {
		u.ID = identity.NewID()
	}
	if u.Status == "" {
		u.Status = identity.StatusActive
	}
	if u.Kind == "" {
		u.Kind = identity.UserKindHuman
	}
	if u.Role == "" {
		u.Role = roleMember
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.UnixMilli(profileStart - profileYear)
		u.UpdatedAt = u.CreatedAt
	}
	require.NoError(t, w.s.d.Users.Insert(ctx, u))
	for n, name := range names {
		name.IsMain = n == 0
		w.gives(ctx, t, u.ID, name)
	}
	return u.ID
}

// gives puts one more name of an account into the tables, and returns its id.
func (w *profileWorld) gives(ctx context.Context, t *testing.T, userID string, name identity.Identifier) string {
	t.Helper()
	name.ID, name.ProjectID, name.UserID = identity.NewID(), identity.ProjectOf(ctx).ID, userID
	added, err := w.s.d.Identifiers.Insert(ctx, name)
	require.NoError(t, err)
	require.True(t, added, "somebody has the name already")
	return name.ID
}

// profileEmail is a proved address somebody signs in with, with what change does to it.
func profileEmail(address string, change ...func(*identity.Identifier)) identity.Identifier {
	_, domain, _ := strings.Cut(address, "@")
	return profileName(identity.Identifier{
		Kind: identity.KindEmail, Value: emailaddr.Canonicalize(address), Address: address, Domain: domain,
	}, change...)
}

// profilePhone is a proved number.
func profilePhone(number string, change ...func(*identity.Identifier)) identity.Identifier {
	return profileName(identity.Identifier{Kind: identity.KindPhone, Value: number}, change...)
}

// profileUsername is a username, which nobody proves.
func profileUsername(username string, change ...func(*identity.Identifier)) identity.Identifier {
	name := identity.Identifier{Kind: identity.KindUsername, Value: username}
	if _, domain, ofCompany := strings.Cut(username, "@"); ofCompany {
		name.Address, name.Domain = username, domain
	}
	return profileName(name, append([]func(*identity.Identifier){func(i *identity.Identifier) { i.ProvedAtMs = 0 }}, change...)...)
}

func profileName(name identity.Identifier, change ...func(*identity.Identifier)) identity.Identifier {
	name.Use, name.State = identity.ForSignIn, identity.IdentifierActive
	name.AddedAtMs, name.ProvedAtMs = profileStart-profileYear, profileStart-profileYear
	for _, c := range change {
		c(&name)
	}
	return name
}

func profileUnproved(name *identity.Identifier) {
	name.State, name.ProvedAtMs = identity.IdentifierUnproved, 0
}

func profileState(state string) func(*identity.Identifier) {
	return func(name *identity.Identifier) { name.State = state }
}

func profileRecovery(name *identity.Identifier) { name.Use = identity.ForRecovery }

// profileSecret is in everything an account opens with that nobody may ever read back.
const profileSecret = "never-shown"

// armed gives an account one of everything that opens one beside its password: a passkey, an authenticator, two
// recovery codes and a link that sets a password. It has a session on the device too.
func (w *profileWorld) armed(ctx context.Context, t *testing.T, userID, device string) {
	t.Helper()
	w.givePasskey(ctx, t, userID, device)
	w.giveAuthenticator(ctx, t, userID)
	w.giveCodes(ctx, t, userID)
	w.giveLink(ctx, t, userID)
	w.device(ctx, t, userID, device)
}

func (w *profileWorld) givePasskey(ctx context.Context, t *testing.T, userID, device string) {
	t.Helper()
	added, err := w.s.d.Passkeys.Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, CredentialID: "credential-" + userID, UserID: userID,
		PublicKey: "a public key", DeviceName: device, Transports: "internal", CreatedAtMs: profileStart - profileDay,
	})
	require.NoError(t, err)
	require.True(t, added)
}

func (w *profileWorld) giveAuthenticator(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	works, err := w.s.d.Authenticators.Finish(ctx, userID, w.begun(ctx, t, userID), profileStart-profileDay)
	require.NoError(t, err)
	require.True(t, works)
}

func (w *profileWorld) giveCodes(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	codes := []string{profileSecret + " code 1", profileSecret + " code 2"}
	require.NoError(t, w.s.d.RecoveryCodes.Replace(ctx, userID, codes, profileStart-profileDay))
}

func (w *profileWorld) giveLink(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	require.NoError(t, w.s.d.Resets.Insert(ctx, store.PasswordResetToken{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: profileSecret + " link " + userID, UserID: userID,
		Address: "alice@acme.example", CreatedAtMs: profileStart - profileDay, ExpiresAtMs: profileStart + profileYear,
	}))
}

// linkOpen says whether the link giveLink gave an account can still be used.
func (w *profileWorld) linkOpen(ctx context.Context, t *testing.T, userID string) bool {
	t.Helper()
	link, err := w.s.d.Resets.ByHash(ctx, profileSecret+" link "+userID)
	require.NoError(t, err)
	require.NotNil(t, link)
	return link.ConsumedAtMs == 0
}

// begun gives an account an authenticator that no code finished yet, and returns its id.
func (w *profileWorld) begun(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	totp := store.TotpSecret{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID,
		SecretEncrypted: profileSecret + " secret", CreatedAtMs: profileStart - profileDay,
	}
	require.NoError(t, w.s.d.Authenticators.Begin(ctx, totp))
	return totp.ID
}

// device signs an account in on a device, in the tables of sessions, and returns the session's name.
func (w *profileWorld) device(ctx context.Context, t *testing.T, userID, device string) string {
	t.Helper()
	project, sid := identity.ProjectOf(ctx).ID, "sid-"+identity.NewID()
	made := profileStart - profileDay
	require.NoError(t, store.NewSessions(w.db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: project, SID: sid, UserID: userID, CreatedAtMs: made,
	}))
	require.NoError(t, w.s.d.Renewals.Insert(ctx, store.RefreshTokenRow{
		ID: identity.NewID(), ProjectID: project, TokenHash: profileSecret + " token " + sid, UserID: userID, SID: sid,
		DeviceName: device, IPAddress: "192.0.2.1", UserAgent: "a browser", CreatedAtMs: made, SessionStartedAtMs: made,
		ExpiresAtMs: profileStart + profileYear,
	}))
	return sid
}

// company puts a company into the tables whose domains are verified, and returns its id. The first is its main one,
// and the others are other names of that.
func (w *profileWorld) company(ctx context.Context, t *testing.T, name string, domains ...string) string {
	t.Helper()
	tenant := identity.Tenant{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Name: name, Status: "claimed",
		CreatedAtMs: profileStart - profileYear, UpdatedAtMs: profileStart - profileYear,
	}
	if len(domains) > 0 {
		tenant.PrimaryDomain = domains[0]
	}
	require.NoError(t, w.s.d.Companies.Add(ctx, tenant))
	main := ""
	for _, domain := range domains {
		row := identity.Domain{
			ID: identity.NewID(), ProjectID: tenant.ProjectID, TenantID: tenant.ID, Domain: domain,
			VerificationMethod: "dns_txt", Status: "verified", VerifiedAtMs: profileStart - 2*profileYear,
			AliasOfDomainID: main, CreatedAtMs: profileStart - 2*profileYear, UpdatedAtMs: profileStart - 2*profileYear,
		}
		added, err := store.NewDomains(w.db).Add(ctx, row)
		require.NoError(t, err)
		require.True(t, added)
		if main == "" {
			main = row.ID
		}
		w.rules.set(domain, &identity.Controller{
			TenantID: tenant.ID, DomainID: main, Domain: domains[0], VerifiedAtMs: row.VerifiedAtMs,
		})
	}
	return tenant.ID
}

// place gives an account a place in a company, by one of its names.
func (w *profileWorld) place(ctx context.Context, t *testing.T, tenantID, userID, identifierID, role string) {
	t.Helper()
	added, err := w.s.d.Places.Insert(ctx, identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID,
		IdentifierID: identifierID, Source: identity.ByAdding, Role: role, Status: identity.PlaceActive,
		CreatedAtMs: profileStart - profileYear, UpdatedAtMs: profileStart - profileYear,
	})
	require.NoError(t, err)
	require.True(t, added)
}

// as signs somebody in, and returns the context of a call of theirs. Their session opens their own space.
func (w *profileWorld) as(ctx context.Context, userID string) context.Context {
	return w.asSession(ctx, "session-"+identity.NewID(), profileSession{userID: userID})
}

// asCompany is as, for a session that only a company's ways opened: it reads what shown has and nothing else.
func (w *profileWorld) asCompany(ctx context.Context, shown identity.User) context.Context {
	return w.asSession(ctx, "session-"+identity.NewID(), profileSession{userID: shown.ID, shown: &shown})
}

func (w *profileWorld) asSession(ctx context.Context, sid string, session profileSession) context.Context {
	w.sessions.begin(sid, session)
	return identity.WithCaller(ctx, identity.Caller{
		UserID: session.userID, SID: sid, ProjectID: identity.ProjectOf(ctx).ID,
		Claims: identity.Claims{Kind: identity.ClaimPerson}, Network: "192.0.2.1", UserAgent: "a browser",
	})
}

// profileCredential returns the context of a call that comes with a machine's credential.
func profileCredential(ctx context.Context, name string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Credential: name, ProjectID: identity.ProjectOf(ctx).ID})
}

// account reads an account as it is in the tables. It has to be there.
func (w *profileWorld) account(ctx context.Context, t *testing.T, userID string) identity.User {
	t.Helper()
	u, err := w.s.d.Users.Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u, "the account is gone")
	return *u
}

// names reads the live names of an account, by their value.
func (w *profileWorld) names(ctx context.Context, t *testing.T, userID string) map[string]identity.Identifier {
	t.Helper()
	rows, err := w.s.d.Identifiers.Of(ctx, userID)
	require.NoError(t, err)
	byValue := make(map[string]identity.Identifier, len(rows))
	for _, row := range rows {
		byValue[row.Value] = row
	}
	return byValue
}

// marksOf reads which company each way of an account counts as, by the kind of way.
func (w *profileWorld) marksOf(ctx context.Context, t *testing.T, userID string) map[string]string {
	t.Helper()
	marks, err := w.s.d.Marks.Of(ctx, userID)
	require.NoError(t, err)
	of := make(map[string]string, len(marks))
	for _, mark := range marks {
		of[mark.Kind] = mark.TenantID
	}
	return of
}

// lines reads the lines of one type from the audit list, the newest first.
func (w *profileWorld) lines(ctx context.Context, t *testing.T, eventType string) []identity.AuditEvent {
	t.Helper()
	lines, err := w.s.d.Lines.Page(ctx, store.ProjectAuditFilter{Type: eventType, Limit: 1000})
	require.NoError(t, err)
	return lines
}

// profileRead runs a statement of a test that reads one value.
func profileRead[T any](ctx context.Context, t *testing.T, db *store.DB, sql string, args ...any) T {
	t.Helper()
	var value T
	require.NoError(t, db.QueryRow(ctx, sql, args...).Scan(&value))
	return value
}

// requireProfileRefusal checks that a call was refused, with which code and for which reason.
func requireProfileRefusal(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
}

// requireProfileFault checks that a call failed in a way its caller can do nothing about.
func requireProfileFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var refused *identity.Refusal
	assert.NotErrorAs(t, err, &refused)
}

// profileAtOnce runs do n times at the same moment, and returns the errors in the order of the runs.
func profileAtOnce(n int, do func(n int) error) []error {
	errs := make([]error, n)
	begin := make(chan struct{})
	var all sync.WaitGroup
	for i := range n {
		all.Go(func() {
			<-begin
			errs[i] = do(i)
		})
	}
	close(begin)
	all.Wait()
	return errs
}

// profileEvents keeps events in memory and lines of the audit list in the real table.
type profileEvents struct {
	identity.Events
	lines *store.AuditEvents
	now   func() int64

	mu      sync.Mutex
	written []identity.Event
}

func (e *profileEvents) Write(ctx context.Context, events ...identity.Event) error {
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.written = append(e.written, events...)
	})
	return nil
}

func (e *profileEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	caller := identity.CallerOf(ctx)
	kept := slices.Clone(lines)
	for n := range kept {
		line := &kept[n]
		line.ID, line.ProjectID, line.OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, e.now()
		if line.Actor == "" {
			line.Actor = caller.By()
		}
		line.IPAddress, line.UserAgent = caller.Network, caller.UserAgent
		if line.Details == nil {
			line.Details = json.RawMessage(`{}`)
		}
	}
	return e.lines.Insert(ctx, kept)
}

// of returns the types of the events about an account, in the order they were written.
func (e *profileEvents) of(userID string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var types []string
	for _, event := range e.written {
		if event.UserID == userID {
			types = append(types, event.Type)
		}
	}
	return types
}

// profileSession is a session somebody has. shown is what one that only a company opened may read.
type profileSession struct {
	userID string
	shown  *identity.User
}

// profileSessions are the sessions there are, and why those that ended did.
type profileSessions struct {
	users *store.Users

	mu   sync.Mutex
	open map[string]profileSession
	ends map[string][]identity.End
}

func (s *profileSessions) begin(sid string, session profileSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open[sid] = session
}

func (s *profileSessions) of(sid string) (profileSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, there := s.open[sid]
	return session, there
}

// count says how many sessions an account has.
func (s *profileSessions) count(userID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, session := range s.open {
		if session.userID == userID {
			n++
		}
	}
	return n
}

// endsOf returns why the sessions of an account were ended, once for each time.
func (s *profileSessions) endsOf(userID string) []identity.End {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ends[userID])
}

func (s *profileSessions) endAll(userID string, end identity.End) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for sid, session := range s.open {
		if session.userID == userID {
			delete(s.open, sid)
		}
	}
	if s.ends == nil {
		s.ends = map[string][]identity.End{}
	}
	s.ends[userID] = append(s.ends[userID], end)
}

type profileReading struct{ open *profileSessions }

func (r profileReading) User(ctx context.Context, sid string) (*identity.User, error) {
	session, there := r.open.of(sid)
	switch {
	case !there:
		return nil, nil
	case session.shown != nil:
		return session.shown, nil
	default:
		return r.open.users.Get(ctx, session.userID)
	}
}

type profileOwn struct {
	identity.Sessions
	open *profileSessions
}

func (o profileOwn) Own(_ context.Context, sid string, _ bool) (identity.Missing, error) {
	if session, there := o.open.of(sid); there && session.shown == nil {
		return nil, nil
	}
	return identity.Missing{{{Way: identity.WayEmailCode}}}, nil
}

type profileEnding struct {
	Ending
	open  *profileSessions
	ended *profileEnded
}

func (e profileEnding) Sessions(ctx context.Context, _, userID string, end identity.End) (int, error) {
	store.After(ctx, func(context.Context) { e.open.endAll(userID, end) })
	return e.open.count(userID), nil
}

func (e profileEnding) Unproved(ctx context.Context, _ string, ids []string, _ identity.End) (int, error) {
	e.ended.add(ctx, &e.ended.unproved, ids...)
	return 0, nil
}

// profileEnded is what else was ended: the identifiers whose sessions and whose app passwords went, and the names whose
// open proofs did.
type profileEnded struct {
	mu           sync.Mutex
	unproved     []string
	appPasswords []string
	proofs       []string
}

func (e *profileEnded) add(ctx context.Context, to *[]string, what ...string) {
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		*to = append(*to, what...)
	})
}

func (e *profileEnded) read(from *[]string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(*from)
}

type profileAppPasswords struct {
	identity.AppPasswords
	ended *profileEnded
}

func (a profileAppPasswords) End(ctx context.Context, identifierID string) (int, error) {
	a.ended.add(ctx, &a.ended.appPasswords, identifierID)
	return 1, nil
}

func (a profileAppPasswords) Move(ctx context.Context, fromIdentifierID, toIdentifierID string) error {
	a.ended.add(ctx, &a.ended.appPasswords, fromIdentifierID+" to "+toIdentifierID)
	return nil
}

type profileProofs struct {
	Proofs
	ended *profileEnded
}

func (p profileProofs) Void(ctx context.Context, names ...identity.Name) (int, error) {
	for _, name := range names {
		p.ended.add(ctx, &p.ended.proofs, name.Value)
	}
	return len(names), nil
}

// profileMembers ends places in the real table.
type profileMembers struct {
	identity.Members
	db *store.DB
}

func (m profileMembers) End(ctx context.Context, tenantID, userID string) error {
	_, err := m.db.Exec(ctx, `DELETE FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID)
	return err
}

type profileAttaching struct{ Attaching }

func (profileAttaching) Of(context.Context, ...string) ([]identity.AttachedLogin, error) {
	return nil, nil
}

func (profileAttaching) Drop(context.Context, identity.Dropped) (int, error) { return 0, nil }

// profileLanguages keeps the language somebody chose, and knows English and German.
type profileLanguages struct {
	Languages
	mu     sync.Mutex
	chosen map[string]string
}

func (l *profileLanguages) Of(_ context.Context, userID string) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.chosen[userID], nil
}

func (l *profileLanguages) Choose(ctx context.Context, userID, language string) error {
	if language != "en" && language != "de" {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "language: en or de")
	}
	l.keep(ctx, userID, language)
	return nil
}

func (l *profileLanguages) Forget(ctx context.Context, userID string) error {
	l.keep(ctx, userID, "")
	return nil
}

func (l *profileLanguages) keep(ctx context.Context, userID, language string) {
	store.After(ctx, func(context.Context) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.chosen[userID] = language
	})
}

// profileRules says whose domains are verified.
type profileRules struct {
	identity.Rules
	mu sync.Mutex
	by map[string]*identity.Controller
}

func (r *profileRules) set(domain string, c *identity.Controller) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.by[domain] = c
}

func (r *profileRules) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.by[domain], nil
}

// profileAccess lets everybody in.
type profileAccess struct{ provedFirst bool }

func (*profileAccess) SignIn(context.Context, identity.Name) error { return nil }

func (*profileAccess) SignUp(context.Context, identity.Name, bool) error { return nil }

func (a *profileAccess) ProvedFirst(context.Context) (bool, error) { return a.provedFirst, nil }

// profileDigests makes a digest that a test can read: the name of the key and the value. The newest key is the first.
type profileDigests struct {
	keys   []string
	newest int32
}

func (d *profileDigests) Digests(_ context.Context, value string) (forms []string, newest int32, err error) {
	for _, key := range d.keys {
		forms = append(forms, key+":"+value)
	}
	return forms, d.newest, nil
}

func (*profileDigests) EndingKey(context.Context) (int32, error) { return 0, nil }

func (*profileDigests) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

// profilePublicMail knows one public mail provider.
type profilePublicMail struct{}

func (profilePublicMail) IsPublicEmailDomain(emailOrDomain string) bool {
	return strings.HasSuffix(emailOrDomain, "example.com")
}

// profileToldOf is a message that was sent.
type profileToldOf struct {
	kind  string
	about identity.Told
}

type profileTeller struct {
	identity.Teller
	mu   sync.Mutex
	sent []profileToldOf
}

func (p *profileTeller) Tell(ctx context.Context, kind string, about identity.Told) error {
	store.After(ctx, func(context.Context) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.sent = append(p.sent, profileToldOf{kind: kind, about: about})
	})
	return nil
}

// of returns the messages of one kind about an account.
func (p *profileTeller) of(kind, userID string) []identity.Told {
	p.mu.Lock()
	defer p.mu.Unlock()
	var told []identity.Told
	for _, message := range p.sent {
		if message.kind == kind && message.about.UserID == userID {
			told = append(told, message.about)
		}
	}
	return told
}

// profileChildUntil is until which age each market of the tests calls somebody a child. Everybody under 18 is a minor.
var profileChildUntil = map[string]int64{"US": 13, "IN": 18}

// profileFamily draws the lines of profileChildUntil. A child waits for a parent until consented names it, and the
// project keeps no picture of one.
type profileFamily struct {
	Family
	users *store.Users
	now   func() int64

	mu        sync.Mutex
	managed   map[string]bool
	consented map[string]bool
	takenBack map[string]bool // The children whose tickets for a passkey were taken back.
	// guards are the children somebody looks after, and leaves is what happens when they leave them.
	guards map[string][]string
	leaves func(ctx context.Context, guardianID string) error
	fault  error
}

func (f *profileFamily) ChildrenOf(_ context.Context, guardianID string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.guards[guardianID]), f.fault
}

func (f *profileFamily) LeaveChildren(ctx context.Context, guardianID string) error {
	if f.leaves == nil {
		return nil
	}
	return f.leaves(ctx, guardianID)
}

// takesBack says that the tickets for a child's passkeys that are out put none on the account any more.
func (f *profileFamily) takesBack(childID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.takenBack[childID] = true
}

// cares says that a guardian made an account and cares for it.
func (f *profileFamily) cares(userID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.managed[userID] = true
}

// consents says that a parent agreed to an account.
func (f *profileFamily) consents(userID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.consented[userID] = true
}

func (f *profileFamily) Market(_ context.Context, market string) (string, error) {
	market = strings.ToUpper(strings.TrimSpace(market))
	if _, drawn := profileChildUntil[market]; !drawn {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "market: one the project knows")
	}
	return market, nil
}

func (f *profileFamily) band(u *identity.User) string {
	if u.DateOfBirthMs == nil {
		return ""
	}
	age := (f.now() - *u.DateOfBirthMs) / profileYear
	childUntil, drawn := profileChildUntil[u.Market]
	if !drawn {
		childUntil = profileChildUntil["US"]
	}
	switch {
	case age < childUntil:
		return "CHILD"
	case age < 18:
		return "TEEN"
	default:
		return "ADULT"
	}
}

func (f *profileFamily) Fill(_ context.Context, users ...*identity.User) error {
	for _, u := range users {
		u.AgeBand = f.band(u)
		u.IsMinor = u.AgeBand == "CHILD" || u.AgeBand == "TEEN"
	}
	return nil
}

func (f *profileFamily) KeepsLess(_ context.Context, u *identity.User) (bool, error) {
	return f.band(u) == "CHILD", nil
}

// Enrols takes what the tickets of a passkeysWorld carry, which is the account they are for.
func (f *profileFamily) Enrols(_ context.Context, childID string, carried json.RawMessage) (bool, error) {
	var of string
	if err := json.Unmarshal(carried, &of); err != nil {
		return false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return of == childID && !f.takenBack[childID], nil
}

func (f *profileFamily) Managed(_ context.Context, userID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.managed[userID], nil
}

func (f *profileFamily) Regate(ctx context.Context, userID string) error {
	u, err := f.users.Get(ctx, userID)
	if err != nil {
		return err
	}
	f.mu.Lock()
	consented := f.consented[userID]
	f.mu.Unlock()
	if u == nil || consented || f.band(u) != "CHILD" {
		return nil
	}
	_, err = f.users.SetStatus(ctx, userID, identity.StatusActive, identity.StatusPendingParentalConsent, f.now())
	return err
}
