package proof

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	finishTenant = "tenant-acme"
	finishOther  = "tenant-beta"
	finishAlice  = "alice@acme.example"
	finishPhone  = "+15550100123"
	finishKey    = `{"id":"key-1"}`
	finishInside = "this is written in the transaction that finishes the proof"
)

// finishWorld is what finishing a proof finds around it. Accounts, their names and the proofs are rows of the test
// database, so what a transaction undoes is undone, and two calls at once meet as they do on a server. The rest is kept
// here, and what a transaction does to it counts once that is committed.
type finishWorld struct {
	db    *store.DB
	users *store.Users
	ids   *store.Identifiers
	rows  *store.ProofAttempts
	nowMs atomic.Int64
	logs  *observer.ObservedLogs

	// What a test sets before it begins, by the id of an account, an address, a domain, a company or a session.
	limits      Limits
	forms       func(n identity.Name) []identity.Name
	attached    []identity.AttachedLogin
	answers     map[string][]string
	own         map[string]identity.Missing
	heldBy      map[string]string
	sessionOwn  map[string]identity.Missing
	sessionOld  map[string]identity.Missing
	controllers map[string]*identity.Controller
	elsewhere   map[string]bool
	waiting     map[string]bool
	joiners     map[string]string
	invited     map[string]bool
	brings      map[string]bool
	invitations map[string]string
	connections map[string][]identity.SignInConnection
	// joined is the main domain of a domain that became another name of it, by that domain.
	joined map[string]string
	// since is when a connection was first tried with the provider it has. places and out are by finishPlace.
	since   map[string]int64
	places  map[string]identity.TenantMembership
	out     map[string]bool
	keptOut map[string]bool
	guarded map[string]bool
	shown   map[string]identity.ShownTenant
	// right is what each answer proves, by finishAnswer, for the ways that say themselves whose they are.
	right map[string]identity.Proven
	down  map[string]error
	// off is why a way is not begun any more, by the way.
	off map[string]error
	// setsUp is the name that opens an account which waits for its holder, by the account.
	setsUp map[string]string
	// invitedOnly makes accounts only for people somebody asked for. The two errors come after everything was written.
	invitedOnly bool
	makeRefuses error
	openRefuses error

	mu      sync.Mutex
	whose   map[string]string
	ended   map[string]bool
	opened  map[string]identity.NewSession
	added   map[string][]identity.SessionProof
	audited []identity.AuditEvent
	done    []string
	listed  []string
	tickets []string
}

// finishService returns the service on the test database, in a project of its own, with every other part made by hand.
// change is what a test does to the connections to it.
func finishService(t *testing.T, change ...func(*pgxpool.Config)) (*Service, *finishWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	core, logs := observer.New(zap.InfoLevel)
	w := &finishWorld{
		db: db, users: store.NewUsers(db), ids: store.NewIdentifiers(db), rows: store.NewProofAttempts(db), logs: logs,
		limits: Limits{
			CodeTries: 5, NameTries: 10, WindowMs: time.Hour.Milliseconds(),
			EmailAgainMs: time.Minute.Milliseconds(), PhoneAgainMs: time.Minute.Milliseconds(), RecoveryAddresses: true,
			CodeSignUp: true,
		},
		forms:       func(n identity.Name) []identity.Name { return []identity.Name{n} },
		answers:     map[string][]string{},
		own:         map[string]identity.Missing{},
		heldBy:      map[string]string{},
		sessionOwn:  map[string]identity.Missing{},
		sessionOld:  map[string]identity.Missing{},
		controllers: map[string]*identity.Controller{},
		elsewhere:   map[string]bool{},
		waiting:     map[string]bool{},
		joiners:     map[string]string{},
		invited:     map[string]bool{},
		brings:      map[string]bool{},
		invitations: map[string]string{},
		connections: map[string][]identity.SignInConnection{},
		since:       map[string]int64{},
		places:      map[string]identity.TenantMembership{},
		out:         map[string]bool{},
		keptOut:     map[string]bool{},
		guarded:     map[string]bool{},
		shown:       map[string]identity.ShownTenant{},
		right:       map[string]identity.Proven{},
		down:        map[string]error{},
		off:         map[string]error{},
		setsUp:      map[string]string{},
		whose:       map[string]string{},
		ended:       map[string]bool{},
		opened:      map[string]identity.NewSession{},
		added:       map[string][]identity.SessionProof{},
	}
	w.nowMs.Store(olderNow)
	var provers []identity.Prover
	for way := range answeredBy {
		provers = append(provers, finishProver{w: w, way: way})
	}
	s := New(Deps{
		Log: zap.New(core), DB: db, Attempts: w.rows, Provers: provers,
		Accounts: finishAccounts{w: w}, Names: finishNames{w: w}, Sessions: finishSessions{w: w}, Reach: finishReach{w: w},
		Rules: finishRules{w: w}, Members: finishMembers{w: w}, Invitations: finishInvitations{w: w},
		Connections: finishConnections{w: w}, Attached: finishAttached{w: w}, Waiting: finishWaiting{w: w},
		Leaving: finishLeaving{w: w}, Guardians: finishGuardians{w: w}, Offers: finishOffers{}, Looks: finishLooks{w: w},
		Events: finishEvents{w: w}, Languages: finishLanguages{w: w}, PublicMail: startPublicMail{}, Providers: startProviders{w: &startWorld{}}, Access: finishAccess{w: w},
		Codes: finishCodes{w: w}, SetUp: finishSetUp{w: w}, Places: finishPlaces{w: w}, OwnSignIns: finishOwnSignIns{w: w},
		Limits: func(context.Context) (Limits, error) { return w.limits, nil },
	})
	s.now = w.nowMs.Load
	return s, w, finishIn(ctx)
}

// finishIn is ctx for its project with the settings these tests go by, and what a test changes of them.
func finishIn(ctx context.Context, change ...func(*identity.ProjectWays)) context.Context {
	ways := identity.ProjectWays{
		Allowed: []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
			identity.WayProvider, identity.WayCompany, identity.WayAuthenticator,
		},
		CompanySignIn: true,
		OwnAddresses:  "any",
		Times: identity.Times{
			RecentSeconds: 900, ProofSeconds: 600, OneCallSeconds: 900, ReplaySeconds: 60, ProofKeptSeconds: 86400,
		},
	}
	for _, c := range change {
		c(&ways)
	}
	return identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: ways, Look: startLook})
}

// finishAs is ctx for a call of an account in one of its sessions.
func finishAs(ctx context.Context, userID, sid string) context.Context {
	return olderAs(ctx, userID, sid, identity.UserKindHuman)
}

// person puts an account there that is a day old and has names it signs in with, and returns its id.
func (w *finishWorld) person(ctx context.Context, t *testing.T, names ...identity.Name) string {
	t.Helper()
	at := time.UnixMilli(w.nowMs.Load() - olderDay).UTC()
	id := identity.NewID()
	require.NoError(t, w.users.Insert(ctx, identity.User{
		ID: id, Name: "Alice Example", Role: identity.RoleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		CreatedAt: at, UpdatedAt: at,
	}))
	for _, n := range names {
		w.give(ctx, t, id, n)
	}
	return id
}

// give adds a name to an account that was proved a day ago, and returns the identifier's id.
func (w *finishWorld) give(ctx context.Context, t *testing.T, userID string, n identity.Name, change ...func(*identity.Identifier)) string {
	t.Helper()
	at := w.nowMs.Load() - olderDay
	row := finishRow(ctx, userID, n, at)
	for _, c := range change {
		c(&row)
	}
	added, err := w.ids.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added, "somebody has the name already")
	return row.ID
}

func finishRow(ctx context.Context, userID string, n identity.Name, atMs int64) identity.Identifier {
	return identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID,
		Kind: n.Kind, Value: n.Value, Source: n.Source, Address: n.Address, Domain: n.Domain,
		Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: atMs, ProvedAtMs: atMs, LastUsedAtMs: atMs,
		ValueKeyVersion: n.KeyVersion,
	}
}

// password gives an account olderPassword. change says that it has to be changed before the account opens.
func (w *finishWorld) password(ctx context.Context, t *testing.T, userID string, change bool) {
	t.Helper()
	require.NoError(t, w.users.SetPassword(ctx, userID, olderHash(olderPassword), change, w.nowMs.Load()))
}

// moves takes an account from active to another status.
func (w *finishWorld) moves(ctx context.Context, t *testing.T, userID, to string) {
	t.Helper()
	moved, err := w.users.SetStatus(ctx, userID, identity.StatusActive, to, w.nowMs.Load())
	require.NoError(t, err)
	require.True(t, moved)
}

// exec changes what no part has a call for.
func (w *finishWorld) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	tag, err := w.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
	require.Equal(t, int64(1), tag.RowsAffected())
}

// sits puts a session there for an account, and returns its id.
func (w *finishWorld) sits(userID string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	sid := "session-" + identity.NewID()
	w.whose[sid] = userID
	return sid
}

// ends ends a session.
func (w *finishWorld) ends(sid string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ended[sid] = true
}

// attach lets a phone or an address sign in to an account that a company made.
func (w *finishWorld) attach(ctx context.Context, tenantID, userID string, n identity.Name) identity.AttachedLogin {
	login := identity.AttachedLogin{
		ID: "login-" + identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID,
		Kind: n.Kind, Value: n.Value,
	}
	w.attached = append(w.attached, login)
	return login
}

// begins writes a proof that waits for its answer, a second after whatever was there before, and returns its id.
func (w *finishWorld) begins(ctx context.Context, t *testing.T, a identity.ProofAttempt) string {
	t.Helper()
	now := w.nowMs.Add(1000)
	a.ID, a.ProjectID = identity.NewID(), identity.ProjectOf(ctx).ID
	a.Use = cmp.Or(a.Use, identity.ProofSignIn)
	if a.Challenge == nil {
		a.Challenge = json.RawMessage(`{}`)
	}
	a.CreatedAtMs, a.ExpiresAtMs = now, now+600_000
	require.NoError(t, w.rows.Insert(ctx, a))
	return a.ID
}

// attempt reads a proof that has to be there.
func (w *finishWorld) attempt(ctx context.Context, t *testing.T, id string) identity.ProofAttempt {
	t.Helper()
	a, err := w.rows.Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, a)
	return *a
}

// people counts the accounts of ctx's project.
func (w *finishWorld) people(ctx context.Context, t *testing.T) int {
	t.Helper()
	var n int
	require.NoError(t, w.db.QueryRow(ctx, `SELECT count(*) FROM users WHERE project_id = $1`,
		identity.ProjectOf(ctx).ID).Scan(&n))
	return n
}

// user reads an account that has to be there.
func (w *finishWorld) user(ctx context.Context, t *testing.T, userID string) identity.User {
	t.Helper()
	u, err := w.users.Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return *u
}

// names returns the live names of an account, as kind, value and state.
func (w *finishWorld) names(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	held, err := w.ids.Of(ctx, userID)
	require.NoError(t, err)
	names := make([]string, len(held))
	for i, h := range held {
		names[i] = h.Kind + " " + h.Value + " " + h.State
	}
	slices.Sort(names)
	return names
}

// provedAt returns when an account last proved a name it has.
func (w *finishWorld) provedAt(ctx context.Context, t *testing.T, userID string, n identity.Name) int64 {
	t.Helper()
	held, err := w.ids.Of(ctx, userID)
	require.NoError(t, err)
	row := rowOf(held, n)
	require.NotNil(t, row)
	return row.ProvedAtMs
}

// session returns what a session was opened with, and whether there is one.
func (w *finishWorld) session(sid string) (identity.NewSession, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, ok := w.opened[sid]
	return n, ok
}

// sessions counts the sessions that were opened.
func (w *finishWorld) sessions() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.opened)
}

// proofs returns what a session was given since it was opened.
func (w *finishWorld) proofs(sid string) []identity.SessionProof {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.added[sid]
}

// did returns what was told to the other parts and committed since it was last asked.
func (w *finishWorld) did() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	done := w.done
	w.done = nil
	return done
}

// refusals returns the reasons of the audit lines written since it was last asked.
func (w *finishWorld) refusals(t *testing.T) []refusal.Reason {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	reasons := make([]refusal.Reason, len(w.audited))
	for i, line := range w.audited {
		var d refusedDetails
		require.NoError(t, json.Unmarshal(line.Details, &d))
		reasons[i] = d.Reason
	}
	w.audited = nil
	return reasons
}

// asked returns the names the project's lists were asked about since it was last asked.
func (w *finishWorld) asked() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	listed := w.listed
	w.listed = nil
	return listed
}

// told returns the fields of the lines that say what became of the proofs so far.
func (w *finishWorld) told() []map[string]any {
	var lines []map[string]any
	for _, entry := range w.logs.FilterMessage("proof_finished").All() {
		lines = append(lines, entry.ContextMap())
	}
	return lines
}

// note keeps that another part was told something, once that is committed.
func (w *finishWorld) note(ctx context.Context, format string, args ...any) error {
	if !store.Inside(ctx) {
		return errors.New(finishInside)
	}
	line := fmt.Sprintf(format, args...)
	store.After(ctx, func(context.Context) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.done = append(w.done, line)
	})
	return nil
}

func (w *finishWorld) lists(line string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.listed = append(w.listed, line)
}

// held returns the value of an account's own identifier, or an error where it is none.
func (w *finishWorld) held(ctx context.Context, userID, id string) (string, error) {
	row, err := w.ids.ByID(ctx, userID, id)
	if err != nil {
		return "", err
	}
	if row == nil {
		return "", errors.New("a place hangs on a name the account does not have")
	}
	return row.Value, nil
}

// put gives an account a name, which somebody who never proved it loses. One the account has already is proved by that,
// and stands under the newest digest key from then on.
func (w *finishWorld) put(ctx context.Context, userID string, n identity.Name, use string) (identity.Identifier, error) {
	if !store.Inside(ctx) {
		return identity.Identifier{}, errors.New(finishInside)
	}
	held := identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Somebody has it.")
	forms := []identity.Name{n}
	if n.Before != "" {
		forms = append(forms, identity.Name{Kind: n.Kind, Value: n.Before, Source: n.Source})
	}
	holders, err := w.ids.Holders(ctx, forms, true)
	if err != nil {
		return identity.Identifier{}, err
	}
	for _, h := range holders {
		if h.UserID == userID && h.State == identity.IdentifierActive {
			h.Value, h.ValueKeyVersion, h.ProvedAtMs = n.Value, n.KeyVersion, w.nowMs.Load()
			_, err := w.db.Exec(ctx, `UPDATE identifiers SET value = $3, value_key_version = $4, proved_at_ms = $5
				WHERE project_id = $1 AND id = $2`, h.ProjectID, h.ID, h.Value, h.ValueKeyVersion, h.ProvedAtMs)
			return h, err
		}
		if h.State != identity.IdentifierUnproved {
			return identity.Identifier{}, held
		}
		if _, err := w.ids.End(ctx, []string{h.ID}, "", "", w.nowMs.Load()); err != nil {
			return identity.Identifier{}, err
		}
	}
	row := finishRow(ctx, userID, n, w.nowMs.Load())
	row.Use = use
	added, err := w.ids.Insert(ctx, row)
	if err != nil {
		return identity.Identifier{}, err
	}
	if !added {
		return identity.Identifier{}, held
	}
	return row, nil
}

type finishAccounts struct {
	identity.Accounts
	w *finishWorld
}

// Holder only finds, under the newest key and under the one from before.
func (f finishAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	forms := f.w.forms(n)
	if n.Before != "" {
		forms = append(forms, identity.Name{Kind: n.Kind, Value: n.Before, Source: n.Source})
	}
	holders, err := f.w.ids.Holders(ctx, forms, false)
	if err != nil || len(holders) == 0 {
		return nil, err
	}
	return &holders[0], nil
}

func (f finishAccounts) Make(ctx context.Context, na identity.NewAccount) (*identity.User, error) {
	if !store.Inside(ctx) {
		return nil, errors.New(finishInside)
	}
	now := time.UnixMilli(f.w.nowMs.Load()).UTC()
	u := identity.User{
		ID: identity.NewID(), Name: na.Profile.Name, AvatarURL: na.Profile.PictureURL, Role: identity.RoleMember,
		Status: identity.StatusActive, Kind: identity.UserKindHuman, ManagedByTenantID: na.TenantID, SetUpAtMs: now.UnixMilli(),
		CreatedAt: now, UpdatedAt: now,
	}
	if err := f.w.users.Insert(ctx, u); err != nil {
		return nil, err
	}
	for _, n := range na.Names {
		if _, err := f.w.put(ctx, u.ID, n, identity.ForSignIn); err != nil {
			return nil, err
		}
	}
	if f.w.makeRefuses != nil {
		return nil, f.w.makeRefuses
	}
	return &u, nil
}

func (f finishAccounts) Add(ctx context.Context, userID string, n identity.Name, use string) (identity.Identifier, error) {
	return f.w.put(ctx, userID, n, use)
}

type finishNames struct {
	Names
	w *finishWorld
}

func (f finishNames) Typed(_ context.Context, _, typed string) (identity.Name, error) {
	return olderAddress(typed), nil
}

func (f finishNames) Kept(_ context.Context, n identity.Name) ([]identity.Name, error) {
	return f.w.forms(n), nil
}

func (f finishNames) Current(_ context.Context, n identity.Name) (identity.Name, error) {
	if main := f.w.joined[n.Domain]; main != "" {
		mailbox, _, _ := strings.Cut(n.Value, "@")
		n.Value = mailbox + "@" + main
	}
	return n, nil
}

func (finishNames) KeptForNobody(context.Context, identity.Name) (*identity.KeptAddress, error) {
	return nil, nil
}

func (f finishNames) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	return f.w.ids.Of(ctx, userID)
}

func (f finishNames) Answers(ctx context.Context, userID string) ([]string, error) {
	u, err := f.w.users.Get(ctx, userID)
	if err != nil {
		return nil, err
	}
	ways := slices.Clone(f.w.answers[userID])
	if u != nil && u.PasswordHash != "" {
		ways = append(ways, identity.WayPassword)
	}
	return ways, nil
}

func (f finishNames) Proved(ctx context.Context, identifierID string, atMs int64) error {
	live, err := f.w.ids.Prove(ctx, identifierID, atMs, atMs)
	if err == nil && !live {
		return identity.Refuse(connect.CodeNotFound, refusal.IdentifierUnknown, "There is no such name.")
	}
	return err
}

func (f finishNames) Wrong(ctx context.Context, userID string) error {
	now := f.w.nowMs.Load()
	_, err := f.w.users.CountWrong(ctx, userID, 3, now+900_000, now)
	return err
}

func (f finishNames) Right(ctx context.Context, userID string) error {
	return f.w.users.ClearWrong(ctx, userID)
}

func (f finishNames) User(ctx context.Context, userID string) (*identity.User, error) {
	return f.w.users.Get(ctx, userID)
}

func (f finishNames) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if !store.Inside(ctx) {
		return nil, errors.New(finishInside)
	}
	return f.w.users.Lock(ctx, userIDs...)
}

func (f finishNames) ChangeTicket(_ context.Context, u *identity.User, proved []identity.SessionProof, secondStep bool) (string, error) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	ticket := fmt.Sprintf("ticket for %s with %v and one more step %t", u.ID, olderWaysOf(proved), secondStep)
	f.w.tickets = append(f.w.tickets, ticket)
	return ticket, nil
}

type finishSessions struct {
	identity.Sessions
	w *finishWorld
}

func (f finishSessions) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	if !store.Inside(ctx) {
		return identity.SignedIn{}, errors.New(finishInside)
	}
	if f.w.openRefuses != nil {
		return identity.SignedIn{}, f.w.openRefuses
	}
	in := finishOpened(n.UserID, "session-"+identity.NewID())
	in.NewAccount, in.TenantID = n.NewAccount, n.TenantID
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	f.w.whose[in.SID] = n.UserID
	store.After(ctx, func(context.Context) {
		f.w.mu.Lock()
		defer f.w.mu.Unlock()
		f.w.opened[in.SID] = n
	})
	return in, nil
}

func (f finishSessions) Add(ctx context.Context, sid string, proved []identity.SessionProof, tenantID string) (identity.Token, error) {
	if !store.Inside(ctx) {
		return identity.Token{}, errors.New(finishInside)
	}
	if err := f.w.open(sid); err != nil {
		return identity.Token{}, err
	}
	store.After(ctx, func(context.Context) {
		f.w.mu.Lock()
		defer f.w.mu.Unlock()
		f.w.added[sid] = append(f.w.added[sid], proved...)
	})
	opens := identity.OpensAccount
	if tenantID != "" {
		opens = identity.OpensTenants
	}
	return identity.Token{AccessToken: "access-" + identity.NewID(), ExpiresIn: 300, TenantID: tenantID, Opens: opens}, nil
}

func (f finishSessions) Own(_ context.Context, sid string, recent bool) (identity.Missing, error) {
	if recent {
		return f.w.sessionOld[sid], nil
	}
	return f.w.sessionOwn[sid], nil
}

func finishOpened(userID, sid string) identity.SignedIn {
	return identity.SignedIn{
		UserID: userID, SID: sid, AccessToken: "access-" + identity.NewID(), RefreshToken: "refresh-" + identity.NewID(),
		ExpiresIn: 300, Opens: identity.OpensAccount,
	}
}

// open refuses a session that ended.
func (w *finishWorld) open(sid string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.whose[sid] == "" || w.ended[sid] {
		return identity.Refuse(connect.CodeUnauthenticated, refusal.SessionEnded, "Sign in again.")
	}
	return nil
}

type finishReach struct {
	Reach
	w *finishWorld
}

func (f finishReach) Again(_ context.Context, sid string) (identity.SignedIn, error) {
	if err := f.w.open(sid); err != nil {
		return identity.SignedIn{}, err
	}
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	return finishOpened(f.w.whose[sid], sid), nil
}

func (f finishReach) Would(_ context.Context, userID string, proved []identity.SessionProof, _ string) (own, company identity.Missing, heldBy string, err error) {
	for _, step := range f.w.own[userID] {
		if !slices.ContainsFunc(step, func(n identity.Need) bool {
			return slices.ContainsFunc(proved, func(p identity.SessionProof) bool {
				return p.Way == n.Way && (n.IdentifierID == "" || n.IdentifierID == p.IdentifierID)
			})
		}) {
			own = append(own, step)
		}
	}
	return own, nil, f.w.heldBy[userID], nil
}

func (f finishReach) User(ctx context.Context, sid string) (*identity.User, error) {
	f.w.mu.Lock()
	userID := f.w.whose[sid]
	f.w.mu.Unlock()
	return f.w.users.Get(ctx, userID)
}

type finishRules struct {
	identity.Rules
	w *finishWorld
}

func (f finishRules) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	return f.w.controllers[domain], nil
}

func (f finishRules) PeopleElsewhere(_ context.Context, tenantID string) (bool, error) {
	return f.w.elsewhere[tenantID], nil
}

type finishMembers struct {
	identity.Members
	w *finishWorld
}

func (f finishMembers) Join(ctx context.Context, p identity.NewPlace) (identity.TenantMembership, error) {
	value, err := f.w.held(ctx, p.UserID, p.IdentifierID)
	if err != nil {
		return identity.TenantMembership{}, err
	}
	err = f.w.note(ctx, "joined %s as %s by %s with %s", p.TenantID, p.Role, p.Source, value)
	return identity.TenantMembership{TenantID: p.TenantID, UserID: p.UserID, IdentifierID: p.IdentifierID}, err
}

type finishInvitations struct {
	identity.Invitations
	w *finishWorld
}

func (f finishInvitations) Waits(_ context.Context, n identity.Name) (bool, error) {
	return f.w.invited[n.Value], nil
}

func (f finishInvitations) Brings(_ context.Context, n identity.Name) (bool, error) {
	return f.w.brings[n.Value], nil
}

func (f finishInvitations) Accept(ctx context.Context, id, userID, identifierID string) (identity.TenantMembership, error) {
	tenantID, ok := f.w.invitations[id]
	if !ok {
		return identity.TenantMembership{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.InvitationNotOpen, "It is over.")
	}
	value, err := f.w.held(ctx, userID, identifierID)
	if err != nil {
		return identity.TenantMembership{}, err
	}
	err = f.w.note(ctx, "accepted %s with %s", id, value)
	return identity.TenantMembership{TenantID: tenantID, UserID: userID, IdentifierID: identifierID}, err
}

type finishConnections struct {
	identity.Connections
	w *finishWorld
}

func (f finishConnections) Of(_ context.Context, tenantID string) ([]identity.SignInConnection, error) {
	return f.w.connections[tenantID], nil
}

func (f finishConnections) For(_ context.Context, domain string) (*identity.SignInConnection, error) {
	c := f.w.controllers[domain]
	if c == nil {
		return nil, nil
	}
	for _, row := range f.w.connections[c.TenantID] {
		if row.State == connectionOn {
			return &row, nil
		}
	}
	return nil, nil
}

type finishOwnSignIns struct{ w *finishWorld }

func (f finishOwnSignIns) ProviderSince(_ context.Context, connectionID string) (int64, error) {
	return f.w.since[connectionID], nil
}

type finishPlaces struct{ w *finishWorld }

func finishPlace(tenantID, userID string) string { return tenantID + " " + userID }

func (f finishPlaces) Place(_ context.Context, tenantID, userID string) (*identity.TenantMembership, error) {
	if place, ok := f.w.places[finishPlace(tenantID, userID)]; ok {
		return &place, nil
	}
	return nil, nil
}

func (f finishPlaces) Removed(_ context.Context, tenantID, userID string) (bool, error) {
	return f.w.out[finishPlace(tenantID, userID)], nil
}

type finishAttached struct {
	identity.Attaching
	w *finishWorld
}

func (f finishAttached) Accounts(_ context.Context, projectID, kind, value string) ([]identity.AttachedLogin, error) {
	var logins []identity.AttachedLogin
	for _, login := range f.w.attached {
		if login.ProjectID == projectID && login.Kind == kind && login.Value == value {
			logins = append(logins, login)
		}
	}
	return logins, nil
}

type finishWaiting struct {
	identity.Waiting
	w *finishWorld
}

func (f finishWaiting) Waits(_ context.Context, n identity.Name) (bool, error) {
	return f.w.waiting[n.Value], nil
}

func (f finishWaiting) Arrived(ctx context.Context, tenantID string, n identity.Name) error {
	return f.w.note(ctx, "arrived at %s: %s", tenantID, n.Value)
}

type finishLeaving struct {
	identity.Leaving
	w *finishWorld
}

// Names takes the names from whoever holds them, ends their proofs, and gives each to the joiner who waits for it.
func (f finishLeaving) Names(ctx context.Context, tenantID, reason, by string, names ...identity.Name) (identity.Taken, error) {
	now := f.w.nowMs.Load()
	holders, err := f.w.ids.Holders(ctx, names, true)
	if err != nil {
		return identity.Taken{}, err
	}
	ids := make([]string, len(holders))
	for i, h := range holders {
		ids[i] = h.ID
	}
	if _, err := f.w.ids.End(ctx, ids, reason, tenantID, now); err != nil {
		return identity.Taken{}, err
	}
	if _, err := f.w.rows.Void(ctx, identity.ProjectOf(ctx).ID, names, now); err != nil {
		return identity.Taken{}, err
	}
	for _, n := range names {
		if err := f.w.note(ctx, "took %s for %s, as %s by %s", n.Value, tenantID, reason, by); err != nil {
			return identity.Taken{}, err
		}
		joinerID, ok := f.w.joiners[n.Value]
		if !ok {
			continue
		}
		if _, err := f.w.put(ctx, joinerID, n, identity.ForSignIn); err != nil {
			return identity.Taken{}, err
		}
	}
	return identity.Taken{Addresses: len(ids)}, nil
}

type finishGuardians struct {
	identity.Guardians
	w *finishWorld
}

func (f finishGuardians) HasGuardian(_ context.Context, userID string) (bool, error) {
	return f.w.guarded[userID], nil
}

type finishOffers struct{}

func (finishOffers) Steps(_ context.Context, _ string, missing identity.Missing) ([]identity.Step, error) {
	steps := make([]identity.Step, len(missing))
	for i, needs := range missing {
		for _, n := range needs {
			steps[i] = append(steps[i], identity.Option{Need: n, Shown: "option for " + n.Way})
		}
	}
	return steps, nil
}

// finishStep is what finishOffers makes of ways that name nothing beside themselves.
func finishStep(ways ...string) identity.Step {
	step := make(identity.Step, len(ways))
	for i, way := range ways {
		step[i] = identity.Option{Need: identity.Need{Way: way}, Shown: "option for " + way}
	}
	return step
}

type finishLooks struct {
	identity.Looks
	w *finishWorld
}

func (f finishLooks) Shown(_ context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error) {
	shown := make(map[string]identity.ShownTenant, len(tenantIDs))
	for _, id := range tenantIDs {
		shown[id] = f.w.shown[id]
	}
	return shown, nil
}

type finishEvents struct {
	identity.Events
	w *finishWorld
}

// Audit keeps the lines, and those written in a transaction once that is committed: a wrong answer has its line also
// where everything else is undone.
func (f finishEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	keep := func(context.Context) {
		f.w.mu.Lock()
		defer f.w.mu.Unlock()
		f.w.audited = append(f.w.audited, lines...)
	}
	if store.Inside(ctx) {
		store.After(ctx, keep)
		return nil
	}
	keep(ctx)
	return nil
}

type finishLanguages struct {
	identity.Languages
	w *finishWorld
}

func (f finishLanguages) Heard(ctx context.Context, _, language string) error {
	return f.w.note(ctx, "heard %s", language)
}

type finishCodes struct{ w *finishWorld }

func (f finishCodes) Would(_ context.Context, st identity.Start, _ identity.Name) (identity.CodeSent, error) {
	return identity.CodeSent{}, f.w.off[st.Way]
}

type finishSetUp struct{ w *finishWorld }

func (f finishSetUp) SetUpByProof(ctx context.Context, userID string, n identity.Name) (bool, error) {
	if !store.Inside(ctx) {
		return false, errors.New(finishInside)
	}
	u, err := f.w.users.Get(ctx, userID)
	if err != nil {
		return false, err
	}
	if u.Status != identity.StatusInvited || f.w.setsUp[userID] == "" || !n.Names(f.w.setsUp[userID]) {
		return false, nil
	}
	if _, ok, err := f.w.users.SetUp(ctx, userID, "", "", u.SetupEpoch, f.w.nowMs.Load()); err != nil || !ok {
		return false, errors.Join(err, errors.New("the account did not wait"))
	}
	return true, f.w.note(ctx, "set up by %s", n.Kind)
}

type finishAccess struct{ w *finishWorld }

func (f finishAccess) SignIn(_ context.Context, n identity.Name) error {
	f.w.lists("in: " + n.Value)
	if f.w.keptOut[n.Value] {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProjectAccessDenied, "Not here.")
	}
	return nil
}

func (f finishAccess) SignUp(_ context.Context, n identity.Name, invited bool) error {
	f.w.lists("up: " + n.Value)
	if f.w.invitedOnly && !invited {
		return identity.Refuse(connect.CodePermissionDenied, refusal.SignUpByInvitationOnly, "Not without an invitation.")
	}
	return nil
}

// finishProver checks the answers of one way. A code is right for the name its proof was begun for, and a password for
// the account that holds that name or was asked for. What every other answer proves, a test says.
type finishProver struct {
	w   *finishWorld
	way string
}

func (p finishProver) Way() string { return p.way }

func (p finishProver) Ask(_ context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	if st.UserID != "" {
		a.Challenge = finishAsks(st.UserID)
	}
	return identity.Asked{Attempt: a}, p.w.off[p.way]
}

func (p finishProver) Check(ctx context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	if store.Inside(ctx) {
		return identity.Proven{}, errOlderInside
	}
	if err := p.w.down[p.way]; err != nil {
		return identity.Proven{}, err
	}
	switch p.way {
	case identity.WayEmailCode, identity.WayPhoneCode:
		if answer.Code != olderCode && answer.LinkSecret != "link-"+a.ID {
			return identity.Proven{}, refused(refusal.ProofAnswerWrong)
		}
		n := identity.Name{Kind: a.Kind, Value: a.Value}
		if a.Kind == identity.KindEmail {
			n = olderAddress(a.Value)
		}
		return identity.Proven{Way: p.way, Names: []identity.Name{n}}, nil
	case identity.WayPassword:
		return p.password(ctx, a, answer.Password)
	}
	proven, ok := p.w.right[finishAnswer(p.way, answer)]
	if !ok {
		return identity.Proven{}, refused(refusal.ProofAnswerWrong)
	}
	proven.Way = p.way
	return proven, nil
}

func (p finishProver) password(ctx context.Context, a identity.ProofAttempt, password string) (identity.Proven, error) {
	var userID string
	if err := json.Unmarshal(a.Challenge, &userID); err != nil {
		holders, err := p.w.ids.Holders(ctx, []identity.Name{{Kind: a.Kind, Value: a.Value, Source: a.Source}}, false)
		if err != nil {
			return identity.Proven{}, err
		}
		if len(holders) == 0 {
			return identity.Proven{}, refused(refusal.ProofAnswerWrong)
		}
		userID = holders[0].UserID
	}
	u, err := p.w.users.Get(ctx, userID)
	if err != nil {
		return identity.Proven{}, err
	}
	if u == nil || u.PasswordHash != olderHash(password) {
		return identity.Proven{}, identity.Refuse(connect.CodeUnauthenticated, refusal.ProofAnswerWrong, "It is wrong.").OnAccounts(userID)
	}
	return identity.Proven{Way: p.way, UserID: userID}, nil
}

// finishAsks is what a password's proof has to match where the account is known.
func finishAsks(userID string) json.RawMessage { return json.RawMessage(`"` + userID + `"`) }

// finishAnswer is the key of an answer in finishWorld.right.
func finishAnswer(way string, answer identity.Answer) string {
	code := cmp.Or(answer.Code, answer.PasskeyJSON, answer.IDToken)
	if answer.Redirect != nil {
		code = answer.Redirect.Code
	}
	return way + " " + code
}

// finishCompany says that a company runs a domain since a time.
func finishCompany(tenantID, domain string, sinceMs int64) *identity.Controller {
	return &identity.Controller{TenantID: tenantID, DomainID: "domain-" + domain, Domain: domain, VerifiedAtMs: sinceMs}
}

func finishNumber(number string) identity.Name {
	return identity.Name{Kind: identity.KindPhone, Value: number}
}

func finishAtProvider(id string) identity.Name {
	return identity.Name{Kind: identity.KindProvider, Value: id, Source: "google"}
}

// The proofs these tests begin, each before its answer.

func finishByCode(address string) identity.ProofAttempt {
	return identity.ProofAttempt{Way: identity.WayEmailCode, Kind: identity.KindEmail, Value: address}
}

func finishByPhone(number string) identity.ProofAttempt {
	return identity.ProofAttempt{Way: identity.WayPhoneCode, Kind: identity.KindPhone, Value: number}
}

func finishByPassword(address string) identity.ProofAttempt {
	return identity.ProofAttempt{Way: identity.WayPassword, Kind: identity.KindEmail, Value: address}
}

func finishByProvider() identity.ProofAttempt {
	return identity.ProofAttempt{Way: identity.WayProvider, Kind: identity.KindProvider, Source: "google"}
}

func finishByCompany() identity.ProofAttempt {
	return identity.ProofAttempt{Way: identity.WayCompany, Kind: identity.KindCompany, Source: "connection-1"}
}

func finishByKey() identity.ProofAttempt { return identity.ProofAttempt{Way: identity.WayPasskey} }

// finishAfter is the step after another one, in the account that one showed.
func finishAfter(id, way, userID string) identity.ProofAttempt {
	return identity.ProofAttempt{Way: way, UserID: userID, AfterAttemptID: id}
}

// finishWith is a proof begun with an invitation.
func finishWith(invitationID string, a identity.ProofAttempt) identity.ProofAttempt {
	a.Challenge = json.RawMessage(`{"invitation_id":"` + invitationID + `"}`)
	return a
}

// finishFor is a proof begun in a session, for the session or for one call.
func finishFor(use, userID, sid string, a identity.ProofAttempt) identity.ProofAttempt {
	a.Use, a.UserID, a.SID = use, userID, sid
	return a
}

// The answers these tests give.

func finishCode(id string) Finish {
	return Finish{ProofID: id, Answer: identity.Answer{Code: olderCode}}
}

func finishPassword(id string) Finish {
	return Finish{ProofID: id, Answer: identity.Answer{Password: olderPassword}}
}

func finishRedirect(id string) Finish {
	return Finish{ProofID: id, Answer: identity.Answer{Redirect: &identity.Redirect{Code: "code-1", State: "state-1"}}}
}

// finishSignedIn finishes a proof that has to open an account, and returns the session with what it was opened with.
func finishSignedIn(ctx context.Context, t *testing.T, s *Service, w *finishWorld, f Finish) (identity.SignedIn, identity.NewSession) {
	t.Helper()
	r, err := s.FinishProof(ctx, f)
	require.NoError(t, err)
	require.NotNil(t, r.SignedIn)
	require.NotNil(t, r.User)
	assert.Equal(t, r.SignedIn.UserID, r.User.ID)
	opened, ok := w.session(r.SignedIn.SID)
	require.True(t, ok)
	assert.Equal(t, r.SignedIn.UserID, opened.UserID)
	return *r.SignedIn, opened
}

func TestFinishProofForEachWay(t *testing.T) {
	t.Parallel()
	provider, company := finishAtProvider("sub-1"), identity.Name{Kind: identity.KindCompany, Value: "sub-1", Source: "connection-1"}
	tests := []struct {
		name   string
		begun  identity.ProofAttempt
		answer func(id string) identity.Answer
	}{
		{"a code mailed to an address", finishByCode(finishAlice), func(string) identity.Answer { return identity.Answer{Code: olderCode} }},
		{"the link in that mail", finishByCode(finishAlice), func(id string) identity.Answer { return identity.Answer{LinkSecret: "link-" + id} }},
		{"a code sent to a phone", finishByPhone(finishPhone), func(string) identity.Answer { return identity.Answer{Code: olderCode} }},
		{"a password", finishByPassword(finishAlice), func(string) identity.Answer { return identity.Answer{Password: olderPassword} }},
		{"a passkey", finishByKey(), func(string) identity.Answer { return identity.Answer{PasskeyJSON: finishKey} }},
		{"a provider's page", finishByProvider(), func(string) identity.Answer {
			return identity.Answer{Redirect: &identity.Redirect{Code: "code-1", State: "state-1"}}
		}},
		{"a provider's kit in a phone app", finishByProvider(), func(string) identity.Answer { return identity.Answer{IDToken: "token-1"} }},
		{"a company's own sign-in", finishByCompany(), func(string) identity.Answer {
			return identity.Answer{Redirect: &identity.Redirect{SAMLResponse: "response", Code: "code-1"}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := finishService(t)
			alice := w.person(ctx, t, olderAddress(finishAlice), finishNumber(finishPhone), provider, company)
			w.password(ctx, t, alice, false)
			w.right[identity.WayPasskey+" "+finishKey] = identity.Proven{UserID: alice, CredentialID: "key-1", TwoSteps: true}
			w.right[identity.WayProvider+" code-1"] = identity.Proven{Source: "google", Names: []identity.Name{provider}}
			w.right[identity.WayProvider+" token-1"] = identity.Proven{Source: "google", Names: []identity.Name{provider}}
			w.right[identity.WayCompany+" code-1"] = identity.Proven{Source: "connection-1", Names: []identity.Name{company}}
			id := w.begins(ctx, t, tt.begun)

			r, err := s.FinishProof(ctx, Finish{ProofID: id, Answer: tt.answer(id)})
			require.NoError(t, err)
			require.NotNil(t, r.SignedIn)
			assert.Equal(t, id, r.ProofID)
			assert.Equal(t, alice, r.SignedIn.UserID)
			require.NotNil(t, r.User)
			assert.Equal(t, alice, r.User.ID)
			assert.Nil(t, r.Next)
			assert.Nil(t, r.Proved)
			assert.Nil(t, r.Unheld)
			assert.Nil(t, r.Pick)

			opened, ok := w.session(r.SignedIn.SID)
			require.True(t, ok)
			assert.Equal(t, []string{tt.begun.Way}, olderWaysOf(opened.Proved))
			assert.False(t, opened.NewAccount)
			used := w.attempt(ctx, t, id)
			assert.Equal(t, w.nowMs.Load(), used.UsedAtMs)
			assert.Equal(t, r.SignedIn.SID, used.SID)
			assert.Equal(t, alice, used.UserID)
			assert.Equal(t, []map[string]any{{
				"way": tt.begun.Way, "use": identity.ProofSignIn, "attempt_id": id,
				"outcome": "signed_in", "sid": r.SignedIn.SID, "user_id": alice,
			}}, w.told())
			assert.Equal(t, 1, w.people(ctx, t))
		})
	}
}

func TestFinishProofWithStart(t *testing.T) {
	t.Parallel()
	start := func(way string) *identity.Start {
		return &identity.Start{Use: identity.ProofSignIn, Way: way, Address: finishAlice}
	}

	t.Run("a password begins and finishes in one call", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.password(ctx, t, alice, false)

		r, err := s.FinishProof(ctx, Finish{Start: start(identity.WayPassword), Answer: identity.Answer{Password: olderPassword}})
		require.NoError(t, err)
		require.NotNil(t, r.SignedIn)
		assert.Equal(t, alice, r.SignedIn.UserID)
		assert.Equal(t, r.SignedIn.SID, w.attempt(ctx, t, r.ProofID).SID)
	})

	t.Run("the step after it names the proof that the call began", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.password(ctx, t, alice, false)
		w.answers[alice] = []string{identity.WayAuthenticator}
		w.right[identity.WayAuthenticator+" 111111"] = identity.Proven{UserID: alice, CodeStep: 7}

		first, err := s.FinishProof(ctx, Finish{Start: start(identity.WayPassword), Answer: identity.Answer{Password: olderPassword}})
		require.NoError(t, err)
		require.NotNil(t, first.Next)
		assert.Equal(t, first.ProofID, first.Next.ProofID)

		second := w.begins(ctx, t, finishAfter(first.ProofID, identity.WayAuthenticator, alice))
		_, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: second, Answer: identity.Answer{Code: "111111"}})
		assert.Equal(t, []string{identity.WayPassword, identity.WayAuthenticator}, olderWaysOf(opened.Proved))
	})

	for name, f := range map[string]Finish{
		"no other way begins like that": {Start: start(identity.WayEmailCode), Answer: identity.Answer{Code: olderCode}},
		"a proof beside it": {
			ProofID: "proof-1", Start: start(identity.WayPassword), Answer: identity.Answer{Password: olderPassword},
		},
		"neither a proof nor a start": {Answer: identity.Answer{Code: olderCode}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := finishService(t)
			_, err := s.FinishProof(ctx, f)
			olderRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
			assert.Empty(t, w.told())
		})
	}
}

func TestFinishProofOnce(t *testing.T) {
	t.Parallel()

	t.Run("one answer sent twice at once opens one session", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		id := w.begins(ctx, t, finishByCode(finishAlice))

		var got [2]Result
		errs := olderTwice(func(i int) error {
			var err error
			got[i], err = s.FinishProof(ctx, finishCode(id))
			return err
		})
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		require.NotNil(t, got[0].SignedIn)
		require.NotNil(t, got[1].SignedIn)
		assert.Equal(t, got[0].SignedIn.SID, got[1].SignedIn.SID)
		assert.NotEqual(t, got[0].SignedIn.RefreshToken, got[1].SignedIn.RefreshToken)
		assert.Equal(t, 1, w.sessions())
		assert.Equal(t, 1, w.people(ctx, t))
		assert.Zero(t, w.attempt(ctx, t, id).WrongAnswers)
	})

	t.Run("a wrong answer after the right one ends nothing", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		id := w.begins(ctx, t, finishByCode(finishAlice))
		in, _ := finishSignedIn(ctx, t, s, w, finishCode(id))

		_, err := s.FinishProof(ctx, Finish{ProofID: id, Answer: identity.Answer{Code: "000000"}})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)

		again, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		assert.Equal(t, in.SID, again.SignedIn.SID)
	})
}

func TestLoad(t *testing.T) {
	t.Parallel()
	s, w, ctx := finishService(t)
	alice := w.person(ctx, t, olderAddress(finishAlice))
	sid, other := w.sits(alice), w.sits(alice)
	mine, elsewhere := finishAs(ctx, alice, sid), finishIn(storetest.Project(t, w.db))
	now := w.nowMs.Load()
	put := func(use string, change func(*identity.ProofAttempt)) string {
		a := finishByCode(finishAlice)
		a.ID, a.ProjectID, a.Use, a.Challenge = identity.NewID(), identity.ProjectOf(ctx).ID, use, json.RawMessage(`{}`)
		a.CreatedAtMs, a.ExpiresAtMs = now-1000, now+1
		if use != identity.ProofSignIn {
			a.UserID, a.SID = alice, sid
		}
		change(&a)
		require.NoError(t, w.rows.Insert(ctx, a))
		return a.ID
	}
	as := func(*identity.ProofAttempt) {}
	ranOut := func(a *identity.ProofAttempt) { a.ExpiresAtMs = now }

	tests := []struct {
		name string
		ctx  context.Context
		id   string
		want refusal.Reason
	}{
		{"open, a millisecond before it runs out", ctx, put(identity.ProofSignIn, as), ""},
		{"a sign-in begun by somebody who is signed in", mine, put(identity.ProofSignIn, as), ""},
		{"for the session that began it", mine, put(identity.ProofSession, as), ""},
		{"for one call of the session that began it", mine, put(identity.ProofOneCall, as), ""},
		{"used, though its time is over", ctx, put(identity.ProofSignIn, func(a *identity.ProofAttempt) {
			a.ProvedAtMs, a.UsedAtMs, a.ExpiresAtMs = now-500, now-500, now-100
		}), ""},
		{"run out", ctx, put(identity.ProofSignIn, ranOut), refusal.ProofExpired},
		{"ended by its last wrong answer", ctx, put(identity.ProofSignIn, func(a *identity.ProofAttempt) {
			a.WrongAnswers, a.ExpiresAtMs = w.limits.CodeTries, now
		}), refusal.ProofOutOfTries},
		{"proved and run out", ctx, put(identity.ProofSignIn, func(a *identity.ProofAttempt) {
			a.ProvedAtMs, a.ExpiresAtMs = now-500, now
		}), refusal.ProofExpired},
		{"another session's", finishAs(ctx, alice, other), put(identity.ProofSession, as), refusal.ProofOfAnotherSession},
		{"a call's, asked for by nobody signed in", ctx, put(identity.ProofOneCall, as), refusal.ProofOfAnotherSession},
		{"of a session that is not written down", ctx, put(identity.ProofSession, func(a *identity.ProofAttempt) { a.SID = "" }), refusal.ProofOfAnotherSession},
		{"another session's that ran out too", ctx, put(identity.ProofSession, ranOut), refusal.ProofOfAnotherSession},
		{"another project's", elsewhere, put(identity.ProofSignIn, as), refusal.ProofNotFound},
		{"none", ctx, "proof-none", refusal.ProofNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, err := s.load(tt.ctx, tt.id)
			if tt.want != "" {
				olderRefused(t, err, connect.CodeUnauthenticated, tt.want)
				assert.Empty(t, a)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.id, a.ID)
		})
	}
}

func TestAnswerRightOnce(t *testing.T) {
	t.Parallel()

	t.Run("what a right answer proved is kept, and what it had to match is not", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.answers[alice] = []string{identity.WayAuthenticator}
		a := finishByCode(finishAlice)
		a.Challenge = json.RawMessage(`{"asked":{"nonce":"nonce-1"}}`)
		id := w.begins(ctx, t, a)
		w.nowMs.Add(5000)

		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Next)
		proved := w.attempt(ctx, t, id)
		assert.Equal(t, w.nowMs.Load(), proved.ProvedAtMs)
		assert.Equal(t, w.nowMs.Load()+900_000, proved.ExpiresAtMs, "a proved one has the time of a finished proof")
		assert.Zero(t, proved.UsedAtMs)
		k, err := read(proved)
		require.NoError(t, err)
		assert.Empty(t, k.Asked)
		assert.Equal(t, digestOf(id, identity.Answer{Code: olderCode}), k.AnswerSHA256)
		assert.Equal(t, []identity.Name{olderAddress(finishAlice)}, k.Proven.Names)
	})

	t.Run("one authenticator code finishes one of two proofs at once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.answers[alice] = []string{identity.WayAuthenticator}
		w.right[identity.WayAuthenticator+" 111111"] = identity.Proven{UserID: alice, CodeStep: 7}
		var seconds [2]string
		for i := range seconds {
			first := w.begins(ctx, t, finishByCode(finishAlice))
			_, err := s.FinishProof(ctx, finishCode(first))
			require.NoError(t, err)
			seconds[i] = w.begins(ctx, t, finishAfter(first, identity.WayAuthenticator, alice))
		}

		errs := olderTwice(func(i int) error {
			_, err := s.FinishProof(ctx, Finish{ProofID: seconds[i], Answer: identity.Answer{Code: "111111"}})
			return err
		})
		require.NoError(t, errs[0])
		olderRefused(t, errs[1], connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.Equal(t, 1, w.sessions())
		assert.Equal(t, int32(1), w.attempt(ctx, t, seconds[0]).WrongAnswers+w.attempt(ctx, t, seconds[1]).WrongAnswers)
		assert.Equal(t, []refusal.Reason{refusal.ProofAnswerWrong}, w.refusals(t))
	})

	recovery := func(t *testing.T, spend func(ctx context.Context) error) (*Service, *finishWorld, context.Context, string) {
		t.Helper()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.answers[alice] = []string{identity.WayAuthenticator, identity.WayRecoveryCode}
		w.right[identity.WayRecoveryCode+" code-a"] = identity.Proven{UserID: alice, Spend: spend}
		first := w.begins(ctx, t, finishByCode(finishAlice))
		_, err := s.FinishProof(ctx, finishCode(first))
		require.NoError(t, err)
		return s, w, ctx, w.begins(ctx, t, finishAfter(first, identity.WayRecoveryCode, alice))
	}

	t.Run("a code that cannot be crossed off signs nobody in, and is no wrong answer", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id := recovery(t, func(context.Context) error { return errOlderDown })
		_, err := s.FinishProof(ctx, Finish{ProofID: id, Answer: identity.Answer{Code: "code-a"}})
		require.ErrorIs(t, err, errOlderDown)
		assert.Zero(t, w.sessions())
		assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
		assert.Zero(t, w.attempt(ctx, t, id).WrongAnswers)
	})

	t.Run("a code somebody used a moment before is a wrong answer", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id := recovery(t, func(context.Context) error { return refused(refusal.ProofAnswerWrong) })
		_, err := s.FinishProof(ctx, Finish{ProofID: id, Answer: identity.Answer{Code: "code-a"}})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.Zero(t, w.sessions())
		assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
		assert.Equal(t, int32(1), w.attempt(ctx, t, id).WrongAnswers)
	})

	t.Run("a code is crossed off in the transaction that finishes the proof", func(t *testing.T) {
		t.Parallel()
		spent := false
		s, w, ctx, id := recovery(t, func(ctx context.Context) error {
			if !store.Inside(ctx) {
				return errors.New(finishInside)
			}
			store.After(ctx, func(context.Context) { spent = true })
			return nil
		})
		_, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: id, Answer: identity.Answer{Code: "code-a"}})
		assert.Equal(t, []string{identity.WayEmailCode, identity.WayRecoveryCode}, olderWaysOf(opened.Proved))
		assert.True(t, spent)
	})
}

func TestAnswerWrong(t *testing.T) {
	t.Parallel()
	wrong := identity.Answer{Code: "000000"}

	t.Run("a wrong code is counted and says one thing", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		id := w.begins(ctx, t, finishByCode(finishAlice))
		_, err := s.FinishProof(ctx, Finish{ProofID: id, Answer: wrong})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.NotContains(t, err.Error(), finishAlice)
		assert.Equal(t, int32(1), w.attempt(ctx, t, id).WrongAnswers)
		assert.Equal(t, []refusal.Reason{refusal.ProofAnswerWrong}, w.refusals(t))
		assert.Zero(t, w.people(ctx, t))
		assert.Empty(t, w.told())

		_, opened := finishSignedIn(ctx, t, s, w, finishCode(id))
		assert.True(t, opened.NewAccount, "the right one still works after it")
	})

	t.Run("a wrong password counts against the account as well", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.password(ctx, t, alice, false)
		id := w.begins(ctx, t, finishByPassword(finishAlice))
		_, err := s.FinishProof(ctx, Finish{ProofID: id, Answer: identity.Answer{Password: "another one"}})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.Equal(t, 1, w.user(ctx, t, alice).FailedLoginCount)

		finishSignedIn(ctx, t, s, w, finishPassword(id))
		assert.Zero(t, w.user(ctx, t, alice).FailedLoginCount, "the right one clears the count")
	})

	t.Run("after the last try the right answer is too late", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		a := finishByCode(finishAlice)
		a.WrongAnswers = w.limits.CodeTries - 1
		id := w.begins(ctx, t, a)
		_, err := s.FinishProof(ctx, Finish{ProofID: id, Answer: wrong})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.Equal(t, []refusal.Reason{refusal.ProofOutOfTries}, w.refusals(t))

		_, err = s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofOutOfTries)
		assert.Zero(t, w.people(ctx, t))
	})

	t.Run("an address with too many wrong answers takes none by another proof", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		a := finishByCode(finishAlice)
		a.WrongAnswers = int32(w.limits.NameTries) //nolint:gosec // G115: a limit is a small number.
		w.begins(ctx, t, a)
		id := w.begins(ctx, t, finishByCode(finishAlice))
		_, err := s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofTooManyGuesses)
		assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
	})

	// Nobody guessed here, so nothing is counted and the proof stays open.
	uncounted := func(t *testing.T, change func(s *Service, w *finishWorld), f func(id string) Finish) error {
		t.Helper()
		s, w, ctx := finishService(t)
		id := w.begins(ctx, t, finishByCode(finishAlice))
		change(s, w)
		_, err := s.FinishProof(ctx, f(id))
		require.Error(t, err)
		assert.Zero(t, w.attempt(ctx, t, id).WrongAnswers)
		assert.Zero(t, w.attempt(ctx, t, id).ProvedAtMs)
		assert.Empty(t, w.refusals(t))
		return err
	}
	as := func(*Service, *finishWorld) {}

	t.Run("the part that checks is down", func(t *testing.T) {
		t.Parallel()
		err := uncounted(t, func(_ *Service, w *finishWorld) { w.down[identity.WayEmailCode] = errOlderDown }, finishCode)
		assert.ErrorIs(t, err, errOlderDown)
	})

	t.Run("no part checks this way", func(t *testing.T) {
		t.Parallel()
		err := uncounted(t, func(s *Service, _ *finishWorld) { delete(s.provers, identity.WayEmailCode) }, finishCode)
		var no *identity.Refusal
		assert.NotErrorAs(t, err, &no, "it is a fault of the server and not of the answer")
	})

	t.Run("the limits cannot be read", func(t *testing.T) {
		t.Parallel()
		err := uncounted(t, func(s *Service, _ *finishWorld) {
			s.Limits = func(context.Context) (Limits, error) { return Limits{}, errOlderDown }
		}, finishCode)
		assert.ErrorIs(t, err, errOlderDown)
	})

	for name, f := range map[string]Finish{
		"no answer":                          {},
		"the answer of another way":          {Answer: identity.Answer{Password: olderPassword}},
		"two answers":                        {Answer: identity.Answer{Code: olderCode, LinkSecret: "link"}},
		"a choice before the answer":         {Answer: identity.Answer{Code: olderCode}, PickUserID: "user-1"},
		"only that an account is to be made": {MakeAccount: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := uncounted(t, as, func(id string) Finish {
				f := f
				f.ProofID = id
				return f
			})
			olderRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
		})
	}
}

func TestAnswerRollsBackWhole(t *testing.T) {
	t.Parallel()
	for name, breaks := range map[string]func(w *finishWorld, err error){
		"the session cannot be opened": func(w *finishWorld, err error) { w.openRefuses = err },
		"the account cannot be made":   func(w *finishWorld, err error) { w.makeRefuses = err },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := finishService(t)
			a := finishByCode(finishAlice)
			a.Language = "de"
			id := w.begins(ctx, t, a)
			before := w.attempt(ctx, t, id)

			breaks(w, errOlderDown)
			_, err := s.FinishProof(ctx, finishCode(id))
			require.ErrorIs(t, err, errOlderDown)
			assert.Zero(t, w.people(ctx, t))
			assert.Zero(t, w.sessions())
			assert.Empty(t, w.did())
			assert.Equal(t, before, w.attempt(ctx, t, id), "the proof is as open as it was")
			assert.Empty(t, w.told())

			breaks(w, nil)
			in, opened := finishSignedIn(ctx, t, s, w, finishCode(id))
			assert.True(t, opened.NewAccount)
			assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, in.UserID))
		})
	}
}

func TestAgain(t *testing.T) {
	t.Parallel()

	t.Run("the same code gets the same session for a minute", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		id := w.begins(ctx, t, finishByCode(finishAlice))
		in, _ := finishSignedIn(ctx, t, s, w, finishCode(id))

		w.nowMs.Add(60_000)
		again, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		assert.Equal(t, id, again.ProofID)
		assert.Equal(t, in.SID, again.SignedIn.SID)
		assert.Equal(t, in.UserID, again.User.ID)
		assert.NotEqual(t, in.RefreshToken, again.SignedIn.RefreshToken)
		assert.Equal(t, 1, w.sessions())

		w.nowMs.Add(1)
		_, err = s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
	})

	t.Run("a session that ended is not opened again", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		id := w.begins(ctx, t, finishByCode(finishAlice))
		in, _ := finishSignedIn(ctx, t, s, w, finishCode(id))
		w.ends(in.SID)
		_, err := s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		assert.Equal(t, 1, w.sessions())
	})

	t.Run("a password is checked anew", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.password(ctx, t, alice, false)
		id := w.begins(ctx, t, finishByPassword(finishAlice))
		in, _ := finishSignedIn(ctx, t, s, w, finishPassword(id))

		again, err := s.FinishProof(ctx, finishPassword(id))
		require.NoError(t, err)
		assert.Equal(t, in.SID, again.SignedIn.SID)

		_, err = s.FinishProof(ctx, Finish{ProofID: id, Answer: identity.Answer{Password: "another one"}})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.Equal(t, 1, w.user(ctx, t, alice).FailedLoginCount, "it is a guess like any other")
	})

	t.Run("the account that was picked, and no other", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice, work := w.person(ctx, t, finishNumber(finishPhone)), w.person(ctx, t)
		w.attach(ctx, finishTenant, work, finishNumber(finishPhone))
		id := w.begins(ctx, t, finishByPhone(finishPhone))
		_, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		in, _ := finishSignedIn(ctx, t, s, w, Finish{ProofID: id, PickUserID: work})
		assert.Equal(t, work, in.UserID)

		again, err := s.FinishProof(ctx, Finish{ProofID: id, PickUserID: work})
		require.NoError(t, err)
		assert.Equal(t, in.SID, again.SignedIn.SID)

		_, err = s.FinishProof(ctx, Finish{ProofID: id, PickUserID: alice})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		_, err = s.FinishProof(ctx, Finish{ProofID: id, MakeAccount: true})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		assert.Equal(t, 1, w.sessions())
	})

	t.Run("the first step alone never gets the session of both", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.answers[alice] = []string{identity.WayAuthenticator}
		w.right[identity.WayAuthenticator+" 111111"] = identity.Proven{UserID: alice, CodeStep: 7}
		first := w.begins(ctx, t, finishByCode(finishAlice))
		_, err := s.FinishProof(ctx, finishCode(first))
		require.NoError(t, err)
		second := w.begins(ctx, t, finishAfter(first, identity.WayAuthenticator, alice))
		in, _ := finishSignedIn(ctx, t, s, w, Finish{ProofID: second, Answer: identity.Answer{Code: "111111"}})

		_, err = s.FinishProof(ctx, finishCode(first))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		again, err := s.FinishProof(ctx, Finish{ProofID: second, Answer: identity.Answer{Code: "111111"}})
		require.NoError(t, err)
		assert.Equal(t, in.SID, again.SignedIn.SID)
	})

	t.Run("a proof a call took answers nothing more", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		sid := w.sits(alice)
		ctx = finishAs(ctx, alice, sid)
		id := w.begins(ctx, t, finishFor(identity.ProofOneCall, alice, sid, finishByCode("new@example.com")))
		_, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			_, err := s.Take(ctx, id)
			return err
		}))
		_, err = s.FinishProof(ctx, finishCode(id))
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
	})
}

func TestSameAnswer(t *testing.T) {
	t.Parallel()
	s, w, ctx := finishService(t)
	alice := w.person(ctx, t, olderAddress(finishAlice))
	w.password(ctx, t, alice, false)
	bob := w.person(ctx, t, olderAddress("bob@acme.example"))
	require.NoError(t, w.users.SetPassword(ctx, bob, olderHash("the words of somebody else"), false, w.nowMs.Load()))

	proved := func(a identity.ProofAttempt, k kept, used bool) identity.ProofAttempt {
		id := w.begins(ctx, t, a)
		a = w.attempt(ctx, t, id)
		if k.AnswerSHA256 != nil {
			k.AnswerSHA256 = digestOf(id, identity.Answer{Code: olderCode})
		}
		challenge, err := json.Marshal(k)
		require.NoError(t, err)
		a.Challenge, a.ProvedAtMs = challenge, w.nowMs.Load()
		if used {
			a.UsedAtMs = w.nowMs.Load()
		}
		return a
	}
	answered := kept{AnswerSHA256: []byte{}}
	waits, used := proved(finishByCode(finishAlice), answered, false), proved(finishByCode(finishAlice), answered, true)
	unsaid := proved(finishByCode(finishAlice), kept{}, false)
	byPassword := finishByPassword(finishAlice)
	byPassword.UserID = alice
	typed := proved(byPassword, kept{}, true)

	tests := []struct {
		name string
		a    identity.ProofAttempt
		f    Finish
		same bool
	}{
		{"the code it was proved with", waits, Finish{Answer: identity.Answer{Code: olderCode}}, true},
		{"another code", waits, Finish{Answer: identity.Answer{Code: "000000"}}, false},
		{"the same letters as a link", waits, Finish{Answer: identity.Answer{LinkSecret: olderCode}}, false},
		{"the answer of another way", waits, Finish{Answer: identity.Answer{Password: olderPassword}}, false},
		{"a code where none is kept", unsaid, Finish{Answer: identity.Answer{Code: olderCode}}, false},
		{"no answer and a choice of account", waits, Finish{PickUserID: alice}, true},
		{"no answer and a choice again", used, Finish{PickUserID: alice}, true},
		{"no answer and a new account", waits, Finish{MakeAccount: true}, true},
		{"no answer and a new account again", used, Finish{MakeAccount: true}, false},
		{"a new account again, with its answer", used, Finish{MakeAccount: true, Answer: identity.Answer{Code: olderCode}}, true},
		{"nothing at all", waits, Finish{}, false},
		{"the password", typed, Finish{Answer: identity.Answer{Password: olderPassword}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			same, err := s.sameAnswer(ctx, tt.a, tt.f)
			require.NoError(t, err)
			assert.Equal(t, tt.same, same)
		})
	}

	t.Run("a password that another account has", func(t *testing.T) {
		t.Parallel()
		_, err := s.sameAnswer(ctx, typed, Finish{Answer: identity.Answer{Password: "the words of somebody else"}})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.Zero(t, w.user(ctx, t, bob).FailedLoginCount)
	})
}

func TestResume(t *testing.T) {
	t.Parallel()

	t.Run("make the account that was asked about", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.invited[finishAlice] = true
		id := w.begins(ctx, t, finishByCode(finishAlice))
		first, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, first.Unheld)
		assert.Zero(t, w.people(ctx, t))

		in, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: id, MakeAccount: true})
		assert.True(t, opened.NewAccount)
		assert.Equal(t, []string{"email " + finishAlice + " active"}, w.names(ctx, t, in.UserID))
	})

	// chooses proves a number that is a person's own and signs in to an account of a company too.
	chooses := func(t *testing.T) (s *Service, w *finishWorld, ctx context.Context, id, alice, work string) {
		t.Helper()
		s, w, ctx = finishService(t)
		alice, work = w.person(ctx, t, finishNumber(finishPhone)), w.person(ctx, t)
		w.attach(ctx, finishTenant, work, finishNumber(finishPhone))
		id = w.begins(ctx, t, finishByPhone(finishPhone))
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Pick)
		return s, w, ctx, id, alice, work
	}

	t.Run("pick one", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, alice, _ := chooses(t)
		in, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: id, PickUserID: alice})
		assert.Equal(t, alice, in.UserID)
		assert.Empty(t, opened.TenantID)
	})

	t.Run("one that was not listed, and then one that was", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, _, work := chooses(t)
		bob := w.person(ctx, t)
		_, err := s.FinishProof(ctx, Finish{ProofID: id, PickUserID: bob})
		olderRefused(t, err, connect.CodePermissionDenied, refusal.ProofAccountNotListed)
		assert.Zero(t, w.sessions())

		in, opened := finishSignedIn(ctx, t, s, w, Finish{ProofID: id, PickUserID: work})
		assert.Equal(t, work, in.UserID)
		assert.Equal(t, finishTenant, opened.TenantID)
	})

	t.Run("one of the company's that was switched off since", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, _, work := chooses(t)
		w.moves(ctx, t, work, identity.StatusDeactivated)
		_, err := s.FinishProof(ctx, Finish{ProofID: id, PickUserID: work})
		olderRefused(t, err, connect.CodePermissionDenied, refusal.ProofAccountNotListed)
	})

	t.Run("the person's own that was closed since", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, alice, _ := chooses(t)
		w.moves(ctx, t, alice, identity.StatusDeactivated)
		_, err := s.FinishProof(ctx, Finish{ProofID: id, PickUserID: alice})
		olderRefused(t, err, connect.CodePermissionDenied, refusal.AccountNotActive)
		assert.Zero(t, w.sessions())
	})

	t.Run("one the company's rule let the number open until a moment ago", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, _, work := chooses(t)
		w.attached = nil
		_, err := s.FinishProof(ctx, Finish{ProofID: id, PickUserID: work})
		olderRefused(t, err, connect.CodePermissionDenied, refusal.ProofAccountNotListed)
	})

	t.Run("the same answer again is asked the same", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, alice, work := chooses(t)
		w.nowMs.Add(120_000)
		r, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		require.NotNil(t, r.Pick)
		assert.Equal(t, w.attempt(ctx, t, id).ExpiresAtMs, r.Pick.UseBeforeMs, "asking again gives no more time")
		require.Len(t, r.Pick.Accounts, 2)
		assert.Equal(t, alice, r.Pick.Accounts[0].UserID)
		assert.Equal(t, work, r.Pick.Accounts[1].UserID)
	})

	t.Run("one choice sent twice at once opens one session", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, alice, _ := chooses(t)
		var got [2]Result
		errs := olderTwice(func(i int) error {
			var err error
			got[i], err = s.FinishProof(ctx, Finish{ProofID: id, PickUserID: alice})
			return err
		})
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		assert.Equal(t, got[0].SignedIn.SID, got[1].SignedIn.SID)
		assert.Equal(t, 1, w.sessions())
	})

	t.Run("two choices at once open one of the two", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, alice, work := chooses(t)
		errs := olderTwice(func(i int) error {
			_, err := s.FinishProof(ctx, Finish{ProofID: id, PickUserID: []string{alice, work}[i]})
			return err
		})
		require.NoError(t, errs[0])
		olderRefused(t, errs[1], connect.CodeUnauthenticated, refusal.ProofUsed)
		assert.Equal(t, 1, w.sessions())
	})

	t.Run("a step still missing is asked for again", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.answers[alice] = []string{identity.WayAuthenticator}
		id := w.begins(ctx, t, finishByCode(finishAlice))
		first, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		again, err := s.FinishProof(ctx, finishCode(id))
		require.NoError(t, err)
		assert.Equal(t, first, again)
		assert.Equal(t, &Next{ProofID: id, AnyOf: finishStep(identity.WayAuthenticator)}, again.Next)
	})

	t.Run("neither an answer nor a choice", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, _, _ := chooses(t)
		_, err := s.FinishProof(ctx, Finish{ProofID: id})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed)
		assert.Zero(t, w.sessions())
	})

	t.Run("too late", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, id, alice, _ := chooses(t)
		w.nowMs.Store(w.attempt(ctx, t, id).ExpiresAtMs)
		_, err := s.FinishProof(ctx, Finish{ProofID: id, PickUserID: alice})
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofExpired)
	})
}

func TestAStepBeforeHasToHold(t *testing.T) {
	t.Parallel()
	// steps proves an address whose account has an authenticator, and begins the step after it.
	steps := func(t *testing.T) (s *Service, w *finishWorld, ctx context.Context, first string, second Finish) {
		t.Helper()
		s, w, ctx = finishService(t)
		alice := w.person(ctx, t, olderAddress(finishAlice))
		w.answers[alice] = []string{identity.WayAuthenticator}
		w.right[identity.WayAuthenticator+" 111111"] = identity.Proven{UserID: alice, CodeStep: 7}
		first = w.begins(ctx, t, finishByCode(finishAlice))
		_, err := s.FinishProof(ctx, finishCode(first))
		require.NoError(t, err)
		id := w.begins(ctx, t, finishAfter(first, identity.WayAuthenticator, alice))
		return s, w, ctx, first, Finish{ProofID: id, Answer: identity.Answer{Code: "111111"}}
	}

	t.Run("it ran out while the next one waited", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, first, second := steps(t)
		w.exec(ctx, t, `UPDATE proof_attempts SET expires_at_ms = $2 WHERE id = $1`, first, w.nowMs.Load())
		_, err := s.FinishProof(ctx, second)
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound)
		assert.Zero(t, w.sessions())
		assert.Zero(t, w.attempt(ctx, t, second.ProofID).ProvedAtMs)
	})

	t.Run("it served something else meanwhile", func(t *testing.T) {
		t.Parallel()
		s, w, ctx, first, second := steps(t)
		used, err := w.rows.Use(ctx, identity.ProjectOf(ctx).ID, []string{first}, "", "session-1", w.nowMs.Load())
		require.NoError(t, err)
		require.Equal(t, 1, used)
		_, err = s.FinishProof(ctx, second)
		olderRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound)
		assert.Zero(t, w.sessions())
	})
}

func TestKeptNames(t *testing.T) {
	t.Parallel()
	digest := func(n identity.Name) []identity.Name {
		if n.KeyVersion != 0 {
			return []identity.Name{n}
		}
		var forms []identity.Name
		for _, version := range []int32{2, 1} {
			sum := sha256.Sum256(fmt.Appendf(nil, "%d %s", version, n.Value))
			forms = append(forms, identity.Name{
				Kind: n.Kind, Value: hex.EncodeToString(sum[:]), Domain: n.Domain, KeyVersion: version,
			})
		}
		forms[0].Before = forms[1].Value
		return forms
	}
	address := olderAddress(finishAlice)

	t.Run("as it is", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := finishService(t)
		names, err := s.keptNames(ctx, []identity.Name{finishAtProvider("sub-1"), address})
		require.NoError(t, err)
		assert.Equal(t, []identity.Name{finishAtProvider("sub-1"), address}, names)
	})

	t.Run("one still under the key from before is found, and stays there", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		forms := digest(address)
		alice := w.person(ctx, t, forms[1])
		w.forms = digest
		names, err := s.keptNames(ctx, []identity.Name{address})
		require.NoError(t, err)
		require.Equal(t, forms[:1], names)
		assert.Equal(t, []string{"email " + forms[1].Value + " active"}, w.names(ctx, t, alice), "reading a name moves nothing")
		holders, err := s.holdersOf(ctx, names)
		require.NoError(t, err)
		require.Len(t, holders, 1)
		require.NotNil(t, holders[0])
		assert.Equal(t, alice, holders[0].UserID)
	})

	t.Run("a name with no form is a fault", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := finishService(t)
		w.forms = func(identity.Name) []identity.Name { return nil }
		_, err := s.keptNames(ctx, []identity.Name{address})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), finishAlice)
	})
}

func TestAnswers(t *testing.T) {
	t.Parallel()
	fields := map[string]identity.Answer{
		"code":        {Code: olderCode},
		"password":    {Password: olderPassword},
		"passkey":     {PasskeyJSON: finishKey},
		"redirect":    {Redirect: &identity.Redirect{Code: "code-1"}},
		"id_token":    {IDToken: "token-1"},
		"link_secret": {LinkSecret: "link-1"},
	}
	for way, takes := range answeredBy {
		for field, answer := range fields {
			t.Run(way+" and "+field, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, slices.Contains(takes, field), answers(way, answer))
			})
		}
	}
	t.Run("a way there is not", func(t *testing.T) {
		t.Parallel()
		assert.False(t, answers("smoke", fields["code"]))
	})
	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		assert.False(t, answers(identity.WayEmailCode, identity.Answer{Code: olderCode, LinkSecret: "link-1"}))
	})
}

func TestServeRefusesAUseThereIsNot(t *testing.T) {
	t.Parallel()
	s, _, ctx := finishService(t)
	_, err := s.serve(ctx, []step{{attempt: identity.ProofAttempt{Use: "party"}}}, Finish{})
	require.Error(t, err)
	var no *identity.Refusal
	assert.NotErrorAs(t, err, &no)
}
