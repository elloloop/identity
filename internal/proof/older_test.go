package proof

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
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
	olderNow      = int64(1_800_000_000_000)
	olderCode     = "482913"
	olderPassword = "a long enough sentence"
	olderPage     = "https://app.example.com/welcome"
	olderProbes   = 3
)

const (
	olderDay  = 24 * int64(time.Hour/time.Millisecond)
	olderYear = 365 * olderDay
)

var (
	errOlderDown      = errors.New("the part is down")
	errOlderOutside   = errors.New("this is asked in the transaction of the call")
	errOlderInside    = errors.New("nothing waits for the outside inside a transaction")
	errOlderUnassured = errors.New("the app's word that a person is there is missing")
)

// olderWorld is what the older sign-ups find around them. Accounts and their names are rows of the test database, so
// what a transaction undoes is undone, and two calls at once meet as they do on a server. The rest is kept here, and
// what a transaction does to it counts once that is committed.
type olderWorld struct {
	db    *store.DB
	nowMs atomic.Int64
	logs  *observer.ObservedLogs

	// What a test sets before it begins.
	limits      Limits
	controller  *identity.Controller
	rulesDown   error
	bornNeeded  bool
	noMail      bool
	mailFails   bool
	digests     bool
	held        bool
	addressOnly bool
	// shared are the addresses the company "keeper" keeps for nobody.
	shared []string
	// listed are the only domains that may sign up, where there are any, and invited the addresses that may beside.
	listed      []string
	invited     []string
	openRefuses error
	// verifyRefuses is why no mail may go to a new address, and noRoom says that nothing more fits after an answer.
	verifyRefuses error
	noRoom        bool
	// closeFails and onIdle are for the sweep: accounts that cannot be closed, and what happens once they are listed.
	closeFails []string
	onIdle     func(ctx context.Context)
	// said is what the provider answers of a right code.
	said identity.Proven

	mu      sync.Mutex
	mails   []string
	audited []identity.AuditEvent
	opened  map[string]identity.NewSession
	// whose is the account of every session, also of one whose transaction is not over yet.
	whose  map[string]string
	added  map[string][]identity.SessionProof
	probed map[string]int
	hashed int
	begun  map[string]olderKey
	keys   []string
	// leftForLater counts what was left for after an answer.
	leftForLater int
}

// leaves does at once what is left for after an answer, and counts it, unless there is no room.
func (w *olderWorld) leaves(ctx context.Context, do func(context.Context)) bool {
	if w.noRoom {
		return false
	}
	w.mu.Lock()
	w.leftForLater++
	w.mu.Unlock()
	do(ctx)
	return true
}

// olderKey is a question a passkey was asked: the first of a new account, or one bound to an action.
type olderKey struct {
	userID, to string
	untilMs    int64
	used       bool
}

// olderService returns the service on the test database, in a project of its own, with every other part made by hand.
func olderService(t *testing.T) (*Service, *olderWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	core, logs := observer.New(zap.InfoLevel)
	w := &olderWorld{
		db: db, logs: logs,
		limits: Limits{
			CodeTries: 5, NameTries: 10, WindowMs: time.Hour.Milliseconds(),
			EmailAgainMs: time.Minute.Milliseconds(), PhoneAgainMs: time.Minute.Milliseconds(),
			PasswordSignUp: true, UsernameSignUp: true, PasskeySignUp: true, CodeSignUp: true, Anonymous: true, AnonymousKeptMs: 30 * olderDay,
		},
		opened: map[string]identity.NewSession{},
		whose:  map[string]string{},
		added:  map[string][]identity.SessionProof{},
		probed: map[string]int{},
		begun:  map[string]olderKey{},
	}
	w.nowMs.Store(olderNow)
	s := New(Deps{
		Log: zap.New(core), DB: db, Attempts: store.NewProofAttempts(db),
		Provers:  []identity.Prover{olderMailProver{w: w}, olderPasswordProver{w: w}, olderProviderProver{w: w}},
		Accounts: olderAccounts{w: w}, Names: olderNames{w: w}, Passwords: olderPasswords{w: w}, Keys: olderKeys{w: w},
		Sessions: olderSessions{w: w}, Reach: olderReach{w: w}, Rules: olderRules{w: w}, Invitations: olderInvitations{w: w},
		Attached: olderAttached{}, Waiting: olderWaiting{}, Guardians: olderGuardians{}, Events: olderEvents{w: w},
		Teller: olderTeller{w: w}, Languages: olderLanguages{}, Relay: olderRelay{w: w}, PublicMail: olderPublicMail{}, Codes: olderCodes{},
		Verifier: olderVerifier{w: w}, Access: olderAccess{w: w}, People: olderPeople{w: w},
		Limits: func(context.Context) (Limits, error) { return w.limits, nil },
		Later:  w.leaves,
	})
	s.now = w.nowMs.Load
	return s, w, olderWays(ctx)
}

// olderWays is ctx for its project with the settings these tests go by.
func olderWays(ctx context.Context) context.Context {
	return identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Look: startLook, Ways: identity.ProjectWays{
		Allowed:      []string{identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider},
		OwnAddresses: "any",
		Times:        identity.Times{ProofSeconds: 600, OneCallSeconds: 900, ReplaySeconds: 60, ProofKeptSeconds: 86400},
	}})
}

// olderBeside is ctx for another project, set like the first.
func olderBeside(t *testing.T, w *olderWorld) context.Context {
	t.Helper()
	return olderWays(storetest.Project(t, w.db))
}

// olderWithout is ctx for a project that does not let anybody prove by a way.
func olderWithout(ctx context.Context, way string) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways.Allowed = slices.DeleteFunc(slices.Clone(project.Ways.Allowed), func(w string) bool { return w == way })
	return identity.WithProject(ctx, project)
}

// olderFrom is ctx for a call without a session, from a network.
func olderFrom(ctx context.Context, network string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Network: network, Language: "de"})
}

// olderAs is ctx for a call of an account in a session of its own.
func olderAs(ctx context.Context, userID, sid, kind string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: sid, Language: "de",
		Claims: identity.Claims{Kind: kind, Opens: identity.OpensAccount},
	})
}

// olderRefused checks that an error is a refusal, and returns it.
func olderRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) identity.Refusal {
	t.Helper()
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	assert.Equal(t, reason, no.Reason)
	assert.Equal(t, code, no.Code)
	return *no
}

// olderTwice runs do twice at once and returns both errors, the one that is nil first.
func olderTwice(do func(i int) error) [2]error {
	var errs [2]error
	var ready, done sync.WaitGroup
	ready.Add(len(errs))
	for i := range errs {
		done.Go(func() {
			ready.Done()
			ready.Wait()
			errs[i] = do(i)
		})
	}
	done.Wait()
	if errs[0] != nil {
		errs[0], errs[1] = errs[1], errs[0]
	}
	return errs
}

// olderWaysOf are the ways of the proofs a session has.
func olderWaysOf(rows []identity.SessionProof) []string {
	ways := make([]string, len(rows))
	for i, row := range rows {
		ways[i] = row.Way
	}
	return ways
}

// olderAddress is an address as Names reads it.
func olderAddress(address string) identity.Name {
	_, domain, _ := strings.Cut(address, "@")
	return identity.Name{Kind: identity.KindEmail, Value: address, Address: address, Domain: domain}
}

// makes puts an account there that is older than the test, and returns its id.
func (w *olderWorld) makes(ctx context.Context, t *testing.T, na identity.NewAccount) string {
	t.Helper()
	var u *identity.User
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		u, err = olderAccounts{w: w}.Make(ctx, na)
		return err
	}))
	return u.ID
}

// users counts the accounts of ctx's project.
func (w *olderWorld) users(ctx context.Context, t *testing.T) int {
	t.Helper()
	var n int
	require.NoError(t, w.db.QueryRow(ctx, `SELECT count(*) FROM users WHERE project_id = $1`,
		identity.ProjectOf(ctx).ID).Scan(&n))
	return n
}

// attempts counts the proofs of a way in ctx's project.
func (w *olderWorld) attempts(ctx context.Context, t *testing.T, way string) int {
	t.Helper()
	var n int
	require.NoError(t, w.db.QueryRow(ctx, `SELECT count(*) FROM proof_attempts WHERE project_id = $1 AND way = $2`,
		identity.ProjectOf(ctx).ID, way).Scan(&n))
	return n
}

// attempt reads a proof that has to be there.
func (w *olderWorld) attempt(ctx context.Context, t *testing.T, id string) identity.ProofAttempt {
	t.Helper()
	a, err := store.NewProofAttempts(w.db).Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, a)
	return *a
}

// holder returns the account that holds a name, or an empty id.
func (w *olderWorld) holder(ctx context.Context, t *testing.T, n identity.Name) string {
	t.Helper()
	i, err := olderAccounts{w: w}.Holder(ctx, n)
	require.NoError(t, err)
	if i == nil {
		return ""
	}
	return i.UserID
}

// user reads an account that has to be there.
func (w *olderWorld) user(ctx context.Context, t *testing.T, userID string) identity.User {
	t.Helper()
	u, err := olderNames{w: w}.User(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return *u
}

// names returns the live names of an account, as kind, value and state.
func (w *olderWorld) names(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	held, err := olderNames{w: w}.Of(ctx, userID)
	require.NoError(t, err)
	names := make([]string, len(held))
	for i, h := range held {
		names[i] = h.Kind + " " + h.Value + " " + h.State
	}
	slices.Sort(names)
	return names
}

// sent returns the mails that went out since it was last asked.
func (w *olderWorld) sent() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	mails := w.mails
	w.mails = nil
	return mails
}

// lines returns the audit lines written since it was last asked.
func (w *olderWorld) lines() []identity.AuditEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	lines := w.audited
	w.audited = nil
	return lines
}

// session returns what a session was opened with, and whether there is one.
func (w *olderWorld) session(sid string) (identity.NewSession, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, ok := w.opened[sid]
	return n, ok
}

// proofs returns what a session was given since it was opened.
func (w *olderWorld) proofs(sid string) []identity.SessionProof {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.added[sid]
}

func (w *olderWorld) mailed(line string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.mails = append(w.mails, line)
}

func (w *olderWorld) signedIn(userID, sid, kind string) identity.SignedIn {
	return identity.SignedIn{
		UserID: userID, SID: sid, AccessToken: kind + "." + identity.NewID(), RefreshToken: "refresh." + identity.NewID(),
		ExpiresIn: 300, Opens: identity.OpensAccount,
	}
}

// sessionOf puts a session there for an account that has one already, and returns its id.
func (w *olderWorld) sessionOf(userID string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	sid := "session-" + identity.NewID()
	w.opened[sid], w.whose[sid] = identity.NewSession{UserID: userID}, userID
	return sid
}

// forms are the forms a name is kept in: as it is, or as digests under two keys.
func (w *olderWorld) forms(n identity.Name) []identity.Name {
	if !w.digests || n.Kind != identity.KindEmail || n.KeyVersion != 0 {
		return []identity.Name{n}
	}
	forms := make([]identity.Name, 0, 2)
	for _, key := range []struct {
		word    string
		version int32
	}{{"new", 2}, {"old", 1}} {
		digest := sha256.Sum256([]byte(key.word + n.Value))
		forms = append(forms, identity.Name{
			Kind: n.Kind, Value: hex.EncodeToString(digest[:]), Domain: n.Domain, KeyVersion: key.version,
		})
	}
	return forms
}

// put gives an account its names, or refuses the first that somebody holds.
func (w *olderWorld) put(ctx context.Context, userID string, na identity.NewAccount) error {
	project, now := identity.ProjectOf(ctx).ID, w.nowMs.Load()
	add := func(n identity.Name, use string) error {
		n = w.forms(n)[0]
		state, provedAtMs := identity.IdentifierActive, now
		if na.Unproved || use == identity.ForRecovery {
			state, provedAtMs = identity.IdentifierUnproved, 0
		} else if _, err := w.db.Exec(ctx, `
			DELETE FROM identifiers WHERE project_id = $1 AND kind = $2 AND value = $3 AND source = $4 AND state = 'unproved'`,
			project, n.Kind, n.Value, n.Source); err != nil {
			return err
		}
		tag, err := w.db.Exec(ctx, `
			INSERT INTO identifiers (id, project_id, user_id, kind, value, source, address, domain, use, state, added_at_ms,
				proved_at_ms, value_key_version)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			ON CONFLICT DO NOTHING`,
			identity.NewID(), project, userID, n.Kind, n.Value, n.Source, n.Address, n.Domain, use, state, now, provedAtMs, n.KeyVersion)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Somebody has it.")
		}
		return nil
	}
	for _, n := range na.Names {
		if err := add(n, identity.ForSignIn); err != nil {
			return err
		}
	}
	if na.Recovery != nil {
		return add(*na.Recovery, identity.ForRecovery)
	}
	return nil
}

type olderAccounts struct {
	identity.Accounts
	w *olderWorld
}

func (f olderAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	var values []string
	for _, form := range f.w.forms(n) {
		values = append(values, form.Value)
	}
	var i identity.Identifier
	err := f.w.db.QueryRow(ctx, `
		SELECT id, user_id, kind, value, source, address, domain, use, state, added_at_ms, proved_at_ms, value_key_version
		FROM identifiers
		WHERE project_id = $1 AND kind = $2 AND value = ANY($3) AND source = $4 AND state <> 'taken_back'`,
		identity.ProjectOf(ctx).ID, n.Kind, values, n.Source).
		Scan(&i.ID, &i.UserID, &i.Kind, &i.Value, &i.Source, &i.Address, &i.Domain, &i.Use, &i.State, &i.AddedAtMs, &i.ProvedAtMs,
			&i.ValueKeyVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &i, nil
}

func (f olderAccounts) Make(ctx context.Context, na identity.NewAccount) (*identity.User, error) {
	if !store.Inside(ctx) {
		return nil, errOlderOutside
	}
	now := f.w.nowMs.Load()
	u := identity.User{
		ID: cmp.Or(na.UserID, identity.NewID()), Name: na.Profile.Name, Status: identity.StatusActive, IsAnonymous: na.Anonymous,
		Role: identity.RoleMember, Kind: identity.UserKindHuman, CreatedAt: time.UnixMilli(now).UTC(), UpdatedAt: time.UnixMilli(now).UTC(),
	}
	if na.DateOfBirthMs != nil && now-*na.DateOfBirthMs < 13*olderYear {
		u.Status = identity.StatusPendingParentalConsent
	}
	for _, n := range na.Names {
		switch n.Kind {
		case identity.KindEmail:
			u.Email, u.EmailVerified = n.Address, !na.Unproved
		case identity.KindUsername:
			u.Username = n.Value
		}
	}
	if _, err := f.w.db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, email, email_verified, email_verified_at_ms, phone_number, phone_verified,
			phone_verified_at_ms, status, password_hash, is_anonymous, anonymous_last_seen_ms, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', false, 0, '', false, 0, $4, $5, $6, $7, $7, $7)`,
		u.ID, identity.ProjectOf(ctx).ID, u.Name, u.Status, na.PasswordHash, na.Anonymous, now); err != nil {
		return nil, err
	}
	if err := f.w.put(ctx, u.ID, na); err != nil {
		return nil, err
	}
	return &u, nil
}

func (f olderAccounts) Close(ctx context.Context, userID, why string) error {
	if !store.Inside(ctx) {
		return errOlderOutside
	}
	if why != "account_closed" {
		return errors.New("an account is closed for no reason there is")
	}
	if _, err := f.w.db.Exec(ctx, `DELETE FROM users WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, userID); err != nil {
		return err
	}
	// It fails after it wrote something, so a test sees that nothing of it stays.
	if slices.Contains(f.w.closeFails, userID) {
		return errOlderDown
	}
	return nil
}

type olderNames struct {
	Names
	w *olderWorld
}

func (f olderNames) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	typed = strings.ToLower(strings.TrimSpace(typed))
	wrong := identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "This is not one.")
	if kind == identity.KindUsername {
		if len(typed) < 3 || strings.ContainsAny(typed, "@ ") {
			return identity.Name{}, wrong
		}
		return identity.Name{Kind: kind, Value: typed}, nil
	}
	mailbox, domain, ok := strings.Cut(typed, "@")
	if !ok || mailbox == "" || domain == "" {
		return identity.Name{}, wrong
	}
	return olderAddress(typed), nil
}

func (f olderNames) Kept(_ context.Context, n identity.Name) ([]identity.Name, error) {
	return f.w.forms(n), nil
}

func (f olderNames) Current(_ context.Context, n identity.Name) (identity.Name, error) {
	return n, nil
}

func (f olderNames) KeptForNobody(_ context.Context, n identity.Name) (*identity.KeptAddress, error) {
	if !slices.Contains(f.w.shared, n.Value) {
		return nil, nil
	}
	return &identity.KeptAddress{TenantID: "keeper", Value: n.Value}, nil
}

func (f olderNames) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	rows, err := f.w.db.Query(ctx, `
		SELECT id, user_id, kind, value, source, address, domain, use, state, proved_at_ms, value_key_version FROM identifiers
		WHERE project_id = $1 AND user_id = $2 AND state <> 'taken_back' ORDER BY id`, identity.ProjectOf(ctx).ID, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByNameLax[identity.Identifier])
}

func (f olderNames) Answers(context.Context, string) ([]string, error) {
	return []string{identity.WayPassword}, nil
}

func (f olderNames) Proved(ctx context.Context, identifierID string, atMs int64) error {
	_, err := f.w.db.Exec(ctx, `UPDATE identifiers SET state = 'active', proved_at_ms = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, identifierID, atMs)
	return err
}

func (f olderNames) Right(context.Context, string) error { return nil }

func (f olderNames) User(ctx context.Context, userID string) (*identity.User, error) {
	users, err := f.read(ctx, "", userID)
	if err != nil || len(users) == 0 {
		return nil, err
	}
	return &users[0], nil
}

func (f olderNames) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	if !store.Inside(ctx) {
		return nil, errOlderOutside
	}
	return f.read(ctx, " FOR UPDATE", userIDs...)
}

func (f olderNames) read(ctx context.Context, lock string, userIDs ...string) ([]identity.User, error) {
	rows, err := f.w.db.Query(ctx, `
		SELECT id, name, status, is_anonymous, anonymous_last_seen_ms, created_at_ms FROM users
		WHERE project_id = $1 AND id = ANY($2) ORDER BY id`+lock, identity.ProjectOf(ctx).ID, userIDs)
	if err != nil {
		return nil, err
	}
	users, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (identity.User, error) {
		u := identity.User{Role: identity.RoleMember, Kind: identity.UserKindHuman}
		var createdAtMs int64
		err := row.Scan(&u.ID, &u.Name, &u.Status, &u.IsAnonymous, &u.AnonymousLastSeenMs, &createdAtMs)
		u.CreatedAt = time.UnixMilli(createdAtMs).UTC()
		return u, err
	})
	if err != nil {
		return nil, err
	}
	for i := range users {
		held, err := f.Of(ctx, users[i].ID)
		if err != nil {
			return nil, err
		}
		for _, h := range held {
			if h.Kind == identity.KindEmail && h.Use == identity.ForSignIn {
				users[i].Email, users[i].EmailVerified = h.Address, h.State == identity.IdentifierActive
			}
		}
	}
	return users, nil
}

func (f olderNames) Upgrade(ctx context.Context, userID string, na identity.NewAccount) error {
	if !store.Inside(ctx) {
		return errOlderOutside
	}
	tag, err := f.w.db.Exec(ctx, `
		UPDATE users SET is_anonymous = false, name = COALESCE(NULLIF($3, ''), name), password_hash = $4
		WHERE project_id = $1 AND id = $2 AND is_anonymous`,
		identity.ProjectOf(ctx).ID, userID, na.Profile.Name, na.PasswordHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountStateUnsuited, "It has a name.")
	}
	return f.w.put(ctx, userID, na)
}

func (f olderNames) Idle(ctx context.Context, beforeMs int64, limit int) ([]string, error) {
	rows, err := f.w.db.Query(ctx, `
		SELECT id FROM users WHERE project_id = $1 AND is_anonymous AND anonymous_last_seen_ms < $2
		ORDER BY anonymous_last_seen_ms, id LIMIT $3`, identity.ProjectOf(ctx).ID, beforeMs, limit)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err == nil && f.w.onIdle != nil {
		f.w.onIdle(ctx)
	}
	return ids, err
}

type olderPasswords struct {
	Passwords
	w *olderWorld
}

func (f olderPasswords) Fit(_ context.Context, password string, n identity.Name) error {
	if len(password) < 8 || (n.Kind == identity.KindUsername && strings.Contains(strings.ToLower(password), n.Value)) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.PasswordTooWeak, "Choose a longer one.")
	}
	return nil
}

func (f olderPasswords) Hash(ctx context.Context, password string) (string, error) {
	if store.Inside(ctx) {
		return "", errOlderInside
	}
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	f.w.hashed++
	return olderHash(password), nil
}

func olderHash(password string) string {
	digest := sha256.Sum256([]byte(password))
	return hex.EncodeToString(digest[:])
}

type olderKeys struct{ w *olderWorld }

func (f olderKeys) ask(id, userID, to string) string {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	f.w.begun[id] = olderKey{userID: userID, to: to, untilMs: f.w.nowMs.Load() + 300_000}
	return `{"challenge":"` + id + `"}`
}

// answered checks an answer, which is the word "right" where the device signed what it was asked.
func (f olderKeys) answered(id, credentialJSON, userID, to string) (olderKey, error) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	k, ok := f.w.begun[id]
	if !ok || k.used || k.untilMs <= f.w.nowMs.Load() || credentialJSON != "right" || k.to != to || (userID != "" && k.userID != userID) {
		return olderKey{}, identity.Refuse(connect.CodeUnauthenticated, refusal.PasskeyWrong, "This passkey does not fit.")
	}
	return k, nil
}

// spend uses a question up, so of two right answers at once the second is refused.
func (f olderKeys) spend(id string, then func()) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		if !store.Inside(ctx) {
			return errOlderOutside
		}
		f.w.mu.Lock()
		defer f.w.mu.Unlock()
		k := f.w.begun[id]
		if k.used {
			return identity.Refuse(connect.CodeUnauthenticated, refusal.PasskeyWrong, "This passkey does not fit.")
		}
		k.used = true
		f.w.begun[id] = k
		store.After(ctx, func(context.Context) {
			f.w.mu.Lock()
			defer f.w.mu.Unlock()
			then()
		})
		return nil
	}
}

func (f olderKeys) BeginNew(_ context.Context, id, userID string, n identity.Name) (string, error) {
	return f.ask(id, userID, n.Value), nil
}

func (f olderKeys) CheckNew(_ context.Context, id, credentialJSON string, n identity.Name, device string) (identity.Proven, error) {
	k, err := f.answered(id, credentialJSON, "", n.Value)
	if err != nil {
		return identity.Proven{}, err
	}
	return identity.Proven{
		Way: identity.WayPasskey, UserID: k.userID, CredentialID: "credential-" + id, TwoSteps: true,
		Spend: f.spend(id, func() { f.w.keys = append(f.w.keys, k.userID+" "+device) }),
	}, nil
}

func (f olderKeys) BeginBound(_ context.Context, userID, binding string) (optionsJSON, challengeID string, err error) {
	if !strings.HasPrefix(userID, "approver") {
		return "", "", identity.Refuse(connect.CodeFailedPrecondition, refusal.WayNotSetUp, "This account has no passkey for this.")
	}
	id := identity.NewID()
	return f.ask(id, userID, binding), id, nil
}

func (f olderKeys) CheckBound(ctx context.Context, challengeID, credentialJSON, userID, binding string) (identity.Proven, error) {
	if store.Inside(ctx) {
		return identity.Proven{}, errOlderInside
	}
	if credentialJSON == "down" {
		return identity.Proven{}, errOlderDown
	}
	if _, err := f.answered(challengeID, credentialJSON, userID, binding); err != nil {
		return identity.Proven{}, err
	}
	return identity.Proven{Way: identity.WayPasskey, UserID: userID, Spend: f.spend(challengeID, func() {})}, nil
}

type olderSessions struct {
	identity.Sessions
	w *olderWorld
}

func (f olderSessions) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	if !store.Inside(ctx) {
		return identity.SignedIn{}, errOlderOutside
	}
	if f.w.openRefuses != nil {
		return identity.SignedIn{}, f.w.openRefuses
	}
	kind, err := f.kind(ctx, n.UserID)
	if err != nil {
		return identity.SignedIn{}, err
	}
	in := f.w.signedIn(n.UserID, "session-"+identity.NewID(), kind)
	in.NewAccount = n.NewAccount
	f.w.mu.Lock()
	f.w.whose[in.SID] = n.UserID
	f.w.mu.Unlock()
	store.After(ctx, func(context.Context) {
		f.w.mu.Lock()
		defer f.w.mu.Unlock()
		f.w.opened[in.SID] = n
	})
	return in, nil
}

// kind is what the token of an account says it is.
func (f olderSessions) kind(ctx context.Context, userID string) (string, error) {
	u, err := olderNames{w: f.w}.User(ctx, userID)
	switch {
	case err != nil:
		return "", err
	case u == nil:
		return "", errors.New("a session is opened for an account that is not there")
	case u.IsAnonymous:
		return identity.ClaimAnonymous, nil
	default:
		return identity.ClaimPerson, nil
	}
}

func (f olderSessions) Add(ctx context.Context, sid string, proved []identity.SessionProof, tenantID string) (identity.Token, error) {
	if !store.Inside(ctx) {
		return identity.Token{}, errOlderOutside
	}
	if tenantID != "" {
		return identity.Token{}, errors.New("an account without a name has no place in a company")
	}
	store.After(ctx, func(context.Context) {
		f.w.mu.Lock()
		defer f.w.mu.Unlock()
		f.w.added[sid] = append(f.w.added[sid], proved...)
	})
	return identity.Token{AccessToken: "person." + identity.NewID(), ExpiresIn: 300}, nil
}

type olderReach struct {
	Reach
	w *olderWorld
}

func (f olderReach) Again(ctx context.Context, sid string) (identity.SignedIn, error) {
	n, ok := f.w.session(sid)
	if !ok {
		return identity.SignedIn{}, errors.New("there is no such session")
	}
	kind, err := olderSessions{w: f.w}.kind(ctx, n.UserID)
	if err != nil {
		return identity.SignedIn{}, err
	}
	return f.w.signedIn(n.UserID, sid, kind), nil
}

func (f olderReach) Enters(context.Context, *identity.User) error { return f.w.openRefuses }

func (f olderReach) Pretend(_ context.Context, u *identity.User) (identity.SignedIn, error) {
	if f.w.openRefuses != nil {
		return identity.SignedIn{}, f.w.openRefuses
	}
	in := f.w.signedIn(u.ID, "session-"+identity.NewID(), identity.ClaimPerson)
	in.NewAccount = true
	return in, nil
}

func (f olderReach) Held(context.Context, string) (bool, error) { return f.w.held, nil }

func (f olderReach) User(ctx context.Context, sid string) (*identity.User, error) {
	f.w.mu.Lock()
	userID, ok := f.w.whose[sid]
	f.w.mu.Unlock()
	if !ok {
		return nil, errors.New("there is no such session")
	}
	return olderNames{w: f.w}.User(ctx, userID)
}

func (f olderReach) Would(context.Context, string, []identity.SessionProof, string) (own, company identity.Missing, heldBy string, err error) {
	return nil, nil, "", nil
}

type olderPeople struct{ w *olderWorld }

// Assured refuses "robot" everywhere, and "not for <endpoint>" where that endpoint asks.
func (f olderPeople) Assured(_ context.Context, endpoint, token string) error {
	if token == "robot" || token == "not for "+endpoint {
		return errOlderUnassured
	}
	return nil
}

func (f olderPeople) Probe(ctx context.Context) (func(), error) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	network := identity.CallerOf(ctx).Network
	if f.w.probed[network] >= olderProbes {
		return nil, identity.Refuse(connect.CodeResourceExhausted, refusal.RateLimited, "Too many for now.")
	}
	f.w.probed[network]++
	return func() {
		f.w.mu.Lock()
		defer f.w.mu.Unlock()
		f.w.probed[network]--
	}, nil
}

func (f olderPeople) Market(_ context.Context, market string) (string, error) {
	if market == "nowhere" {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.MarketUnknown, "There is no such market.")
	}
	return strings.ToUpper(market), nil
}

func (f olderPeople) Age(_ context.Context, bornMs *int64, _ string) (bool, error) {
	if bornMs == nil {
		if f.w.bornNeeded {
			return false, identity.Refuse(connect.CodeInvalidArgument, refusal.DOBRequired, "Say when you were born.")
		}
		return false, nil
	}
	return f.w.nowMs.Load()-*bornMs < 13*olderYear, nil
}

type olderAccess struct{ w *olderWorld }

func (f olderAccess) SignIn(context.Context, identity.Name) error { return nil }

func (f olderAccess) SignUp(_ context.Context, n identity.Name, invited bool) error {
	if (f.w.addressOnly && n.Kind == identity.KindUsername) ||
		(len(f.w.listed) > 0 && !invited && !slices.Contains(f.w.listed, n.Domain)) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProjectAccessDenied, "Not here.")
	}
	return nil
}

type olderInvitations struct {
	identity.Invitations
	w *olderWorld
}

func (f olderInvitations) Waits(_ context.Context, n identity.Name) (bool, error) {
	return slices.Contains(f.w.invited, n.Address), nil
}

func (f olderInvitations) Brings(ctx context.Context, n identity.Name) (bool, error) {
	return f.Waits(ctx, n)
}

type olderRules struct {
	identity.Rules
	w *olderWorld
}

func (r olderRules) Controller(context.Context, string) (*identity.Controller, error) {
	return r.w.controller, r.w.rulesDown
}

type olderAttached struct{ identity.Attaching }

func (olderAttached) Accounts(context.Context, string, string, string) ([]identity.AttachedLogin, error) {
	return nil, nil
}

func (olderAttached) Of(context.Context, ...string) ([]identity.AttachedLogin, error) {
	return nil, nil
}

type olderWaiting struct{ identity.Waiting }

func (olderWaiting) Waits(context.Context, identity.Name) (bool, error) { return false, nil }

type olderGuardians struct{ identity.Guardians }

func (olderGuardians) HasGuardian(context.Context, string) (bool, error) { return false, nil }

type olderLanguages struct{ identity.Languages }

func (olderLanguages) Heard(context.Context, string, string) error { return nil }

type olderPublicMail struct{}

func (olderPublicMail) IsPublicEmailDomain(string) bool { return false }

type olderRelay struct{ w *olderWorld }

func (f olderRelay) Unreachable(context.Context, string) (int64, error) { return 0, nil }

func (f olderRelay) Sends(context.Context) (bool, error) { return !f.w.noMail, nil }

type olderEvents struct {
	identity.Events
	w *olderWorld
}

func (f olderEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	store.After(ctx, func(context.Context) {
		f.w.mu.Lock()
		defer f.w.mu.Unlock()
		f.w.audited = append(f.w.audited, lines...)
	})
	return nil
}

type olderTeller struct {
	identity.Teller
	w *olderWorld
}

func (f olderTeller) Now(ctx context.Context, kind string, about identity.Told, _ map[string]string) (identity.Outgoing, error) {
	if store.Inside(ctx) {
		return identity.Outgoing{}, errOlderInside
	}
	if f.w.mailFails {
		return identity.Outgoing{}, errOlderDown
	}
	line := kind + " to " + about.Typed + " for " + about.UserID + " in " + about.Language
	if about.TenantID != "" {
		line += " of " + about.TenantID
	}
	f.w.mailed(line)
	return identity.Outgoing{}, nil
}

type olderVerifier struct{ w *olderWorld }

func (f olderVerifier) Fits(_ context.Context, returnTo string) error {
	if !strings.HasPrefix(returnTo, "https://app.example.com/") {
		return invalid("This address is none of the project's.")
	}
	return nil
}

func (f olderVerifier) Verify(ctx context.Context, userID, sid, returnTo string) error {
	if store.Inside(ctx) {
		return errOlderInside
	}
	if f.w.mailFails {
		return errOlderDown
	}
	if f.w.verifyRefuses != nil {
		return f.w.verifyRefuses
	}
	f.w.mailed("verify for " + userID + " in " + cmp.Or(sid, "no session") + " then " + cmp.Or(returnTo, "nowhere"))
	return nil
}

// olderMailProver sends one code to every address, and knows it again.
type olderMailProver struct{ w *olderWorld }

func (p olderMailProver) Way() string { return identity.WayEmailCode }

func (p olderMailProver) Ask(ctx context.Context, a identity.ProofAttempt, st identity.Start) (identity.Asked, error) {
	if store.Inside(ctx) {
		return identity.Asked{}, errOlderInside
	}
	digest := sha256.Sum256([]byte(a.ID + olderCode))
	a.SecretSHA256 = digest[:]
	p.w.mailed("code to " + st.Address)
	return identity.Asked{Attempt: a, Sent: &identity.CodeSent{Shown: st.Address, Digits: 6}}, nil
}

func (p olderMailProver) Check(_ context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	digest := sha256.Sum256([]byte(a.ID + answer.Code))
	if subtle.ConstantTimeCompare(digest[:], a.SecretSHA256) != 1 {
		return identity.Proven{}, refused(refusal.ProofAnswerWrong)
	}
	n := identity.Name{Kind: a.Kind, Value: a.Value}
	if p.w.digests {
		n.KeyVersion = 2
	} else {
		n = olderAddress(a.Value)
	}
	return identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{n}}, nil
}

// olderCodes can send a code to every address.
type olderCodes struct{}

func (olderCodes) Would(_ context.Context, st identity.Start, _ identity.Name) (identity.CodeSent, error) {
	return identity.CodeSent{Shown: st.Address, Digits: 6}, nil
}

type olderPasswordProver struct{ w *olderWorld }

func (p olderPasswordProver) Way() string { return identity.WayPassword }

func (p olderPasswordProver) Ask(_ context.Context, a identity.ProofAttempt, _ identity.Start) (identity.Asked, error) {
	return identity.Asked{Attempt: a}, nil
}

func (p olderPasswordProver) Check(ctx context.Context, a identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	var userID string
	err := p.w.db.QueryRow(ctx, `
		SELECT u.id FROM users u JOIN identifiers i ON i.project_id = u.project_id AND i.user_id = u.id
		WHERE u.project_id = $1 AND i.kind = $2 AND i.value = $3 AND i.state <> 'taken_back' AND u.password_hash = $4`,
		a.ProjectID, a.Kind, a.Value, olderHash(answer.Password)).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.Proven{}, refused(refusal.ProofAnswerWrong)
	}
	return identity.Proven{Way: identity.WayPassword, UserID: userID}, err
}

// olderProviderProver answers what the world says of a right code.
type olderProviderProver struct{ w *olderWorld }

func (p olderProviderProver) Way() string { return identity.WayProvider }

func (p olderProviderProver) Ask(_ context.Context, a identity.ProofAttempt, _ identity.Start) (identity.Asked, error) {
	return identity.Asked{Attempt: a}, nil
}

func (p olderProviderProver) Check(ctx context.Context, _ identity.ProofAttempt, answer identity.Answer) (identity.Proven, error) {
	if store.Inside(ctx) {
		return identity.Proven{}, errOlderInside
	}
	if answer.Redirect.Code != "right" {
		return identity.Proven{}, identity.Refuse(connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid, "The provider said no.")
	}
	return p.w.said, nil
}
