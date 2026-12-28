package account

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	// usersNow is the time in every test of accounts, and usersBefore when what a test begins with was made.
	usersNow    = int64(1_800_000_000_000)
	usersBefore = usersNow - 1_000_000
)

// usersWorld is the service on the real tables, with what other areas do for it done in memory. What they are told
// inside a transaction counts only where it commits, as it does with the real ones.
type usersWorld struct {
	*Service
	db        *store.DB
	policy    Policy
	access    *usersAccess
	family    *usersFamily
	languages *usersLanguages
	written   *usersWritten
}

// newUsersWorld makes the service in a project of its own. What pool does to the connections is for this test alone.
func newUsersWorld(t *testing.T, pool ...func(*pgxpool.Config)) (*usersWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, pool...)
	ctx = identity.WithProject(ctx, identity.Project{
		ID:   identity.ProjectOf(ctx).ID,
		Ways: identity.ProjectWays{MaxEmails: 5, MaxPhones: 5, MaxProviders: 5, OwnAddresses: "any", AddressesKept: "all"},
	})
	w := &usersWorld{
		db: db, access: &usersAccess{}, family: &usersFamily{managed: map[string]bool{}},
		languages: &usersLanguages{heard: map[string]string{}}, written: &usersWritten{},
	}
	w.Service = New(Deps{
		DB:             db,
		NonHumans:      noNonHumans{},
		Users:          store.NewUsers(db),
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
		Events:         w.written,
		Teller:         usersTeller{},
		Rules:          &profileRules{by: map[string]*identity.Controller{}},
		AppPasswords:   usersAppPasswords{},
		Proofs:         usersProofs{},
		Ending:         usersEnding{},
		Attaching:      usersAttaching{},
		Languages:      w.languages,
		Digests:        &profileDigests{},
		PublicMail:     usersPublicMail{},
		Access:         w.access,
		Family:         w.family,
		Policies:       func(context.Context) (Policy, error) { return w.policy, nil },
		Log:            zap.NewNop(),
	})
	w.now = func() int64 { return usersNow }
	return w, ctx
}

// add puts an account into the tables and returns its id. What u leaves out is what an ordinary active person has. The
// first of its names is the main one, where it is one that may be.
func (w *usersWorld) add(ctx context.Context, t *testing.T, u identity.User, names ...identity.Identifier) string {
	t.Helper()
	u.ID, u.CreatedAt, u.UpdatedAt = identity.NewID(), time.UnixMilli(usersBefore), time.UnixMilli(usersBefore)
	if u.Status == "" {
		u.Status = identity.StatusActive
	}
	if u.Kind == "" {
		u.Kind = identity.UserKindHuman
	}
	if u.Role == "" {
		u.Role = roleMember
	}
	require.NoError(t, w.d.Users.Insert(ctx, u))
	for n, name := range names {
		name.ID, name.ProjectID, name.UserID = identity.NewID(), identity.ProjectOf(ctx).ID, u.ID
		name.IsMain, name.AddedAtMs = n == 0, usersBefore+int64(n)
		added, err := w.d.Identifiers.Insert(ctx, name)
		require.NoError(t, err)
		require.True(t, added, "somebody has the name already")
	}
	return u.ID
}

// unnamed puts an account without a name into the tables, last used when the others were made.
func (w *usersWorld) unnamed(ctx context.Context, t *testing.T, change ...func(*identity.User)) string {
	t.Helper()
	u := identity.User{IsAnonymous: true, AnonymousLastSeenMs: usersBefore}
	for _, c := range change {
		c(&u)
	}
	return w.add(ctx, t, u)
}

// company puts a company into the tables whose domain is verified, and returns its id.
func (w *usersWorld) company(ctx context.Context, t *testing.T, name, domain string) string {
	t.Helper()
	tenant := identity.Tenant{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Name: name, PrimaryDomain: domain, Status: "claimed",
		CreatedAtMs: usersBefore, UpdatedAtMs: usersBefore,
	}
	require.NoError(t, w.d.Companies.Add(ctx, tenant))
	added, err := store.NewDomains(w.db).Add(ctx, identity.Domain{
		ID: identity.NewID(), ProjectID: tenant.ProjectID, TenantID: tenant.ID, Domain: domain, VerificationMethod: "dns_txt",
		Status: "verified", VerifiedAtMs: usersBefore, CreatedAtMs: usersBefore, UpdatedAtMs: usersBefore,
	})
	require.NoError(t, err)
	require.True(t, added)
	return tenant.ID
}

// account reads an account that has to be there.
func (w *usersWorld) account(ctx context.Context, t *testing.T, userID string) identity.User {
	t.Helper()
	u, err := w.User(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u, "the account is gone")
	return *u
}

// names reads the live names of an account.
func (w *usersWorld) names(ctx context.Context, t *testing.T, userID string) []identity.Identifier {
	t.Helper()
	rows, err := w.d.Identifiers.Of(ctx, userID)
	require.NoError(t, err)
	return rows
}

// upgrade is Upgrade in a transaction of its own.
func (w *usersWorld) upgrade(ctx context.Context, userID string, n identity.NewAccount) error {
	return w.db.InTx(ctx, func(ctx context.Context) error { return w.Upgrade(ctx, userID, n) })
}

// process says which process of the database the transaction of ctx is.
func (w *usersWorld) process(ctx context.Context, t *testing.T) int {
	t.Helper()
	var process int
	require.NoError(t, w.db.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&process))
	return process
}

// waited returns once somebody waits for a lock that a process of the database has.
func (w *usersWorld) waited(ctx context.Context, t *testing.T, process int) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var waits bool
		err := w.db.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND $1::int = ANY (pg_blocking_pids(pid)))`, process).Scan(&waits)
		require.NoError(c, err)
		assert.True(c, waits, "nobody waits")
	}, 10*time.Second, 5*time.Millisecond)
}

// usersEmail is a proved address somebody signs in with.
func usersEmail(address string) identity.Identifier {
	_, domain, _ := strings.Cut(address, "@")
	return identity.Identifier{
		Kind: identity.KindEmail, Value: address, Address: address, Domain: domain, Use: identity.ForSignIn,
		State: identity.IdentifierActive, ProvedAtMs: usersBefore,
	}
}

// usersPhone is a proved number somebody signs in with.
func usersPhone(number string) identity.Identifier {
	return identity.Identifier{
		Kind: identity.KindPhone, Value: number, Use: identity.ForSignIn, State: identity.IdentifierActive,
		ProvedAtMs: usersBefore,
	}
}

// usersUsername is a username, which nobody proves. One a company made has the company's domain behind an "@".
func usersUsername(username string) identity.Identifier {
	name := identity.Identifier{
		Kind: identity.KindUsername, Value: username, Use: identity.ForSignIn, State: identity.IdentifierActive,
	}
	if _, domain, atCompany := strings.Cut(username, "@"); atCompany {
		name.Address, name.Domain = username, domain
	}
	return name
}

// usersIDs are the ids of accounts, in the order they come.
func usersIDs(users []identity.User) []string {
	ids := make([]string, len(users))
	for i, u := range users {
		ids[i] = u.ID
	}
	return ids
}

// usersRefused checks that a call was refused, with which code and for which reason.
func usersRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
}

// usersAtOnce runs calls from the same moment on, and returns what each said in the order they are named.
func usersAtOnce(calls ...func() error) []error {
	said := make([]error, len(calls))
	start := make(chan struct{})
	var all sync.WaitGroup
	for n, call := range calls {
		all.Go(func() {
			<-start
			said[n] = call()
		})
	}
	close(start)
	all.Wait()
	return said
}

// usersConnections gives a test that holds one connection while it waits for another a pool of its own.
func usersConnections(c *pgxpool.Config) { c.MaxConns = 4 }

// usersWritten keeps the events and the lines of the audit list whose transaction committed.
type usersWritten struct {
	identity.Events
	mu     sync.Mutex
	events []identity.Event
	lines  []identity.AuditEvent
}

func (w *usersWritten) Write(ctx context.Context, events ...identity.Event) error {
	store.After(ctx, func(context.Context) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.events = append(w.events, events...)
	})
	return nil
}

func (w *usersWritten) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	store.After(ctx, func(context.Context) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.lines = append(w.lines, lines...)
	})
	return nil
}

// eventsOf returns the types of the events about an account.
func (w *usersWritten) eventsOf(userID string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var types []string
	for _, event := range w.events {
		if event.UserID == userID {
			types = append(types, event.Type)
		}
	}
	return types
}

// linesOf returns the lines of the audit list about an account.
func (w *usersWritten) linesOf(userID string) []identity.AuditEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	var lines []identity.AuditEvent
	for _, line := range w.lines {
		if line.Target == userID {
			lines = append(lines, line)
		}
	}
	return lines
}

// usersAccess lets everybody sign up, unless a test says otherwise.
type usersAccess struct {
	Access
	signUp func(n identity.Name, invited bool) error
}

func (a *usersAccess) SignUp(_ context.Context, n identity.Name, invited bool) error {
	if a.signUp == nil {
		return nil
	}
	return a.signUp(n, invited)
}

// usersFamily knows which accounts a guardian cares for.
type usersFamily struct {
	Family
	managed map[string]bool
}

func (f *usersFamily) Managed(_ context.Context, userID string) (bool, error) {
	return f.managed[userID], nil
}

// Nobody here is a guardian.
func (*usersFamily) ChildrenOf(context.Context, string) ([]string, error) { return nil, nil }

func (*usersFamily) LeaveChildren(context.Context, string) error { return nil }

// usersLanguages keeps the language each person was heard in.
type usersLanguages struct {
	Languages
	mu    sync.Mutex
	heard map[string]string
}

func (l *usersLanguages) Heard(ctx context.Context, userID, language string) error {
	store.After(ctx, func(context.Context) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.heard[userID] = language
	})
	return nil
}

func (l *usersLanguages) Forget(context.Context, string) error { return nil }

// usersPublicMail knows no public mail provider.
type usersPublicMail struct{}

func (usersPublicMail) IsPublicEmailDomain(string) bool { return false }

type usersTeller struct{ identity.Teller }

func (usersTeller) Tell(context.Context, string, identity.Told) error { return nil }

type usersAppPasswords struct{ identity.AppPasswords }

func (usersAppPasswords) End(context.Context, string) (int, error) { return 0, nil }

type usersProofs struct{ Proofs }

func (usersProofs) Void(context.Context, ...identity.Name) (int, error) { return 0, nil }

type usersEnding struct{ Ending }

func (usersEnding) Sessions(context.Context, string, string, identity.End) (int, error) {
	return 0, nil
}

type usersAttaching struct{ Attaching }

func (usersAttaching) Drop(context.Context, identity.Dropped) (int, error) { return 0, nil }

func TestUser(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t)

	for name, test := range map[string]struct {
		names                  []identity.Identifier
		email, phone, username string
	}{
		"known by an address":  {names: []identity.Identifier{usersEmail("ada@acme.example")}, email: "ada@acme.example"},
		"known by a phone":     {names: []identity.Identifier{usersPhone("+15550101")}, phone: "+15550101"},
		"known by a username":  {names: []identity.Identifier{usersUsername("bob")}, username: "bob"},
		"known by nothing yet": {},
		"known by all three": {
			names: []identity.Identifier{usersEmail("carol@acme.example"), usersPhone("+15550102"), usersUsername("carol")},
			email: "carol@acme.example", phone: "+15550102", username: "carol",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := w.add(ctx, t, identity.User{Name: name}, test.names...)
			u := w.account(ctx, t, id)
			assert.Equal(t, id, u.ID)
			assert.Equal(t, name, u.Name)
			assert.Equal(t, []string{test.email, test.phone, test.username}, []string{u.Email, u.PhoneNumber, u.Username})
			assert.Equal(t, test.email != "", u.EmailVerified)
			assert.Equal(t, test.phone != "", u.PhoneVerified)
		})
	}

	t.Run("there is none", func(t *testing.T) {
		t.Parallel()
		u, err := w.User(ctx, identity.NewID())
		require.NoError(t, err)
		assert.Nil(t, u)
	})
	t.Run("one of another project is none", func(t *testing.T) {
		t.Parallel()
		u, err := w.User(storetest.Project(t, w.db), w.add(ctx, t, identity.User{}))
		require.NoError(t, err)
		assert.Nil(t, u)
	})
	t.Run("one that was merged comes back as it is", func(t *testing.T) {
		t.Parallel()
		into := w.add(ctx, t, identity.User{})
		id := w.add(ctx, t, identity.User{Status: identity.StatusDeactivated, MergedIntoUserID: into})
		u := w.account(ctx, t, id)
		assert.Equal(t, into, u.MergedIntoUserID)
		assert.Equal(t, identity.StatusDeactivated, u.Status)
	})
	t.Run("an address that was taken back is not shown", func(t *testing.T) {
		t.Parallel()
		id := w.add(ctx, t, identity.User{}, usersEmail("dave@acme.example"), usersPhone("+15550103"))
		_, err := w.d.Identifiers.End(ctx, []string{w.names(ctx, t, id)[0].ID}, takenByAddress, "", usersNow)
		require.NoError(t, err)
		u := w.account(ctx, t, id)
		assert.Empty(t, u.Email)
		assert.False(t, u.EmailVerified)
		assert.Equal(t, "+15550103", u.PhoneNumber)
	})
}

func TestSome(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t)
	alice := w.add(ctx, t, identity.User{}, usersEmail("alice@acme.example"))
	bob := w.add(ctx, t, identity.User{}, usersUsername("bob"))
	both := []string{alice, bob}
	slices.Sort(both)

	for name, test := range map[string]struct{ asked, want []string }{
		"none asked":             {nil, []string{}},
		"two and an unknown one": {[]string{bob, identity.NewID(), alice}, both},
		"the same id twice":      {[]string{alice, alice}, []string{alice}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			some, err := w.Some(ctx, test.asked...)
			require.NoError(t, err)
			assert.Equal(t, test.want, usersIDs(some))
		})
	}

	some, err := w.Some(ctx, alice, bob)
	require.NoError(t, err)
	known := map[string]string{}
	for _, u := range some {
		known[u.ID] = u.Email + u.Username
	}
	assert.Equal(t, map[string]string{alice: "alice@acme.example", bob: "bob"}, known, "each with its names")
}

func TestLock(t *testing.T) {
	t.Parallel()

	t.Run("two callers that name two accounts the other way round both end", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		alice, bob := w.add(ctx, t, identity.User{}), w.add(ctx, t, identity.User{})
		lock := func(ids ...string) func() error {
			return func() error {
				return w.db.InTx(ctx, func(ctx context.Context) error {
					_, err := w.Lock(ctx, ids...)
					return err
				})
			}
		}
		for range 25 {
			for _, err := range usersAtOnce(lock(alice, bob), lock(bob, alice)) {
				require.NoError(t, err)
			}
		}
	})

	t.Run("the second sees that the first took an address back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t, usersConnections)
		alice := w.add(ctx, t, identity.User{}, usersEmail("alice@acme.example"), usersPhone("+15550101"))
		address := w.names(ctx, t, alice)[0].ID
		var seen []identity.User
		second := make(chan error, 1)
		require.NoError(t, w.db.InTx(ctx, func(first context.Context) error {
			locked, err := w.Lock(first, alice)
			require.NoError(t, err)
			require.Len(t, locked, 1)
			assert.Equal(t, "alice@acme.example", locked[0].Email)
			go func() {
				second <- w.db.InTx(ctx, func(ctx context.Context) error {
					var err error
					seen, err = w.Lock(ctx, alice)
					return err
				})
			}()
			w.waited(ctx, t, w.process(first, t))
			_, err = w.d.Identifiers.End(first, []string{address}, takenByAddress, "", usersNow)
			return err
		}))
		require.NoError(t, <-second)
		require.Len(t, seen, 1)
		assert.Empty(t, seen[0].Email)
		assert.Equal(t, "+15550101", seen[0].PhoneNumber)
	})

	t.Run("an unknown id is left out, and the others come in the order of their ids", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		ids := []string{w.add(ctx, t, identity.User{}), w.add(ctx, t, identity.User{})}
		slices.Sort(ids)
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			locked, err := w.Lock(ctx, ids[1], identity.NewID(), ids[0])
			assert.Equal(t, ids, usersIDs(locked))
			return err
		}))
	})

	t.Run("without a transaction it is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		_, err := w.Lock(ctx, w.add(ctx, t, identity.User{}))
		require.ErrorIs(t, err, errLockOutside)
	})
}

func TestCallersAccount(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t)
	asks := func(userID string) (u identity.User, err error) {
		call := identity.WithCaller(ctx, identity.Caller{UserID: userID, Claims: identity.Claims{Kind: identity.ClaimPerson}})
		err = w.db.InTx(call, func(ctx context.Context) error {
			u, err = w.callersAccount(ctx)
			return err
		})
		return u, err
	}

	alice := w.add(ctx, t, identity.User{}, usersEmail("alice@acme.example"))
	u, err := asks(alice)
	require.NoError(t, err)
	assert.Equal(t, w.account(ctx, t, alice), u)

	off, err := w.d.Users.SetStatus(ctx, alice, identity.StatusActive, identity.StatusDeactivated, usersNow)
	require.NoError(t, err)
	require.True(t, off)
	_, err = asks(alice)
	usersRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited)

	_, err = asks(identity.NewID())
	usersRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	_, err = asks(w.add(ctx, t, identity.User{Status: identity.StatusDeactivated, MergedIntoUserID: alice}))
	usersRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountMerged)
	_, err = asks(w.add(ctx, t, identity.User{Status: identity.StatusPendingDeletion, DeletionScheduledAtMs: usersNow}))
	usersRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountDeletionWaits)
}

func TestMayChange(t *testing.T) {
	t.Parallel()
	for status, reason := range map[string]refusal.Reason{
		"":                         "",
		"active":                   "",
		"invited":                  refusal.AccountStateUnsuited,
		"deactivated":              refusal.AccountStateUnsuited,
		"pending_deletion":         refusal.AccountDeletionWaits,
		"pending_parental_consent": refusal.AccountStateUnsuited,
		"suspended":                refusal.AccountStateUnsuited,
	} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			usersRefused(t, mayChange(identity.User{Status: status, MergedIntoUserID: "another"}),
				connect.CodeFailedPrecondition, refusal.AccountMerged)
			err := mayChange(identity.User{Status: status})
			if reason == "" {
				require.NoError(t, err)
				return
			}
			usersRefused(t, err, connect.CodeFailedPrecondition, reason)
		})
	}
}

func TestStay(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t)
	stays := func(userID string) error {
		return w.db.InTx(ctx, func(ctx context.Context) error { return w.Stay(ctx, userID) })
	}

	t.Run("one that waits becomes active", func(t *testing.T) {
		t.Parallel()
		id := w.add(ctx, t, identity.User{Status: identity.StatusPendingDeletion, DeletionScheduledAtMs: usersNow + 1})
		require.NoError(t, stays(id))
		require.NoError(t, stays(id))
		u := w.account(ctx, t, id)
		assert.Equal(t, identity.StatusActive, u.Status)
		assert.Zero(t, u.DeletionScheduledAtMs)
		lines := w.written.linesOf(id)
		require.Len(t, lines, 1, "the second time there is nothing to call off")
		assert.Equal(t, auditDeletionCalledOff, lines[0].EventType)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"trigger":"login"}`, string(lines[0].Details))
	})

	t.Run("one that waits for nothing stays as it is", func(t *testing.T) {
		t.Parallel()
		for _, status := range []string{identity.StatusActive, identity.StatusDeactivated, identity.StatusInvited} {
			id := w.add(ctx, t, identity.User{Status: status})
			before := w.account(ctx, t, id)
			require.NoError(t, stays(id))
			assert.Equal(t, before, w.account(ctx, t, id), status)
			assert.Empty(t, w.written.linesOf(id), status)
		}
	})

	t.Run("a sign-in and the deletion at the same moment", func(t *testing.T) {
		t.Parallel()
		for range 20 {
			id := w.add(ctx, t, identity.User{Status: identity.StatusPendingDeletion, DeletionScheduledAtMs: usersNow - 1})
			var signedIn, deleted bool
			said := usersAtOnce(
				func() error {
					return w.db.InTx(ctx, func(ctx context.Context) error {
						locked, err := w.Lock(ctx, id)
						if err != nil || len(locked) == 0 {
							return err // Whoever signs in is refused: the account is gone.
						}
						signedIn = true
						return w.Stay(ctx, id)
					})
				},
				func() (err error) {
					deleted, err = w.sweepOne(ctx, id)
					return err
				},
			)
			require.NoError(t, said[0])
			require.NoError(t, said[1])
			require.NotEqual(t, signedIn, deleted, "one of the two")
			u, err := w.User(ctx, id)
			require.NoError(t, err)
			if deleted {
				assert.Nil(t, u)
				continue
			}
			require.NotNil(t, u)
			assert.Equal(t, identity.StatusActive, u.Status)
			assert.Len(t, w.written.linesOf(id), 1)
		}
	})
}

func TestSeen(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t)
	type seen struct {
		signIn                 bool
		at                     int64
		wantSignedIn, wantUsed int64
	}
	for name, test := range map[string]struct {
		user  identity.User
		steps []seen
	}{
		"without a name": {
			identity.User{IsAnonymous: true, LastLoginAtMs: 10, AnonymousLastSeenMs: 10},
			[]seen{
				{true, 20, 20, 20},  // a sign-in moves both
				{false, 30, 20, 30}, // use moves one
				{true, 25, 25, 30},  // each goes only forward
				{true, 15, 25, 30},
				{false, 15, 25, 30},
			},
		},
		"with a name": {
			identity.User{LastLoginAtMs: 10},
			[]seen{{false, 20, 10, 0}, {true, 30, 30, 0}, {true, 25, 30, 0}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := w.add(ctx, t, test.user)
			for n, step := range test.steps {
				require.NoError(t, w.Seen(ctx, id, step.signIn, step.at))
				u := w.account(ctx, t, id)
				assert.Equal(t, step.wantSignedIn, u.LastLoginAtMs, "signed in, step %d", n)
				assert.Equal(t, step.wantUsed, u.AnonymousLastSeenMs, "used, step %d", n)
			}
		})
	}
}

func TestSeenIssuesAnAddress(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t)
	alice := w.add(ctx, t, identity.User{}, usersUsername("alice"))
	seen := func(userID string, signIn bool) error {
		return w.db.InTx(ctx, func(ctx context.Context) error { return w.Seen(ctx, userID, signIn, usersNow) })
	}
	require.NoError(t, seen(alice, true))
	assert.Empty(t, w.account(ctx, t, alice).AccountAddress, "the project issues none")

	w.policy.AddressDomain = issuedDomain
	require.NoError(t, seen(alice, false))
	assert.Empty(t, w.account(ctx, t, alice).AccountAddress, "use is no sign-in")
	require.NoError(t, seen(alice, true))
	assert.Equal(t, "alice@"+issuedDomain, w.account(ctx, t, alice).AccountAddress)
	require.NoError(t, seen(alice, true))
	assert.Equal(t, "alice@"+issuedDomain, w.account(ctx, t, alice).AccountAddress, "it stays")

	refused := errors.New("the sign-in is refused")
	bob := w.add(ctx, t, identity.User{}, usersUsername("bob"))
	require.ErrorIs(t, w.db.InTx(ctx, func(ctx context.Context) error {
		if err := w.Seen(ctx, bob, true, usersNow); err != nil {
			return err
		}
		return refused
	}), refused)
	assert.Empty(t, w.account(ctx, t, bob).AccountAddress, "a sign-in that is refused leaves nothing")
	require.NoError(t, seen(identity.NewID(), true), "an account that is gone is refused by who opens the session")
}

func TestIdle(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t)
	usedAt := func(ms int64) func(*identity.User) {
		return func(u *identity.User) { u.AnonymousLastSeenMs = ms }
	}
	old := w.unnamed(ctx, t, usedAt(200))
	older := w.unnamed(ctx, t, usedAt(100))
	w.unnamed(ctx, t, usedAt(500))
	w.add(ctx, t, identity.User{LastLoginAtMs: 1}, usersEmail("alice@acme.example"))

	idle, err := w.Idle(ctx, 500, 10)
	require.NoError(t, err)
	assert.Equal(t, []string{older, old}, idle, "neither the one used since nor the one with a name")
	idle, err = w.Idle(ctx, 500, 1)
	require.NoError(t, err)
	assert.Equal(t, []string{older}, idle, "no more than asked, the longest unused first")
	idle, err = w.Idle(storetest.Project(t, w.db), 500, 10)
	require.NoError(t, err)
	assert.Empty(t, idle)
}

func TestUpgrade(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t)
	bornAt := int64(-86_400_000)
	born := func(u *identity.User) { u.DateOfBirthMs, u.Market, u.Name = &bornAt, "US", "Player one" }
	address := func(address string) identity.Name {
		_, domain, _ := strings.Cut(address, "@")
		return identity.Name{Kind: identity.KindEmail, Value: address, Address: address, Domain: domain}
	}
	username := func(name string) identity.Name { return identity.Name{Kind: identity.KindUsername, Value: name} }

	// stays checks what an account keeps when it gets its first name, and what is written about it.
	stays := func(t *testing.T, id, kinds string) identity.User {
		t.Helper()
		u := w.account(ctx, t, id)
		assert.False(t, u.IsAnonymous)
		assert.Equal(t, identity.StatusActive, u.Status)
		require.NotNil(t, u.DateOfBirthMs)
		assert.Equal(t, bornAt, *u.DateOfBirthMs)
		assert.Equal(t, "US", u.Market)
		assert.Equal(t, []string{eventUpdated}, w.written.eventsOf(id), "it is no new account")
		lines := w.written.linesOf(id)
		require.Len(t, lines, 1)
		assert.Equal(t, auditSignUp, lines[0].EventType)
		assert.JSONEq(t, `{"kinds":`+kinds+`,"upgraded":true}`, string(lines[0].Details))
		return u
	}
	// unchanged checks that nothing at all was done to an account.
	unchanged := func(t *testing.T, before identity.User) {
		t.Helper()
		assert.Equal(t, before, w.account(ctx, t, before.ID))
		assert.Empty(t, w.names(ctx, t, before.ID))
		assert.Empty(t, w.written.eventsOf(before.ID))
		assert.Empty(t, w.written.linesOf(before.ID))
	}

	t.Run("with an address", func(t *testing.T) {
		t.Parallel()
		id := w.unnamed(ctx, t, born)
		require.NoError(t, w.upgrade(ctx, id, identity.NewAccount{
			Names: []identity.Name{address("alice@acme.example")}, Profile: identity.Profile{Name: "Alice"}, Language: "de",
		}))
		u := stays(t, id, `["email"]`)
		assert.Equal(t, "alice@acme.example", u.Email)
		assert.Equal(t, usersNow, u.EmailVerifiedAt)
		assert.Equal(t, "Alice", u.Name)
		assert.Empty(t, u.PasswordHash)
		w.languages.mu.Lock()
		defer w.languages.mu.Unlock()
		assert.Equal(t, "de", w.languages.heard[id])
	})

	t.Run("with a password", func(t *testing.T) {
		t.Parallel()
		id := w.unnamed(ctx, t, born)
		require.NoError(t, w.upgrade(ctx, id, identity.NewAccount{Names: []identity.Name{username("bob")}, PasswordHash: "hash"}))
		u := stays(t, id, `["username"]`)
		assert.Equal(t, "bob", u.Username)
		assert.Zero(t, w.names(ctx, t, id)[0].ProvedAtMs, "nobody proves a username")
		assert.Equal(t, "hash", u.PasswordHash)
		assert.Equal(t, "Player one", u.Name, "nobody gave another name")
		marks, err := w.d.Marks.Of(ctx, id)
		require.NoError(t, err)
		assert.Empty(t, marks)
	})

	t.Run("with a password and an address nobody proved", func(t *testing.T) {
		t.Parallel()
		id := w.unnamed(ctx, t, born)
		require.NoError(t, w.upgrade(ctx, id, identity.NewAccount{
			Names: []identity.Name{address("carol@acme.example")}, PasswordHash: "hash", Unproved: true,
		}))
		u := stays(t, id, `["email"]`)
		assert.Equal(t, "carol@acme.example", u.Email)
		assert.False(t, u.EmailVerified)
		names := w.names(ctx, t, id)
		require.Len(t, names, 1)
		assert.Equal(t, identity.IdentifierUnproved, names[0].State)
	})

	t.Run("a password beside a company's address counts as the company's", func(t *testing.T) {
		t.Parallel()
		beta := w.company(ctx, t, "Beta", "beta.example")
		id := w.unnamed(ctx, t, born)
		require.NoError(t, w.upgrade(ctx, id, identity.NewAccount{
			Names: []identity.Name{address("dave@beta.example")}, PasswordHash: "hash",
		}))
		stays(t, id, `["email"]`)
		marks, err := w.d.Marks.Of(ctx, id)
		require.NoError(t, err)
		require.Len(t, marks, 1)
		assert.Equal(t, door.HeldPassword, marks[0].Kind)
		assert.Equal(t, beta, marks[0].TenantID)
	})

	t.Run("with a provider's account", func(t *testing.T) {
		t.Parallel()
		id := w.unnamed(ctx, t, born)
		require.NoError(t, w.upgrade(ctx, id, identity.NewAccount{Names: []identity.Name{{
			Kind: identity.KindProvider, Source: "google", Value: "1001", Address: "erin@acme.example", Domain: "acme.example",
		}}}))
		u := stays(t, id, `["provider"]`)
		assert.Empty(t, u.Email, "the provider shows the address and does not prove it")
		names := w.names(ctx, t, id)
		require.Len(t, names, 1)
		assert.Equal(t, "1001", names[0].Value)
		assert.False(t, names[0].IsMain)
	})

	t.Run("whether it was invited is told to the project's rule", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		closed := identity.Refuse(connect.CodePermissionDenied, refusal.SignUpByInvitationOnly, "By invitation only.")
		w.access.signUp = func(_ identity.Name, invited bool) error {
			if invited {
				return nil
			}
			return closed
		}
		id := w.unnamed(ctx, t)
		before := w.account(ctx, t, id)
		names := []identity.Name{username("alice")}
		require.ErrorIs(t, w.upgrade(ctx, id, identity.NewAccount{Names: names}), closed)
		assert.Equal(t, before, w.account(ctx, t, id))
		require.NoError(t, w.upgrade(ctx, id, identity.NewAccount{Names: names, InvitationID: "invitation"}))
		assert.Equal(t, "alice", w.account(ctx, t, id).Username)
	})

	t.Run("it gets the address the project issues", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		w.policy.AddressDomain = "id.example.com"
		id := w.unnamed(ctx, t)
		require.NoError(t, w.upgrade(ctx, id, identity.NewAccount{Names: []identity.Name{username("alice")}}))
		assert.Equal(t, "alice@id.example.com", w.account(ctx, t, id).AccountAddress)
	})

	t.Run("a username that nobody gets any more leaves it without one", func(t *testing.T) {
		t.Parallel()
		before := w.account(ctx, t, w.unnamed(ctx, t, born))
		err := w.upgrade(ctx, before.ID, identity.NewAccount{Names: []identity.Name{username("postmaster")}, PasswordHash: "hash"})
		usersRefused(t, err, connect.CodeInvalidArgument, refusal.UsernameInvalid)
		unchanged(t, before)
	})

	t.Run("a name that is held leaves it without one", func(t *testing.T) {
		t.Parallel()
		w.add(ctx, t, identity.User{}, usersEmail("frank@acme.example"))
		before := w.account(ctx, t, w.unnamed(ctx, t, born))
		err := w.upgrade(ctx, before.ID, identity.NewAccount{
			Names: []identity.Name{username("frankie"), address("frank@acme.example")}, Language: "de",
		})
		usersRefused(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld)
		unchanged(t, before)
	})

	t.Run("only an active one without a name", func(t *testing.T) {
		t.Parallel()
		for name, user := range map[string]identity.User{
			"has a name already": {},
			"out of use":         {IsAnonymous: true, Status: identity.StatusDeactivated},
			"waits to go":        {IsAnonymous: true, Status: identity.StatusPendingDeletion, DeletionScheduledAtMs: usersNow},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				before := w.account(ctx, t, w.add(ctx, t, user))
				err := w.upgrade(ctx, before.ID, identity.NewAccount{Names: []identity.Name{username("grace")}})
				usersRefused(t, err, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited)
				unchanged(t, before)
			})
		}
		err := w.upgrade(ctx, identity.NewID(), identity.NewAccount{Names: []identity.Name{username("grace")}})
		usersRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})

	t.Run("no name at all is a fault", func(t *testing.T) {
		t.Parallel()
		before := w.account(ctx, t, w.unnamed(ctx, t))
		err := w.upgrade(ctx, before.ID, identity.NewAccount{Profile: identity.Profile{Name: "Alice"}})
		require.Error(t, err)
		var refused *identity.Refusal
		require.NotErrorAs(t, err, &refused)
		unchanged(t, before)
	})

	t.Run("twice at once names it once", func(t *testing.T) {
		t.Parallel()
		for n := range 10 {
			id := w.unnamed(ctx, t, born)
			as := func(name string) func() error {
				return func() error {
					return w.upgrade(ctx, id, identity.NewAccount{Names: []identity.Name{username(name)}})
				}
			}
			number := strconv.Itoa(n)
			said := usersAtOnce(as("heidi-"+number), as("ivan-"+number))
			first, second := said[0], said[1]
			if first != nil {
				first, second = second, first
			}
			require.NoError(t, first)
			usersRefused(t, second, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited)
			stays(t, id, `["username"]`)
			assert.Len(t, w.names(ctx, t, id), 1)
		}
	})
}

func TestStanding(t *testing.T) {
	t.Parallel()
	w, ctx := newUsersWorld(t)
	// Whoever asks has a token that says a lot. None of it is the account's that is asked about.
	ctx = identity.WithCaller(ctx, identity.Caller{UserID: "another", Claims: identity.Claims{
		Role: roleAdmin, Kind: identity.ClaimChild, Email: "another@acme.example", Tenant: "acme", TenantRole: "owner",
	}})

	alice := w.add(ctx, t, identity.User{}, usersEmail("alice@acme.example"))
	admin := w.add(ctx, t, identity.User{Role: roleAdmin})
	formerly := w.add(ctx, t, identity.User{Role: roleAdmin})
	changed, err := w.d.Users.Change(ctx, formerly, store.UserChange{Role: new(roleMember)}, usersNow)
	require.NoError(t, err)
	require.True(t, changed)
	child := w.add(ctx, t, identity.User{}, usersUsername("bob"))
	w.family.managed[child] = true

	for name, test := range map[string]struct {
		id   string
		want identity.Claims
	}{
		"a member":                       {alice, identity.Claims{Kind: identity.ClaimPerson}},
		"an admin":                       {admin, identity.Claims{Kind: identity.ClaimPerson, Role: roleAdmin}},
		"an admin whose role was taken":  {formerly, identity.Claims{Kind: identity.ClaimPerson}},
		"a child in a guardian's care":   {child, identity.Claims{Kind: identity.ClaimChild}},
		"one without a name":             {w.unnamed(ctx, t), identity.Claims{Kind: identity.ClaimAnonymous}},
		"a non-human identity":           {w.add(ctx, t, identity.User{Kind: identity.UserKindNonHuman, OwnerUserID: alice}), identity.Claims{Kind: identity.ClaimNonHuman}},
		"a non-human identity and admin": {w.add(ctx, t, identity.User{Kind: identity.UserKindNonHuman, OwnerUserID: alice, Role: roleAdmin}), identity.Claims{Kind: identity.ClaimNonHuman, Role: roleAdmin}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claims, err := w.Standing(ctx, test.id)
			require.NoError(t, err)
			assert.Equal(t, test.want, claims, "and no other field")
		})
	}

	for name, id := range map[string]string{
		"out of use":        w.add(ctx, t, identity.User{Status: identity.StatusDeactivated}),
		"merged":            w.add(ctx, t, identity.User{Status: identity.StatusDeactivated, MergedIntoUserID: alice}),
		"waits to go":       w.add(ctx, t, identity.User{Status: identity.StatusPendingDeletion, DeletionScheduledAtMs: usersNow}),
		"gone":              identity.NewID(),
		"never set up":      w.add(ctx, t, identity.User{Status: identity.StatusInvited}),
		"waits for consent": w.add(ctx, t, identity.User{Status: identity.StatusPendingParentalConsent}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claims, err := w.Standing(ctx, id)
			usersRefused(t, err, connect.CodeNotFound, refusal.AccountUnknown)
			assert.Equal(t, identity.Claims{}, claims)
		})
	}
}
