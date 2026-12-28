package store_test

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	usersMade = int64(1_000)
	usersNow  = int64(1_800_000_000_000)
)

// usersID is the id of the account a test calls name. Ids are unique over all projects.
func usersID(ctx context.Context, name string) string { return identity.ProjectOf(ctx).ID + "/" + name }

// usersOne is an active person as Insert takes one, with what change does to them.
func usersOne(ctx context.Context, name string, change ...func(*identity.User)) identity.User {
	u := identity.User{
		ID: usersID(ctx, name), Name: name, Role: identity.RoleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		CreatedAt: time.UnixMilli(usersMade).UTC(), UpdatedAt: time.UnixMilli(usersMade).UTC(),
	}
	for _, c := range change {
		c(&u)
	}
	return u
}

// usersAdd puts one account into the project of ctx and returns its id.
func usersAdd(ctx context.Context, t *testing.T, db *store.DB, name string, change ...func(*identity.User)) string {
	t.Helper()
	u := usersOne(ctx, name, change...)
	require.NoError(t, store.NewUsers(db).Insert(ctx, u))
	return u.ID
}

func usersGet(ctx context.Context, t *testing.T, db *store.DB, userID string) identity.User {
	t.Helper()
	u, err := store.NewUsers(db).Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return *u
}

// usersColumn returns one column of an account that no field of identity.User shows.
func usersColumn[T any](ctx context.Context, t *testing.T, db *store.DB, userID, column string) T {
	t.Helper()
	value, err := store.One[T](ctx, db, "SELECT "+column+" FROM users WHERE project_id = $1 AND id = $2", identity.ProjectOf(ctx).ID, userID)
	require.NoError(t, err)
	require.NotNil(t, value)
	return *value
}

// usersVersion changes with every write of an account's row.
func usersVersion(ctx context.Context, t *testing.T, db *store.DB, userID string) string {
	t.Helper()
	return usersColumn[string](ctx, t, db, userID, "xmin::text || ctid::text")
}

// usersNamed is a proved name that signs in to an account, with what change does to it.
func usersNamed(ctx context.Context, userID, kind, value string, change ...func(*identity.Identifier)) identity.Identifier {
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: kind, Value: value,
		Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: 10, ProvedAtMs: 7,
	}
	if _, domain, ok := strings.Cut(value, "@"); ok {
		row.Address, row.Domain = value, domain
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

func usersMain(row *identity.Identifier) { row.IsMain = true }

func usersRecovers(row *identity.Identifier) { row.Use = identity.ForRecovery }

func usersUnproved(row *identity.Identifier) {
	row.State, row.ProvedAtMs = identity.IdentifierUnproved, 0
}

func usersTakenBack(row *identity.Identifier) {
	row.State, row.TakenBackAtMs = identity.IdentifierTakenBack, 20
}

// usersDigest makes an address one the project keeps only as a digest.
func usersDigest(row *identity.Identifier) {
	row.Value, row.Address, row.ValueKeyVersion = "deadbeef", "", 1
}

func usersNames(users []identity.User) []string {
	names := []string{}
	for _, u := range users {
		names = append(names, u.Name)
	}
	return names
}

// usersWaits says whether do, in a transaction of its own beside the one that runs, has to wait for a lock.
func usersWaits(ctx context.Context, t *testing.T, db *store.DB, do func(ctx context.Context) error) bool {
	t.Helper()
	err := db.InTx(ctx, func(ctx context.Context) error {
		if _, err := db.Exec(ctx, "SET LOCAL lock_timeout = '100ms'"); err != nil {
			return err
		}
		return do(ctx)
	})
	const lockNotAvailable = "55P03"
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == lockNotAvailable {
		return true
	}
	require.NoError(t, err)
	return false
}

// usersAtOnce runs calls from the same moment and returns how many were told yes.
func usersAtOnce(t *testing.T, calls ...func() (bool, error)) int {
	t.Helper()
	var (
		callers sync.WaitGroup
		yes     atomic.Int64
		start   = make(chan struct{})
	)
	for _, call := range calls {
		callers.Go(func() {
			<-start
			ok, err := call()
			assert.NoError(t, err)
			if ok {
				yes.Add(1)
			}
		})
	}
	close(start)
	callers.Wait()
	return int(yes.Load())
}

// usersRefused asserts that the database refused a row by one constraint.
func usersRefused(t *testing.T, err error, constraint string) {
	t.Helper()
	var pg *pgconn.PgError
	require.ErrorAs(t, err, &pg)
	assert.Equal(t, constraint, pg.ConstraintName)
}

func TestUserQuery(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	const byID = "u.project_id = $1 AND u.id = ANY($2) ORDER BY u.id"
	email := func(value string, change ...func(*identity.Identifier)) func(string) identity.Identifier {
		return func(userID string) identity.Identifier {
			return usersNamed(ctx, userID, identity.KindEmail, value, change...)
		}
	}
	phone := func(value string, change ...func(*identity.Identifier)) func(string) identity.Identifier {
		return func(userID string) identity.Identifier {
			return usersNamed(ctx, userID, identity.KindPhone, value, change...)
		}
	}
	username := func(value string, change ...func(*identity.Identifier)) func(string) identity.Identifier {
		return func(userID string) identity.Identifier {
			return usersNamed(ctx, userID, identity.KindUsername, value, change...)
		}
	}
	addedAt := func(atMs int64) func(*identity.Identifier) {
		return func(row *identity.Identifier) { row.AddedAtMs = atMs }
	}
	offered := func(row *identity.Identifier) { row.State, row.OfferedByTenantID = identity.IdentifierOffered, "acme" }

	for n, test := range []struct {
		name  string
		names []func(userID string) identity.Identifier
		want  store.UserNames
	}{
		{"no name", nil, store.UserNames{}},
		{
			"a main address beside another",
			[]func(string) identity.Identifier{email("first@acme.example"), email("main@acme.example", usersMain)},
			store.UserNames{Email: "main@acme.example", EmailState: identity.IdentifierActive, EmailProvedAtMs: 7},
		},
		{
			"a main address that is not proved",
			[]func(string) identity.Identifier{email("unproved@acme.example", usersMain, usersUnproved)},
			store.UserNames{Email: "unproved@acme.example", EmailState: identity.IdentifierUnproved},
		},
		{
			"a main phone",
			[]func(string) identity.Identifier{phone("+15550101"), phone("+15550102", usersMain, addedAt(20))},
			store.UserNames{Phone: "+15550102", PhoneProvedAtMs: 7},
		},
		{
			"a phone beside a main address",
			[]func(string) identity.Identifier{email("both@acme.example", usersMain), phone("+15550103", usersUnproved)},
			store.UserNames{Email: "both@acme.example", EmailState: identity.IdentifierActive, EmailProvedAtMs: 7, Phone: "+15550103"},
		},
		{
			"two phones give the first added",
			[]func(string) identity.Identifier{phone("+15550104", addedAt(30)), phone("+15550105", addedAt(20))},
			store.UserNames{Phone: "+15550105", PhoneProvedAtMs: 7},
		},
		{
			"a phone that only gets the account back",
			[]func(string) identity.Identifier{phone("+15550106", usersRecovers)},
			store.UserNames{},
		},
		{"a username", []func(string) identity.Identifier{username("alice")}, store.UserNames{Username: "alice"}},
		{
			"several usernames give the first added",
			[]func(string) identity.Identifier{username("zoe", addedAt(30)), username("ann", addedAt(20)), username("mia", addedAt(40))},
			store.UserNames{Username: "ann"},
		},
		{
			"a main username beside an older one",
			[]func(string) identity.Identifier{username("old", addedAt(5)), username("main", usersMain, addedAt(30))},
			store.UserNames{Username: "main"},
		},
		{
			"a username and two recovery addresses",
			[]func(string) identity.Identifier{
				username("bob"), email("later@acme.example", usersRecovers, addedAt(30)), email("back@acme.example", usersRecovers),
			},
			store.UserNames{Username: "bob", RecoveryEmail: "back@acme.example"},
		},
		{
			"an offered address is not there",
			[]func(string) identity.Identifier{email("offered@acme.example", usersMain, offered)},
			store.UserNames{},
		},
		{
			"one that was taken back is not there",
			[]func(string) identity.Identifier{email("gone@acme.example", usersMain, usersTakenBack), phone("+15550107", usersTakenBack)},
			store.UserNames{},
		},
		{
			"an address kept as a digest is never shown",
			[]func(string) identity.Identifier{email("secret@acme.example", usersMain, usersDigest)},
			store.UserNames{EmailState: identity.IdentifierActive, EmailProvedAtMs: 7},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			id := usersAdd(ctx, t, db, strconv.Itoa(n))
			for _, name := range test.names {
				require.NoError(t, store.Insert(ctx, db, "identifiers", name(id)))
			}
			row, err := store.One[store.UserRow](ctx, db, store.UserQuery(byID), identity.ProjectOf(ctx).ID, []string{id})
			require.NoError(t, err)
			require.NotNil(t, row)
			assert.Equal(t, test.want, store.UserNamesOf(*row))
			assert.Equal(t, id, row.ID)
		})
	}

	t.Run("three accounts in one statement", func(t *testing.T) {
		t.Parallel()
		one, two, three := usersAdd(ctx, t, db, "x1"), usersAdd(ctx, t, db, "x2"), usersAdd(ctx, t, db, "x3")
		require.NoError(t, store.Insert(ctx, db, "identifiers",
			usersNamed(ctx, one, identity.KindUsername, "one"),
			usersNamed(ctx, three, identity.KindEmail, "three@acme.example", usersMain),
			usersNamed(ctx, three, identity.KindPhone, "+15550108")))
		rows, err := store.All[store.UserRow](ctx, db, store.UserQuery(byID), identity.ProjectOf(ctx).ID, []string{three, one, two})
		require.NoError(t, err)
		require.Len(t, rows, 3)
		assert.Equal(t, store.UserNames{Username: "one"}, store.UserNamesOf(rows[0]))
		assert.Equal(t, store.UserNames{}, store.UserNamesOf(rows[1]))
		assert.Equal(t, store.UserNames{
			Email: "three@acme.example", EmailState: identity.IdentifierActive, EmailProvedAtMs: 7, Phone: "+15550108", PhoneProvedAtMs: 7,
		}, store.UserNamesOf(rows[2]))
	})
}

func TestUserRowUser(t *testing.T) {
	t.Parallel()
	columns := store.UserColumns{
		ID: "alice", ProjectID: "acme", Name: "Alice", Role: identity.RoleAdmin, AvatarURL: "https://example.com/alice.png",
		Status: identity.StatusPendingDeletion, PasswordHash: "hash", QuotaBytes: 1, TotpRequired: true, FailedLoginCount: 2,
		LockedUntilMs: 3, InvitedBy: "bob", InvitedAtMs: 4, LastLoginAtMs: 5, DeactivatedAtMs: 6, CreatedAtMs: 7, UpdatedAtMs: 8,
		IDVVerified: true, IDVVerifiedAtMs: 9, DateOfBirthMs: 10, DateOfBirthPresent: true, ExternalID: "e-1",
		DeletionScheduledAtMs: 11, IsAnonymous: true, AnonymousLastSeenMs: 12, Market: "IN", AccountAddress: "alice@example.com",
		MergedIntoUserID: "carol", PasswordChangeRequired: true, Kind: identity.UserKindNonHuman, OwnerUserID: "dave",
		PendingOwnerUserID: "erin", ManagedByTenantID: "tenant", SetUpAtMs: 13, SetupEpoch: 14,
	}
	names := store.UserNames{
		Email: "alice@acme.example", EmailState: identity.IdentifierActive, EmailProvedAtMs: 15, Phone: "+15550101",
		PhoneProvedAtMs: 16, Username: "alice", RecoveryEmail: "back@example.com",
	}

	t.Run("every column", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, identity.User{
			ID: "alice", Email: "alice@acme.example", Name: "Alice", AvatarURL: "https://example.com/alice.png",
			Role: identity.RoleAdmin, CreatedAt: time.UnixMilli(7).UTC(), UpdatedAt: time.UnixMilli(8).UTC(), TotpRequired: true,
			Status: identity.StatusPendingDeletion, RecoveryEmail: "back@example.com", QuotaBytes: 1, LastLoginAtMs: 5,
			PasswordHash: "hash", FailedLoginCount: 2, LockedUntil: 3, EmailVerified: true, EmailVerifiedAt: 15,
			IDVVerified: true, IDVVerifiedAt: 9, PhoneNumber: "+15550101", PhoneVerified: true, PhoneVerifiedAt: 16,
			DateOfBirthMs: new(int64(10)), Market: "IN", Username: "alice", AccountAddress: "alice@example.com",
			MergedIntoUserID: "carol", PasswordChangeRequired: true, Kind: identity.UserKindNonHuman, OwnerUserID: "dave",
			PendingOwnerUserID: "erin", ManagedByTenantID: "tenant", SetUpAtMs: 13, SetupEpoch: 14, DeletionScheduledAtMs: 11,
			ExternalID: "e-1", IsAnonymous: true, AnonymousLastSeenMs: 12,
		}, store.UserOf(columns, names))
	})
	t.Run("every field of an account is read or worked out later", func(t *testing.T) {
		t.Parallel()
		var unread []string
		user := reflect.ValueOf(store.UserOf(columns, names))
		for n := range user.NumField() {
			if user.Field(n).IsZero() {
				unread = append(unread, user.Type().Field(n).Name)
			}
		}
		assert.ElementsMatch(t, []string{"IsMinor", "AgeBand"}, unread)
	})
	t.Run("no date of birth", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, store.UserOf(store.UserColumns{}, store.UserNames{}).DateOfBirthMs)
	})
	t.Run("born on 1 January 1970", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, new(int64(0)), store.UserOf(store.UserColumns{DateOfBirthPresent: true}, store.UserNames{}).DateOfBirthMs)
	})
	t.Run("names nobody proved", func(t *testing.T) {
		t.Parallel()
		u := store.UserOf(store.UserColumns{}, store.UserNames{
			Email: "alice@acme.example", EmailState: identity.IdentifierUnproved, Phone: "+15550101",
		})
		assert.Equal(t, "alice@acme.example", u.Email)
		assert.False(t, u.EmailVerified)
		assert.Equal(t, "+15550101", u.PhoneNumber)
		assert.False(t, u.PhoneVerified)
	})
}

func TestUsersGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	id := usersAdd(ctx, t, db, "alice")
	require.NoError(t, store.Insert(ctx, db, "identifiers", usersNamed(ctx, id, identity.KindEmail, "alice@acme.example", usersMain)))

	want := usersOne(ctx, "alice", func(u *identity.User) {
		u.Email, u.EmailVerified, u.EmailVerifiedAt = "alice@acme.example", true, 7
	})
	assert.Equal(t, want, usersGet(ctx, t, db, id))

	none, err := users.Get(ctx, usersID(ctx, "nobody"))
	require.NoError(t, err)
	assert.Nil(t, none)

	theirs, err := users.Get(storetest.Project(t, db), id)
	require.NoError(t, err)
	assert.Nil(t, theirs, "another project has no such account")
}

// TestUsersEmailVerified looks at what an address is worth that a company gave: as much as a proved one while the
// company has its domain, and nothing without a proof as soon as it has not.
func TestUsersEmailVerified(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	acme, beta := identity.NewID(), identity.NewID()
	for _, id := range []string{acme, beta} {
		_, err := db.Exec(ctx, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
			VALUES ($1, $2, 'Company', 'claimed', 1, 1)`, id, project)
		require.NoError(t, err)
	}
	domain := func(tenantID, name, status, aliasOf string) string {
		id := identity.NewID()
		require.NoError(t, store.Insert(ctx, db, "domains", identity.Domain{
			ID: id, ProjectID: project, TenantID: tenantID, Domain: name, VerificationMethod: "dns_txt", Status: status,
			AliasOfDomainID: aliasOf, VerifiedAtMs: 1,
		}))
		return id
	}
	main := domain(acme, "acme.example", "verified", "")
	domain(acme, "acme-old.example", "verified", main)
	domain(beta, "beta.example", "verified", "")
	domain(acme, "lost.example", "failed", "")

	given := func(row *identity.Identifier) { row.ProvedAtMs, row.OfferedByTenantID = 0, acme }
	for name, test := range map[string]struct {
		address string
		change  []func(*identity.Identifier)
		want    bool
	}{
		"given by the company that has the domain":        {"a@acme.example", []func(*identity.Identifier){given}, true},
		"given on another name of its domain":             {"b@acme-old.example", []func(*identity.Identifier){given}, true},
		"given by a company, and the domain is another's": {"c@beta.example", []func(*identity.Identifier){given}, false},
		"given by a company that lost the domain":         {"d@lost.example", []func(*identity.Identifier){given}, false},
		"proved, and the company lost the domain": {"e@lost.example", []func(*identity.Identifier){
			func(row *identity.Identifier) { row.OfferedByTenantID = acme },
		}, true},
		"on the company's domain, and nobody gave or proved it": {"f@acme.example", []func(*identity.Identifier){usersUnproved}, false},
		"given and out of use": {"g@acme.example", []func(*identity.Identifier){given, func(row *identity.Identifier) {
			row.State, row.SuspendedAtMs = identity.IdentifierSuspended, 20
		}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := usersAdd(ctx, t, db, test.address)
			row := usersNamed(ctx, id, identity.KindEmail, test.address, append(test.change, usersMain)...)
			require.NoError(t, store.Insert(ctx, db, "identifiers", row))
			u := usersGet(ctx, t, db, id)
			assert.Equal(t, test.address, u.Email)
			assert.Equal(t, test.want, u.EmailVerified)
			assert.Equal(t, row.ProvedAtMs, u.EmailVerifiedAt, "a company's word is no proof")
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				locked, err := store.NewUsers(db).Lock(ctx, id)
				if err == nil {
					assert.Equal(t, []identity.User{u}, locked, "the same under its lock")
				}
				return err
			}))
		})
	}
}

func TestUsersSome(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	alice, bob := usersAdd(ctx, t, db, "alice"), usersAdd(ctx, t, db, "bob")
	require.NoError(t, store.Insert(ctx, db, "identifiers", usersNamed(ctx, bob, identity.KindUsername, "bob")))

	for name, test := range map[string]struct {
		ctx  context.Context
		ids  []string
		want []string
	}{
		"two of three exist": {ctx, []string{bob, usersID(ctx, "nobody"), alice}, []string{"alice", "bob"}},
		"none asked":         {ctx, nil, []string{}},
		"the same one twice": {ctx, []string{alice, alice}, []string{"alice"}},
		"another project's":  {storetest.Project(t, db), []string{alice, bob}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			some, err := users.Some(test.ctx, test.ids)
			require.NoError(t, err)
			assert.Equal(t, test.want, usersNames(some))
		})
	}

	some, err := users.Some(ctx, []string{bob})
	require.NoError(t, err)
	assert.Equal(t, []identity.User{usersOne(ctx, "bob", func(u *identity.User) { u.Username = "bob" })}, some, "with its names")
}

func TestUsersLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	alice, bob, carol := usersAdd(ctx, t, db, "alice"), usersAdd(ctx, t, db, "bob"), usersAdd(ctx, t, db, "carol")
	lock := func(ids ...string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := users.Lock(ctx, ids...)
			return err
		}
	}

	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		locked, err := users.Lock(inside, bob, usersID(ctx, "nobody"), alice)
		require.NoError(t, err)
		assert.Equal(t, []string{"alice", "bob"}, usersNames(locked), "in the order of their ids, without the one that is not there")
		assert.True(t, usersWaits(ctx, t, db, lock(alice)), "a second waits")
		assert.True(t, usersWaits(ctx, t, db, lock(carol, bob)), "a second waits for any of them")
		assert.False(t, usersWaits(ctx, t, db, lock(carol)), "nobody waits for another account")
		none, err := users.Lock(inside)
		assert.Empty(t, none)
		return err
	}))
	assert.False(t, usersWaits(ctx, t, db, lock(alice, bob)), "the lock ends with the transaction")

	both := func(ids ...string) func() (bool, error) {
		return func() (bool, error) { return true, db.InTx(ctx, lock(ids...)) }
	}
	for range 25 {
		assert.Equal(t, 2, usersAtOnce(t, both(alice, bob), both(bob, alice)), "both end, whoever is named first")
	}
}

func TestUserMatch(t *testing.T) {
	t.Parallel()
	const next = 4
	persons := []string{identity.UserKindHuman}
	for name, test := range map[string]struct {
		filter store.UserFilter
		where  string // empty where the case looks only at the arguments
		args   []any
	}{
		"nothing set": {store.UserFilter{}, "NOT u.is_anonymous", nil},
		"a status":    {store.UserFilter{Status: "Active"}, "NOT u.is_anonymous AND u.status = $4", []any{"active"}},
		"kinds":       {store.UserFilter{Kinds: persons}, "NOT u.is_anonymous AND u.identity_kind = ANY($4)", []any{persons}},
		"text":        {store.UserFilter{Text: "Alice"}, "", []any{"%alice%"}},
		"text LIKE and SQL read": {
			store.UserFilter{Text: `50%_o'\`}, "", []any{`%50\%\_o'\\%`},
		},
		"all together": {store.UserFilter{Text: "Alice", Status: "invited", Kinds: persons}, "", []any{"invited", persons, "%alice%"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			where, args := store.UserMatch(test.filter, next)
			if test.where != "" {
				assert.Equal(t, test.where, where)
			}
			assert.Equal(t, test.args, args)

			var named, given []string
			for _, place := range regexp.MustCompile(`\$\d+`).FindAllString(where, -1) {
				if !slices.Contains(named, place) {
					named = append(named, place)
				}
			}
			for n := range args {
				given = append(given, "$"+strconv.Itoa(next+n))
			}
			assert.Equal(t, given, named, "each argument has its place, and each place its argument")
			if test.filter.Text != "" {
				assert.NotContains(t, strings.ToLower(where), strings.ToLower(test.filter.Text), "no value is in the statement")
			}
		})
	}
}

// usersMixed adds accounts of every sort to the project of ctx, the newest named last.
func usersMixed(ctx context.Context, t *testing.T, db *store.DB) {
	t.Helper()
	madeAt := func(atMs int64) func(*identity.User) {
		return func(u *identity.User) { u.CreatedAt = time.UnixMilli(atMs).UTC() }
	}
	ada := usersAdd(ctx, t, db, "ada", madeAt(1_000), func(u *identity.User) { u.Name = "Ada Byron" })
	bob := usersAdd(ctx, t, db, "bob", madeAt(2_000), func(u *identity.User) { u.Status = identity.StatusDeactivated })
	usersAdd(ctx, t, db, "cleo", madeAt(3_000), func(u *identity.User) { u.Name, u.Status = "Cleo O'Neil", identity.StatusInvited })
	usersAdd(ctx, t, db, "dump", madeAt(3_000), func(u *identity.User) {
		u.Name, u.Kind, u.OwnerUserID = `Dump 50% \ off`, identity.UserKindNonHuman, ada
	})
	finn := usersAdd(ctx, t, db, "finn", madeAt(4_000))
	usersAdd(ctx, t, db, "visitor", madeAt(5_000), func(u *identity.User) { u.IsAnonymous = true })
	require.NoError(t, store.Insert(ctx, db, "identifiers",
		usersNamed(ctx, ada, identity.KindEmail, "ada@acme.example", usersMain),
		usersNamed(ctx, ada, identity.KindEmail, "countess@beta.example"),
		usersNamed(ctx, bob, identity.KindUsername, "bob_b"),
		usersNamed(ctx, finn, identity.KindEmail, "finn@acme.example", usersMain, usersDigest),
		usersNamed(ctx, finn, identity.KindEmail, "gone@acme.example", usersTakenBack)))
}

// usersFound are filters and the names of usersMixed each finds, newest first.
var usersFound = map[string]struct {
	filter store.UserFilter
	want   []string
}{
	"no filter": {store.UserFilter{}, []string{"finn", `Dump 50% \ off`, "Cleo O'Neil", "bob", "Ada Byron"}},
	"a status":  {store.UserFilter{Status: identity.StatusActive}, []string{"finn", `Dump 50% \ off`, "Ada Byron"}},
	"another status": {
		store.UserFilter{Status: identity.StatusDeactivated}, []string{"bob"},
	},
	"a kind":                     {store.UserFilter{Kinds: []string{identity.UserKindNonHuman}}, []string{`Dump 50% \ off`}},
	"text in a name":             {store.UserFilter{Text: "BYRON"}, []string{"Ada Byron"}},
	"text in a second address":   {store.UserFilter{Text: "@beta"}, []string{"Ada Byron"}},
	"text in a username":         {store.UserFilter{Text: "b_b"}, []string{"bob"}},
	"a percent sign":             {store.UserFilter{Text: "0% "}, []string{`Dump 50% \ off`}},
	"a percent sign is no star":  {store.UserFilter{Text: "a%n"}, []string{}},
	"an underscore is no letter": {store.UserFilter{Text: "a_a"}, []string{}},
	"a backslash":                {store.UserFilter{Text: `\ o`}, []string{`Dump 50% \ off`}},
	"a quote":                    {store.UserFilter{Text: "o'n"}, []string{"Cleo O'Neil"}},
	"a digest is no text":        {store.UserFilter{Text: "deadbeef"}, []string{}},
	"an address taken back":      {store.UserFilter{Text: "gone@"}, []string{}},
	"nobody":                     {store.UserFilter{Text: "zoe"}, []string{}},
	"all together": {
		store.UserFilter{Text: "o", Status: identity.StatusActive, Kinds: []string{identity.UserKindHuman}}, []string{"Ada Byron"},
	},
}

func TestUsersList(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	usersMixed(ctx, t, db)

	for name, test := range usersFound {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, limit := range []int{1, 2, 100} {
				names, last := []string{}, identity.User{}
				for page := 0; page == 0 || last.ID != ""; page++ {
					var afterMs int64
					if last.ID != "" {
						afterMs = last.CreatedAt.UnixMilli()
					}
					found, err := users.List(ctx, test.filter, afterMs, last.ID, limit)
					require.NoError(t, err)
					require.LessOrEqual(t, len(found), limit)
					names, last = append(names, usersNames(found)...), identity.User{}
					if len(found) > 0 {
						last = found[len(found)-1]
					}
				}
				assert.Equal(t, test.want, names, "in pages of %d", limit)
			}
		})
	}
	t.Run("with their names", func(t *testing.T) {
		t.Parallel()
		found, err := users.List(ctx, store.UserFilter{Text: "byron"}, 0, "", 1)
		require.NoError(t, err)
		require.Len(t, found, 1)
		assert.Equal(t, "ada@acme.example", found[0].Email)
	})
	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		found, err := users.List(storetest.Project(t, db), store.UserFilter{}, 0, "", 100)
		require.NoError(t, err)
		assert.Empty(t, found)
	})
}

func TestUsersCount(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	usersMixed(ctx, t, db)

	for name, test := range usersFound {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n, err := users.Count(ctx, test.filter)
			require.NoError(t, err)
			assert.Len(t, test.want, n)
		})
	}
	n, err := users.Count(storetest.Project(t, db), store.UserFilter{})
	require.NoError(t, err)
	assert.Zero(t, n, "another project has none of them")
}

func TestUsersInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)

	for name, change := range map[string]func(*identity.User){
		"nothing but a name": func(*identity.User) {},
		"every column of a person": func(u *identity.User) {
			u.AvatarURL, u.Role, u.Status = "https://example.com/a.png", identity.RoleAdmin, identity.StatusPendingDeletion
			u.CreatedAt, u.UpdatedAt = time.UnixMilli(1).UTC(), time.UnixMilli(2).UTC()
			u.TotpRequired, u.QuotaBytes, u.LastLoginAtMs = true, 3, 4
			u.PasswordHash, u.PasswordChangeRequired, u.FailedLoginCount, u.LockedUntil = "hash", true, 5, 6
			u.IDVVerified, u.IDVVerifiedAt, u.DateOfBirthMs, u.Market = true, 7, new(int64(8)), "IN"
			u.AccountAddress, u.MergedIntoUserID, u.ExternalID = "alice@example.com", "bob", "e-1"
			u.ManagedByTenantID, u.SetUpAtMs, u.SetupEpoch, u.DeletionScheduledAtMs = "tenant", 9, 10, 11
		},
		"born on 1 January 1970": func(u *identity.User) { u.DateOfBirthMs = new(int64(0)) },
		"an anonymous one":       func(u *identity.User) { u.Name, u.IsAnonymous, u.AnonymousLastSeenMs = "", true, 12 },
		"a non-human identity": func(u *identity.User) {
			u.Kind, u.OwnerUserID, u.PendingOwnerUserID = identity.UserKindNonHuman, "alice", "bob"
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := usersOne(ctx, name, change)
			require.NoError(t, users.Insert(ctx, u))
			assert.Equal(t, u, usersGet(ctx, t, db, u.ID))
		})
	}
	t.Run("its names are not written", func(t *testing.T) {
		t.Parallel()
		id := usersAdd(ctx, t, db, "named", func(u *identity.User) {
			u.Email, u.PhoneNumber, u.Username, u.RecoveryEmail = "alice@acme.example", "+15550101", "alice", "back@example.com"
		})
		assert.Equal(t, usersOne(ctx, "named"), usersGet(ctx, t, db, id))
	})
	t.Run("an external id twice", func(t *testing.T) {
		t.Parallel()
		external := func(u *identity.User) { u.ExternalID = "e-2" }
		usersAdd(ctx, t, db, "external", external)
		err := users.Insert(ctx, usersOne(ctx, "external again", external))
		assert.True(t, store.Violates(err, "users_project_external_id_uidx"), "%v", err)
		usersAdd(storetest.Project(t, db), t, db, "external", external) // Another project may have the same.
	})
	t.Run("a person with an owner", func(t *testing.T) {
		t.Parallel()
		err := users.Insert(ctx, usersOne(ctx, "owned", func(u *identity.User) { u.OwnerUserID = "alice" }))
		usersRefused(t, err, "users_non_human_identity_owner_check")
	})
	t.Run("a non-human identity without an owner", func(t *testing.T) {
		t.Parallel()
		err := users.Insert(ctx, usersOne(ctx, "unowned", func(u *identity.User) { u.Kind = identity.UserKindNonHuman }))
		usersRefused(t, err, "non_human_identity_one_owner")
	})
}

func TestUsersChange(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	made := func(u *identity.User) {
		u.AvatarURL, u.QuotaBytes, u.Market = "https://example.com/a.png", 5, "IN"
	}

	for name, test := range map[string]struct {
		change store.UserChange
		want   func(*identity.User)
	}{
		"a name":     {store.UserChange{Name: new("Alice")}, func(u *identity.User) { u.Name = "Alice" }},
		"no name":    {store.UserChange{Name: new("")}, func(u *identity.User) { u.Name = "" }},
		"a picture":  {store.UserChange{AvatarURL: new("https://example.com/b.png")}, func(u *identity.User) { u.AvatarURL = "https://example.com/b.png" }},
		"a role":     {store.UserChange{Role: new(identity.RoleAdmin)}, func(u *identity.User) { u.Role = identity.RoleAdmin }},
		"no quota":   {store.UserChange{QuotaBytes: new(int64(0))}, func(u *identity.User) { u.QuotaBytes = 0 }},
		"an outside": {store.UserChange{ExternalID: new("e-1")}, func(u *identity.User) { u.ExternalID = "e-1" }},
		"a market":   {store.UserChange{Market: new("US")}, func(u *identity.User) { u.Market = "US" }},
		"two together": {
			store.UserChange{Name: new("Alice"), Market: new("US")}, func(u *identity.User) { u.Name, u.Market = "Alice", "US" },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := usersAdd(ctx, t, db, name, made)
			there, err := users.Change(ctx, id, test.change, usersNow)
			require.NoError(t, err)
			assert.True(t, there)
			changed := func(u *identity.User) { u.UpdatedAt = time.UnixMilli(usersNow).UTC() }
			assert.Equal(t, usersOne(ctx, name, made, test.want, changed), usersGet(ctx, t, db, id))
		})
	}
	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		there, err := users.Change(ctx, usersID(ctx, "nobody"), store.UserChange{Name: new("Alice")}, usersNow)
		require.NoError(t, err)
		assert.False(t, there)
	})
	t.Run("nothing set", func(t *testing.T) {
		t.Parallel()
		_, err := users.Change(ctx, usersAdd(ctx, t, db, "same"), store.UserChange{}, usersNow)
		require.ErrorContains(t, err, "changes nothing")
	})
	t.Run("an external id another account has", func(t *testing.T) {
		t.Parallel()
		usersAdd(ctx, t, db, "first", func(u *identity.User) { u.ExternalID = "e-2" })
		id := usersAdd(ctx, t, db, "second")
		_, err := users.Change(ctx, id, store.UserChange{ExternalID: new("e-2")}, usersNow)
		assert.True(t, store.Violates(err, "users_project_external_id_uidx"), "%v", err)
	})
}

func TestUserSet(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change store.UserChange
		set    string
		args   []any
	}{
		"none":           {store.UserChange{}, "", nil},
		"a name":         {store.UserChange{Name: new("Alice")}, "name = $4", []any{"Alice"}},
		"a picture":      {store.UserChange{AvatarURL: new("a")}, "avatar_url = $4", []any{"a"}},
		"a role":         {store.UserChange{Role: new("admin")}, "role = $4", []any{"admin"}},
		"a quota":        {store.UserChange{QuotaBytes: new(int64(5))}, "quota_bytes = $4", []any{int64(5)}},
		"an external id": {store.UserChange{ExternalID: new("e")}, "external_id = $4", []any{"e"}},
		"a market":       {store.UserChange{Market: new("IN")}, "market = $4", []any{"IN"}},
		"all of them": {
			store.UserChange{
				Name: new("Alice"), AvatarURL: new("a"), Role: new("admin"), QuotaBytes: new(int64(5)), ExternalID: new("e"), Market: new("IN"),
			},
			"name = $4, avatar_url = $5, role = $6, quota_bytes = $7, external_id = $8, market = $9",
			[]any{"Alice", "a", "admin", int64(5), "e", "IN"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			set, args := store.UserSet(test.change, 4)
			assert.Equal(t, test.set, set)
			assert.Equal(t, test.args, args)
		})
	}
	t.Run("every field has a column of its own", func(t *testing.T) {
		t.Parallel()
		var written []string
		fields := reflect.TypeFor[store.UserChange]()
		for n := range fields.NumField() {
			var change store.UserChange
			reflect.ValueOf(&change).Elem().Field(n).Set(reflect.New(fields.Field(n).Type.Elem()))
			set, args := store.UserSet(change, 1)
			column, ok := strings.CutSuffix(set, " = $1")
			assert.True(t, ok, "%s is written as %q", fields.Field(n).Name, set)
			assert.Len(t, args, 1)
			assert.NotContains(t, written, column)
			written = append(written, column)
		}
		assert.Subset(t, strings.Split(store.Columns[store.UserColumns](), ", "), written)
	})
}

func TestUsersSetStatus(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	id := usersAdd(ctx, t, db, "alice")
	deactivatedAt := func(id string) int64 { return usersColumn[int64](ctx, t, db, id, "deactivated_at_ms") }
	move := func(id, from, to string, atMs int64) bool {
		t.Helper()
		moved, err := users.SetStatus(ctx, id, from, to, atMs)
		require.NoError(t, err)
		return moved
	}

	assert.False(t, move(id, identity.StatusInvited, identity.StatusActive, 5), "it is not in the status that is named")
	assert.Equal(t, usersOne(ctx, "alice"), usersGet(ctx, t, db, id))

	assert.True(t, move(id, identity.StatusActive, identity.StatusDeactivated, 10))
	assert.Equal(t, identity.StatusDeactivated, usersGet(ctx, t, db, id).Status)
	assert.Equal(t, int64(10), usersGet(ctx, t, db, id).UpdatedAt.UnixMilli())
	assert.Equal(t, int64(10), deactivatedAt(id))

	assert.True(t, move(id, identity.StatusDeactivated, identity.StatusActive, 20))
	assert.Equal(t, identity.StatusActive, usersGet(ctx, t, db, id).Status)
	assert.Zero(t, deactivatedAt(id))

	merged := usersAdd(ctx, t, db, "merged", func(u *identity.User) {
		u.Status, u.MergedIntoUserID = identity.StatusDeactivated, id
	})
	assert.False(t, move(merged, identity.StatusDeactivated, identity.StatusActive, 30), "a merged account stays as it is")
	assert.Equal(t, identity.StatusDeactivated, usersGet(ctx, t, db, merged).Status)
	assert.False(t, move(usersID(ctx, "nobody"), identity.StatusActive, identity.StatusDeactivated, 30))

	off := func() (bool, error) {
		return users.SetStatus(ctx, id, identity.StatusActive, identity.StatusDeactivated, 40)
	}
	assert.Equal(t, 1, usersAtOnce(t, off, off), "one of two wins")
}

func TestUsersSetDateOfBirth(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)

	t.Run("none yet, then one already", func(t *testing.T) {
		t.Parallel()
		id := usersAdd(ctx, t, db, "alice", func(u *identity.User) { u.Status = identity.StatusPendingParentalConsent })
		first, err := users.SetDateOfBirth(ctx, id, 500, identity.StatusActive, 10)
		require.NoError(t, err)
		assert.True(t, first)
		second, err := users.SetDateOfBirth(ctx, id, 600, identity.StatusPendingParentalConsent, 20)
		require.NoError(t, err)
		assert.False(t, second)
		assert.Equal(t, usersOne(ctx, "alice", func(u *identity.User) {
			u.DateOfBirthMs, u.UpdatedAt = new(int64(500)), time.UnixMilli(10).UTC()
		}), usersGet(ctx, t, db, id))
	})
	t.Run("only one that waits for its deletion goes on waiting for it", func(t *testing.T) {
		t.Parallel()
		waits := func(u *identity.User) { u.Status, u.DeletionScheduledAtMs = identity.StatusPendingDeletion, 900 }
		for status, want := range map[string]int64{
			identity.StatusPendingDeletion: 900, identity.StatusPendingParentalConsent: 0, identity.StatusActive: 0,
		} {
			id := usersAdd(ctx, t, db, "waits for "+status, waits)
			first, err := users.SetDateOfBirth(ctx, id, 500, status, 10)
			require.NoError(t, err)
			assert.True(t, first)
			u := usersGet(ctx, t, db, id)
			assert.Equal(t, status, u.Status)
			assert.Equal(t, want, u.DeletionScheduledAtMs, status)
		}
	})
	t.Run("1 January 1970 is a date", func(t *testing.T) {
		t.Parallel()
		id := usersAdd(ctx, t, db, "bob")
		for _, want := range []bool{true, false} {
			first, err := users.SetDateOfBirth(ctx, id, 0, identity.StatusActive, 10)
			require.NoError(t, err)
			assert.Equal(t, want, first)
		}
		assert.Equal(t, new(int64(0)), usersGet(ctx, t, db, id).DateOfBirthMs)
	})
	t.Run("two at once keep the first", func(t *testing.T) {
		t.Parallel()
		id := usersAdd(ctx, t, db, "carol")
		var kept atomic.Int64
		born := func(atMs int64) func() (bool, error) {
			return func() (bool, error) {
				first, err := users.SetDateOfBirth(ctx, id, atMs, identity.StatusActive, 10)
				if first {
					kept.Store(atMs)
				}
				return first, err
			}
		}
		assert.Equal(t, 1, usersAtOnce(t, born(500), born(600)))
		assert.Equal(t, new(kept.Load()), usersGet(ctx, t, db, id).DateOfBirthMs)
	})
}

func TestUsersSetChecked(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	id := usersAdd(ctx, t, db, "alice")

	for _, atMs := range []int64{10, 20} {
		require.NoError(t, users.SetChecked(ctx, id, atMs))
		assert.Equal(t, usersOne(ctx, "alice", func(u *identity.User) {
			u.IDVVerified, u.IDVVerifiedAt, u.UpdatedAt = true, atMs, time.UnixMilli(atMs).UTC()
		}), usersGet(ctx, t, db, id))
	}
	require.ErrorIs(t, users.SetChecked(ctx, usersID(ctx, "nobody"), 30), store.ErrUserGone)
}

func TestUsersHoldAccountAddress(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	hold := func(address string) func(context.Context) error {
		return func(ctx context.Context) error { return users.HoldAccountAddress(ctx, address) }
	}
	require.ErrorIs(t, users.HoldAccountAddress(ctx, "alice@example.com"), store.ErrNoTransaction)

	other := storetest.Project(t, db)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		require.NoError(t, users.HoldAccountAddress(inside, "alice@example.com"))
		assert.True(t, usersWaits(ctx, t, db, hold("alice@example.com")), "a second waits")
		assert.False(t, usersWaits(ctx, t, db, hold("alice-2@example.com")), "nobody waits for another address")
		assert.False(t, usersWaits(other, t, db, hold("alice@example.com")), "nobody waits for another project")
		return nil
	}))
	assert.False(t, usersWaits(ctx, t, db, hold("alice@example.com")), "it ends with the transaction")
}

func TestUsersSetAccountAddress(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	give := func(ctx context.Context, id, from, to string) bool {
		t.Helper()
		given, err := users.SetAccountAddress(ctx, id, from, to, 10)
		require.NoError(t, err)
		return given
	}
	alice, bob := usersAdd(ctx, t, db, "alice"), usersAdd(ctx, t, db, "bob")

	assert.True(t, give(ctx, alice, "", "alice@example.com"))
	assert.Equal(t, usersOne(ctx, "alice", func(u *identity.User) {
		u.AccountAddress, u.UpdatedAt = "alice@example.com", time.UnixMilli(10).UTC()
	}), usersGet(ctx, t, db, alice))
	assert.False(t, give(ctx, alice, "alice@example.com", "alice@example.com"), "the same again is no change")
	assert.False(t, give(ctx, alice, "", "other@example.com"), "it has one that the caller does not know of")
	assert.True(t, give(ctx, alice, "alice@example.com", "ally@example.com"), "a rename")
	assert.Equal(t, "ally@example.com", usersGet(ctx, t, db, alice).AccountAddress)

	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		assert.False(t, give(ctx, bob, "", "ally@example.com"), "another account has it")
		assert.True(t, give(ctx, bob, "", "ally-2@example.com"), "and the transaction goes on")
		return nil
	}))
	assert.Equal(t, "ally-2@example.com", usersGet(ctx, t, db, bob).AccountAddress)

	other := storetest.Project(t, db)
	assert.True(t, give(other, usersAdd(other, t, db, "alice"), "", "ally@example.com"), "each project has its own")

	take := func(id string) func() (given bool, err error) {
		return func() (given bool, err error) {
			err = db.InTx(ctx, func(ctx context.Context) error {
				if err := users.HoldAccountAddress(ctx, "free@example.com"); err != nil {
					return err
				}
				given, err = users.SetAccountAddress(ctx, id, "", "free@example.com", 20)
				return err
			})
			return given, err
		}
	}
	assert.Equal(t, 1, usersAtOnce(t, take(usersAdd(ctx, t, db, "carol")), take(usersAdd(ctx, t, db, "dave"))))
}

func TestUsersSetPassword(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	id := usersAdd(ctx, t, db, "alice")

	for n, test := range []struct {
		name, hash string
		change     bool
	}{
		{"the first", "one", false},
		{"another", "two", false},
		{"one that has to be changed", "three", true},
		{"their own again", "four", false},
		{"none", "", false},
	} {
		atMs := int64(n + 1)
		require.NoError(t, users.SetPassword(ctx, id, test.hash, test.change, atMs), test.name)
		assert.Equal(t, usersOne(ctx, "alice", func(u *identity.User) {
			u.PasswordHash, u.PasswordChangeRequired, u.UpdatedAt = test.hash, test.change, time.UnixMilli(atMs).UTC()
		}), usersGet(ctx, t, db, id), test.name)
	}

	locked := usersAdd(ctx, t, db, "bob", func(u *identity.User) { u.FailedLoginCount, u.LockedUntil = 5, usersNow })
	require.NoError(t, users.SetPassword(ctx, locked, "new", false, 10))
	bob := usersGet(ctx, t, db, locked)
	assert.Zero(t, bob.FailedLoginCount)
	assert.Zero(t, bob.LockedUntil, "a locked account is free")

	require.ErrorIs(t, users.SetPassword(ctx, usersID(ctx, "nobody"), "hash", false, 10), store.ErrUserGone)
}

func TestUsersPasswordStill(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)

	for name, test := range map[string]struct {
		hash          string
		lockedUntilMs int64
		asked         string
		want          bool
	}{
		"still":               {"hash", 0, "hash", true},
		"changed":             {"another", 0, "hash", false},
		"taken away":          {"", 0, "hash", false},
		"locked":              {"hash", usersNow + 1, "hash", false},
		"a lock that ran out": {"hash", usersNow, "hash", true},
		"no hash is no match": {"", 0, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := usersAdd(ctx, t, db, name, func(u *identity.User) { u.PasswordHash, u.LockedUntil = test.hash, test.lockedUntilMs })
			still, err := users.PasswordStill(ctx, id, test.asked, usersNow)
			require.NoError(t, err)
			assert.Equal(t, test.want, still)
		})
	}
	t.Run("a change waits for it", func(t *testing.T) {
		t.Parallel()
		id := usersAdd(ctx, t, db, "alice", func(u *identity.User) { u.PasswordHash = "hash" })
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			still, err := users.PasswordStill(inside, id, "hash", usersNow)
			assert.True(t, still)
			assert.True(t, usersWaits(ctx, t, db, func(ctx context.Context) error {
				return users.SetPassword(ctx, id, "another", false, usersNow)
			}))
			return err
		}))
	})
}

func TestUsersCountWrong(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	const (
		most   = 3
		locked = usersNow + 1_000
	)
	id := usersAdd(ctx, t, db, "alice")

	for _, step := range []struct {
		name              string
		untilMs, nowMs    int64
		count             int
		wantLockedUntilMs int64
	}{
		{"the first", locked, usersNow, 1, 0},
		{"the second", locked, usersNow, 2, 0},
		{"the one that locks", locked, usersNow, 3, locked},
		{"one while it is locked does not lengthen the lock", locked + 500, usersNow + 500, 4, locked},
		{"the first after the lock", locked + 1_000, locked, 1, 0},
		{"the second after the lock", locked + 1_000, locked, 2, 0},
		{"the one that locks again", locked + 1_000, locked, 3, locked + 1_000},
	} {
		n, err := users.CountWrong(ctx, id, most, step.untilMs, step.nowMs)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.count, n, step.name)
		u := usersGet(ctx, t, db, id)
		assert.Equal(t, step.count, u.FailedLoginCount, step.name)
		assert.Equal(t, step.wantLockedUntilMs, u.LockedUntil, step.name)
	}

	n, err := users.CountWrong(ctx, usersID(ctx, "nobody"), most, locked, usersNow)
	require.NoError(t, err)
	assert.Zero(t, n)

	const tries = 10
	bob := usersAdd(ctx, t, db, "bob")
	counts := make(chan int, tries)
	try := func() (bool, error) {
		n, err := users.CountWrong(ctx, bob, tries, locked, usersNow)
		counts <- n
		return n == tries, err
	}
	assert.Equal(t, 1, usersAtOnce(t, slices.Repeat([]func() (bool, error){try}, tries)...), "one of ten at once is the tenth")
	close(counts)
	var seen []int
	for n := range counts {
		seen = append(seen, n)
	}
	assert.ElementsMatch(t, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, seen)
	assert.Equal(t, locked, usersGet(ctx, t, db, bob).LockedUntil)
}

func TestUsersClearWrong(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)

	some := usersAdd(ctx, t, db, "alice", func(u *identity.User) { u.FailedLoginCount, u.LockedUntil = 5, usersNow })
	require.NoError(t, users.ClearWrong(ctx, some))
	assert.Equal(t, usersOne(ctx, "alice"), usersGet(ctx, t, db, some))

	before := usersVersion(ctx, t, db, some)
	require.NoError(t, users.ClearWrong(ctx, some))
	assert.Equal(t, before, usersVersion(ctx, t, db, some), "with nothing to clear nothing is written")

	require.NoError(t, users.ClearWrong(ctx, usersID(ctx, "nobody")))
}

func TestUsersSetTwoSteps(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	id := usersAdd(ctx, t, db, "alice")

	for n, on := range []bool{true, false} {
		atMs := int64(n + 1)
		require.NoError(t, users.SetTwoSteps(ctx, id, on, atMs))
		assert.Equal(t, usersOne(ctx, "alice", func(u *identity.User) {
			u.TotpRequired, u.UpdatedAt = on, time.UnixMilli(atMs).UTC()
		}), usersGet(ctx, t, db, id))
	}
	require.ErrorIs(t, users.SetTwoSteps(ctx, usersID(ctx, "nobody"), true, 3), store.ErrUserGone)
}

func TestUsersSetDeletion(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	id := usersAdd(ctx, t, db, "alice")
	set := func(id string, dueAtMs, atMs int64) bool {
		t.Helper()
		done, err := users.SetDeletion(ctx, id, dueAtMs, atMs)
		require.NoError(t, err)
		return done
	}

	assert.False(t, set(id, 0, 5), "it does not wait, so nothing is undone")
	assert.True(t, set(id, usersNow, 10))
	waits := usersOne(ctx, "alice", func(u *identity.User) {
		u.Status, u.DeletionScheduledAtMs, u.UpdatedAt = identity.StatusPendingDeletion, usersNow, time.UnixMilli(10).UTC()
	})
	assert.Equal(t, waits, usersGet(ctx, t, db, id))
	assert.False(t, set(id, usersNow+1, 20), "it waits already")
	assert.Equal(t, waits, usersGet(ctx, t, db, id))
	assert.True(t, set(id, 0, 30), "it is undone")
	assert.Equal(t, usersOne(ctx, "alice", func(u *identity.User) { u.UpdatedAt = time.UnixMilli(30).UTC() }), usersGet(ctx, t, db, id))

	off := usersAdd(ctx, t, db, "bob", func(u *identity.User) { u.Status = identity.StatusDeactivated })
	assert.False(t, set(off, usersNow, 10), "one that is out of use stays")
	assert.False(t, set(off, 0, 10))
	assert.Equal(t, identity.StatusDeactivated, usersGet(ctx, t, db, off).Status)

	for n := range 10 {
		due := usersAdd(ctx, t, db, strconv.Itoa(n), func(u *identity.User) {
			u.Status, u.DeletionScheduledAtMs = identity.StatusPendingDeletion, usersNow
		})
		assert.Equal(t, 1, usersAtOnce(t,
			func() (bool, error) { return users.SetDeletion(ctx, due, 0, usersNow) },
			func() (bool, error) { return users.Delete(ctx, due, identity.StatusPendingDeletion) },
		), "it is brought back or deleted, never both")
	}
}

func TestUsersDueForDeletion(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	due := func(atMs int64) func(*identity.User) {
		return func(u *identity.User) { u.Status, u.DeletionScheduledAtMs = identity.StatusPendingDeletion, atMs }
	}
	now := usersAdd(ctx, t, db, "due now", due(usersNow))
	long := usersAdd(ctx, t, db, "long due", due(5))
	usersAdd(ctx, t, db, "not yet", due(usersNow+1))
	usersAdd(ctx, t, db, "active again", due(5), func(u *identity.User) { u.Status = identity.StatusActive })
	usersAdd(ctx, t, db, "no time", due(0))
	usersAdd(storetest.Project(t, db), t, db, "another project's", due(5))

	for limit, want := range map[int][]string{100: {long, now}, 1: {long}} {
		found, err := users.DueForDeletion(ctx, usersNow, limit)
		require.NoError(t, err)
		assert.Equal(t, want, found)
	}
}

func TestUsersIdle(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	seen := func(atMs int64) func(*identity.User) {
		return func(u *identity.User) { u.IsAnonymous, u.AnonymousLastSeenMs = true, atMs }
	}
	idle := usersAdd(ctx, t, db, "idle", seen(usersNow-1))
	longest := usersAdd(ctx, t, db, "longest", seen(5))
	usersAdd(ctx, t, db, "seen then", seen(usersNow))
	named := usersAdd(ctx, t, db, "named", seen(5))
	got, err := users.GetName(ctx, named, "Alice", "", 10)
	require.NoError(t, err)
	require.True(t, got)
	usersAdd(storetest.Project(t, db), t, db, "another project's", seen(5))

	for limit, want := range map[int][]string{100: {longest, idle}, 1: {longest}} {
		found, err := users.Idle(ctx, usersNow, limit)
		require.NoError(t, err)
		assert.Equal(t, want, found)
	}
}

func TestUsersSeen(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)

	for name, test := range map[string]struct {
		anonymous              bool
		signIn                 bool
		atMs                   int64
		wantSignedIn, wantSeen int64
	}{
		"a person signs in":                       {false, true, 60, 60, 0},
		"a person signs in, told late":            {false, true, 40, 50, 0},
		"a session of a person is renewed":        {false, false, 60, 50, 0},
		"a visitor comes in":                      {true, true, 60, 60, 60},
		"a session of a visitor is renewed":       {true, false, 60, 50, 60},
		"a renewal of a visitor that came late":   {true, false, 40, 50, 50},
		"a visitor comes in, told late":           {true, true, 40, 50, 50},
		"a visitor's session at the same instant": {true, false, 50, 50, 50},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := usersAdd(ctx, t, db, name, func(u *identity.User) {
				u.LastLoginAtMs = 50
				if test.anonymous {
					u.IsAnonymous, u.AnonymousLastSeenMs = true, 50
				}
			})
			before := usersVersion(ctx, t, db, id)
			require.NoError(t, users.Seen(ctx, id, test.signIn, test.atMs))
			u := usersGet(ctx, t, db, id)
			assert.Equal(t, test.wantSignedIn, u.LastLoginAtMs)
			assert.Equal(t, test.wantSeen, u.AnonymousLastSeenMs)
			assert.Equal(t, time.UnixMilli(usersMade).UTC(), u.UpdatedAt, "being used is no change of the account")
			if !test.anonymous && !test.signIn {
				assert.Equal(t, before, usersVersion(ctx, t, db, id), "nothing is written")
			}
		})
	}
}

func TestUsersGetName(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	anonymous := func(u *identity.User) { u.Name, u.IsAnonymous, u.AnonymousLastSeenMs = "", true, 5 }

	id := usersAdd(ctx, t, db, "alice", anonymous)
	got, err := users.GetName(ctx, id, "Alice", "hash", 10)
	require.NoError(t, err)
	assert.True(t, got)
	named := usersOne(ctx, "alice", func(u *identity.User) {
		u.Name, u.PasswordHash, u.UpdatedAt = "Alice", "hash", time.UnixMilli(10).UTC()
	})
	assert.Equal(t, named, usersGet(ctx, t, db, id))

	got, err = users.GetName(ctx, id, "Mallory", "", 20)
	require.NoError(t, err)
	assert.False(t, got, "a person has a name already")
	assert.Equal(t, named, usersGet(ctx, t, db, id))

	off := usersAdd(ctx, t, db, "bob", anonymous, func(u *identity.User) { u.Status = identity.StatusDeactivated })
	got, err = users.GetName(ctx, off, "Bob", "", 20)
	require.NoError(t, err)
	assert.False(t, got, "one that is out of use gets none")

	carol := usersAdd(ctx, t, db, "carol", anonymous)
	name := func() (bool, error) { return users.GetName(ctx, carol, "Carol", "", 10) }
	assert.Equal(t, 1, usersAtOnce(t, name, name))
}

// usersManaged makes an account one that a company made and that was set up once.
func usersManaged(u *identity.User) {
	u.ManagedByTenantID, u.SetUpAtMs, u.SetupEpoch = "tenant", 5, 3
	u.PasswordHash, u.PasswordChangeRequired, u.TotpRequired = "hash", true, true
	u.FailedLoginCount, u.LockedUntil = 4, usersNow
}

func TestUsersStartSetup(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	id := usersAdd(ctx, t, db, "alice", usersManaged)

	epoch, err := users.StartSetup(ctx, id, false, 10)
	require.NoError(t, err)
	assert.Equal(t, int64(4), epoch)
	assert.Equal(t, usersOne(ctx, "alice", usersManaged, func(u *identity.User) {
		u.SetupEpoch, u.UpdatedAt = 4, time.UnixMilli(10).UTC()
	}), usersGet(ctx, t, db, id), "a next number only")

	epoch, err = users.StartSetup(ctx, id, true, 20)
	require.NoError(t, err)
	assert.Equal(t, int64(5), epoch)
	assert.Equal(t, usersOne(ctx, "alice", func(u *identity.User) {
		u.Status, u.ManagedByTenantID, u.SetUpAtMs, u.SetupEpoch = identity.StatusInvited, "tenant", 5, 5
		u.UpdatedAt = time.UnixMilli(20).UTC()
	}), usersGet(ctx, t, db, id), "all that signs in is gone, and when it was first set up stays")

	for name, change := range map[string]func(*identity.User){
		"a person made it": func(*identity.User) {},
		"it was merged":    func(u *identity.User) { u.ManagedByTenantID, u.MergedIntoUserID = "tenant", id },
	} {
		_, err := users.StartSetup(ctx, usersAdd(ctx, t, db, name, change), true, 10)
		require.ErrorIs(t, err, store.ErrUserGone, name)
	}
	_, err = users.StartSetup(ctx, usersID(ctx, "nobody"), false, 10)
	require.ErrorIs(t, err, store.ErrUserGone)

	epochs := make(chan int64, 2)
	next := func() (bool, error) {
		epoch, err := users.StartSetup(ctx, id, false, 30)
		epochs <- epoch
		return epoch > 0, err
	}
	assert.Equal(t, 2, usersAtOnce(t, next, next))
	assert.ElementsMatch(t, []int64{6, 7}, []int64{<-epochs, <-epochs}, "two at once get two numbers")
}

func TestUsersSetUp(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	waits := func(u *identity.User) {
		u.Name, u.Status, u.ManagedByTenantID, u.SetupEpoch = "", identity.StatusInvited, "tenant", 1
	}
	setUp := func(id string, epoch, atMs int64) (first, ok bool) {
		t.Helper()
		first, ok, err := users.SetUp(ctx, id, "Alice", "hash", epoch, atMs)
		require.NoError(t, err)
		return first, ok
	}

	id := usersAdd(ctx, t, db, "alice", waits)
	first, ok := setUp(id, 1, 10)
	assert.True(t, ok)
	assert.True(t, first)
	assert.Equal(t, usersOne(ctx, "alice", func(u *identity.User) {
		u.Name, u.PasswordHash, u.ManagedByTenantID, u.SetUpAtMs, u.SetupEpoch = "Alice", "hash", "tenant", 10, 2
		u.UpdatedAt = time.UnixMilli(10).UTC()
	}), usersGet(ctx, t, db, id))

	_, ok = setUp(id, 2, 15)
	assert.False(t, ok, "it is active already")

	epoch, err := users.StartSetup(ctx, id, true, 20)
	require.NoError(t, err)
	_, ok = setUp(id, 1, 25)
	assert.False(t, ok, "an old number opens nothing")
	assert.Equal(t, identity.StatusInvited, usersGet(ctx, t, db, id).Status)
	first, ok = setUp(id, epoch, 30)
	assert.True(t, ok)
	assert.False(t, first, "it was set up before")
	assert.Equal(t, int64(10), usersGet(ctx, t, db, id).SetUpAtMs)

	bob := usersAdd(ctx, t, db, "bob", waits)
	first, ok, err = users.SetUp(ctx, bob, "Bob", "", 1, 10)
	require.NoError(t, err)
	assert.True(t, first && ok)
	assert.Empty(t, usersGet(ctx, t, db, bob).PasswordHash, "without a password")

	carol := usersAdd(ctx, t, db, "carol", waits)
	once := func() (bool, error) {
		_, ok, err := users.SetUp(ctx, carol, "Carol", "hash", 1, 10)
		return ok, err
	}
	assert.Equal(t, 1, usersAtOnce(t, once, once))
}

func TestUsersSetMerged(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	into := usersAdd(ctx, t, db, "alice")
	id := usersAdd(ctx, t, db, "bob", func(u *identity.User) {
		u.PasswordHash, u.PasswordChangeRequired, u.TotpRequired, u.AccountAddress = "hash", true, true, "bob@example.com"
	})

	require.NoError(t, users.SetMerged(ctx, id, into, 10))
	merged := usersOne(ctx, "bob", func(u *identity.User) {
		u.Status, u.MergedIntoUserID, u.UpdatedAt = identity.StatusDeactivated, into, time.UnixMilli(10).UTC()
	})
	assert.Equal(t, merged, usersGet(ctx, t, db, id))
	assert.Equal(t, int64(10), usersColumn[int64](ctx, t, db, id, "deactivated_at_ms"))

	require.ErrorIs(t, users.SetMerged(ctx, id, usersID(ctx, "carol"), 20), store.ErrUserGone, "it was merged already")
	assert.Equal(t, merged, usersGet(ctx, t, db, id))

	given, err := users.SetAccountAddress(ctx, into, "", "bob@example.com", 30)
	require.NoError(t, err)
	assert.True(t, given, "the address it was issued is free")
}

func TestUsersDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	users := store.NewUsers(db)
	project := identity.ProjectOf(ctx).ID
	tables := []string{"identifiers", "credentials_under_tenant", "passkeys", "totp_secrets", "recovery_codes", "password_reset_tokens"}
	fill := func(id, name string) {
		t.Helper()
		require.NoError(t, store.Insert(ctx, db, "identifiers", usersNamed(ctx, id, identity.KindUsername, name)))
		require.NoError(t, store.Insert(ctx, db, "credentials_under_tenant", identity.CredentialUnderTenant{
			ProjectID: project, UserID: id, Kind: "password", TenantID: "tenant", AddedAtMs: 1,
		}))
		require.NoError(t, store.Insert(ctx, db, "passkeys", store.Passkey{
			ID: identity.NewID(), ProjectID: project, UserID: id, CredentialID: name, CreatedAtMs: 1,
		}))
		require.NoError(t, store.Insert(ctx, db, "totp_secrets", store.TotpSecret{
			ID: identity.NewID(), ProjectID: project, UserID: id, SecretEncrypted: "sealed", Verified: true, CreatedAtMs: 1,
		}))
		require.NoError(t, store.NewRecoveryCodes(db).Replace(ctx, id, []string{name}, 1))
		require.NoError(t, store.NewPasswordResetTokens(db).Insert(ctx, store.PasswordResetToken{
			ID: identity.NewID(), ProjectID: project, UserID: id, TokenHash: name, ExpiresAtMs: usersNow, CreatedAtMs: 1,
		}))
	}
	rows := func(table, id string) int {
		t.Helper()
		n, err := store.One[int](ctx, db, "SELECT count(*) FROM "+table+" WHERE project_id = $1 AND user_id = $2", project, id)
		require.NoError(t, err)
		return *n
	}
	remove := func(ctx context.Context, id, status string) bool {
		t.Helper()
		there, err := users.Delete(ctx, id, status)
		require.NoError(t, err)
		return there
	}
	alice, bob := usersAdd(ctx, t, db, "alice"), usersAdd(ctx, t, db, "bob")
	fill(alice, "alice")
	fill(bob, "bob")

	assert.False(t, remove(ctx, alice, identity.StatusPendingDeletion), "it is in another status")
	assert.False(t, remove(storetest.Project(t, db), alice, ""), "it is another project's")
	assert.Equal(t, usersOne(ctx, "alice", func(u *identity.User) { u.Username = "alice" }), usersGet(ctx, t, db, alice))

	assert.True(t, remove(ctx, alice, identity.StatusActive))
	assert.False(t, remove(ctx, alice, ""), "it is gone")
	for _, table := range tables {
		assert.Zero(t, rows(table, alice), table)
		assert.Equal(t, 1, rows(table, bob), table)
	}
	assert.True(t, remove(ctx, bob, ""), "in any status")
}
