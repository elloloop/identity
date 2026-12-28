package store_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// namesRow is a proved identifier of the nth account that storetest.Accounts made, with what change does to it.
func namesRow(ctx context.Context, account int, kind, value string, change ...func(*identity.Identifier)) identity.Identifier {
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: storetest.AccountID(ctx, account),
		Kind: kind, Value: value, Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: 10, ProvedAtMs: 10,
	}
	if _, domain, ok := strings.Cut(value, "@"); ok && kind == identity.KindEmail {
		row.Address, row.Domain = value, domain
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

// namesAdd puts rows into the table and returns their ids.
func namesAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.Identifier) []string {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "identifiers", rows...))
	ids := make([]string, len(rows))
	for n, row := range rows {
		ids[n] = row.ID
	}
	return ids
}

func namesState(state string) func(*identity.Identifier) {
	return func(row *identity.Identifier) { row.State = state }
}

// namesTakenBack makes a row one that a company, or its holder where tenantID is empty, took off.
func namesTakenBack(tenantID string, atMs int64) func(*identity.Identifier) {
	return func(row *identity.Identifier) {
		row.State, row.TakenBackByTenantID, row.TakenBackAtMs = identity.IdentifierTakenBack, tenantID, atMs
	}
}

// namesAt makes a row an account at a provider or at a company's sign-in that names an address.
func namesAt(source, address string) func(*identity.Identifier) {
	return func(row *identity.Identifier) {
		_, domain, _ := strings.Cut(address, "@")
		row.Source, row.Address, row.Domain = source, address, domain
	}
}

// namesIDs returns the ids of rows in their order, and nil for none.
func namesIDs(rows []identity.Identifier) []string {
	var ids []string
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	return ids
}

// namesRead returns one identifier as it is stored, whatever its state.
func namesRead(ctx context.Context, t *testing.T, db *store.DB, id string) identity.Identifier {
	t.Helper()
	row, err := store.One[identity.Identifier](ctx, db, "SELECT "+store.Columns[identity.Identifier]()+
		" FROM identifiers WHERE project_id = $1 AND id = $2", identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// namesWaits says whether do, in a transaction beside the one that runs, has to wait for a lock.
func namesWaits(ctx context.Context, t *testing.T, db *store.DB, do func(ctx context.Context) error) bool {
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

func TestIdentifiersHold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	held := identity.Name{Kind: identity.KindProvider, Source: "google", Value: "1001"}

	require.ErrorIs(t, identifiers.Hold(ctx, held), store.ErrNoTransaction)
	other := storetest.Project(t, db)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := identifiers.Hold(inside, held); err != nil {
			return err
		}
		for _, tc := range []struct {
			name string
			ctx  context.Context
			asks identity.Name
			want bool
		}{
			{"the same name", ctx, held, true},
			{"another value", ctx, identity.Name{Kind: held.Kind, Source: held.Source, Value: "1002"}, false},
			{"the same value of another kind", ctx, identity.Name{Kind: identity.KindCompany, Source: held.Source, Value: held.Value}, false},
			{"the same value of another source", ctx, identity.Name{Kind: held.Kind, Source: "github", Value: held.Value}, false},
			{"the same name in another project", other, held, false},
			{"the same name with another address on it", ctx, identity.Name{Kind: held.Kind, Source: held.Source, Value: held.Value, Address: "alice@example.com"}, true},
		} {
			waits := namesWaits(tc.ctx, t, db, func(ctx context.Context) error { return identifiers.Hold(ctx, tc.asks) })
			assert.Equal(t, tc.want, waits, tc.name)
		}
		return nil
	}))
	assert.False(t, namesWaits(ctx, t, db, func(ctx context.Context) error { return identifiers.Hold(ctx, held) }), "it is free after the transaction")
}

func TestIdentifiersHolders(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 2)
	other := storetest.Project(t, db)
	storetest.Accounts(other, t, db, 1)

	email := func(value string) identity.Name { return identity.Name{Kind: identity.KindEmail, Value: value} }
	rows := []identity.Identifier{
		namesRow(ctx, 1, identity.KindEmail, "alice@example.com"),
		namesRow(ctx, 1, identity.KindEmail, "gone@example.com", namesTakenBack("tenant-acme", 20)),
		namesRow(ctx, 2, identity.KindEmail, "offered@example.com", namesState(identity.IdentifierOffered)),
		namesRow(ctx, 2, identity.KindEmail, "unproved@example.com", namesState(identity.IdentifierUnproved)),
		namesRow(ctx, 2, identity.KindEmail, "suspended@example.com", namesState(identity.IdentifierSuspended)),
		namesRow(ctx, 2, identity.KindProvider, "alice@example.com", namesAt("google", "alice@example.com")),
		namesRow(ctx, 2, identity.KindEmail, "digest-under-the-older-key", func(row *identity.Identifier) { row.ValueKeyVersion = 1 }),
	}
	ids := namesAdd(ctx, t, db, rows...)
	namesAdd(other, t, db, namesRow(other, 1, identity.KindEmail, "elsewhere@example.com"))

	hundred := make([]identity.Name, 0, 100)
	for n := range 97 {
		hundred = append(hundred, email("nobody"+strconv.Itoa(n)+"@example.com"))
	}
	hundred = append(hundred, email("alice@example.com"), email("offered@example.com"), email("unproved@example.com"))

	for _, tc := range []struct {
		name  string
		names []identity.Name
		want  []string
	}{
		{"held", []identity.Name{email("alice@example.com")}, []string{ids[0]}},
		{"nobody", []identity.Name{email("nobody@example.com")}, nil},
		{"taken back", []identity.Name{email("gone@example.com")}, nil},
		{"two forms of one name", []identity.Name{email("digest-under-the-newer-key"), email("digest-under-the-older-key")}, []string{ids[6]}},
		{"the same name asked twice", []identity.Name{email("alice@example.com"), email("alice@example.com")}, []string{ids[0]}},
		{"offered", []identity.Name{email("offered@example.com")}, []string{ids[2]}},
		{"unproved", []identity.Name{email("unproved@example.com")}, []string{ids[3]}},
		{"suspended", []identity.Name{email("suspended@example.com")}, []string{ids[4]}},
		{"the same address at a provider", []identity.Name{{Kind: identity.KindProvider, Source: "google", Value: "alice@example.com"}}, []string{ids[5]}},
		{"at another provider", []identity.Name{{Kind: identity.KindProvider, Source: "github", Value: "alice@example.com"}}, nil},
		{"a hundred names", hundred, []string{ids[0], ids[2], ids[3]}},
		{"another project's", []identity.Name{email("elsewhere@example.com")}, nil},
		{"no name", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, err := identifiers.Holders(ctx, tc.names, false)
			require.NoError(t, err)
			assert.ElementsMatch(t, tc.want, namesIDs(found))
			assert.True(t, slices.IsSortedFunc(found, func(a, b identity.Identifier) int { return strings.Compare(a.ID, b.ID) }))
		})
	}

	t.Run("locked or not", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			found, err := identifiers.Holders(inside, []identity.Name{email("alice@example.com")}, true)
			if err != nil {
				return err
			}
			assert.Equal(t, rows[0], found[0])
			for _, lock := range []bool{true, false} {
				waits := namesWaits(ctx, t, db, func(ctx context.Context) error {
					_, err := identifiers.Holders(ctx, []identity.Name{email("alice@example.com")}, lock)
					return err
				})
				assert.Equal(t, lock, waits)
			}
			return nil
		}))
	})
}

func TestIdentifiersNaming(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 3)
	other := storetest.Project(t, db)
	storetest.Accounts(other, t, db, 1)

	ids := namesAdd(ctx, t, db,
		namesRow(ctx, 1, identity.KindEmail, "alice@acme.example"),
		namesRow(ctx, 2, identity.KindProvider, "1001", namesAt("google", "alice@acme.example")),
		namesRow(ctx, 3, identity.KindCompany, "subject-1", namesAt("connection-1", "alice@acme.example")),
		namesRow(ctx, 1, identity.KindUsername, "evan@acme.example", func(row *identity.Identifier) {
			row.Address, row.Domain = "evan@acme.example", "acme.example"
		}),
		namesRow(ctx, 2, identity.KindEmail, "alice2@acme.example"),
		namesRow(ctx, 2, identity.KindProvider, "alice@acme.example", namesAt("github", "alice@example.com")),
		namesRow(ctx, 3, identity.KindProvider, "1002", namesAt("google", "alice@acme.example"), namesTakenBack("tenant-acme", 20)),
		namesRow(ctx, 3, identity.KindEmail, "digest-of-omar", func(row *identity.Identifier) {
			row.Domain, row.ValueKeyVersion = "acme.example", 1
		}),
		namesRow(ctx, 3, identity.KindProvider, "1003", func(row *identity.Identifier) { row.Source = "github" }),
	)
	namesAdd(other, t, db, namesRow(other, 1, identity.KindEmail, "alice@acme.example"))

	for _, tc := range []struct {
		name  string
		forms []string
		want  []string
	}{
		{"an address, a provider's account and a company's sign-in", []string{"alice@acme.example"}, []string{ids[0], ids[1], ids[2]}},
		{"a username on a domain", []string{"evan@acme.example"}, []string{ids[3]}},
		{"kept as a digest", []string{"digest-under-the-new-key", "digest-of-omar"}, []string{ids[7]}},
		{"nobody", []string{"nobody@acme.example"}, nil},
		{"an address that only looks alike", []string{"alic@acme.example", "alice@acme.exampl"}, nil},
		{"no address is no name of those that name none", []string{""}, nil},
		{"nothing asked", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, err := identifiers.Naming(ctx, tc.forms)
			require.NoError(t, err)
			assert.Equal(t, tc.want, namesIDs(found), "by account, then by id")
		})
	}

	t.Run("it locks nothing", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			if _, err := identifiers.Naming(inside, []string{"alice@acme.example"}); err != nil {
				return err
			}
			assert.False(t, namesWaits(ctx, t, db, func(ctx context.Context) error {
				_, err := identifiers.ByID(ctx, storetest.AccountID(ctx, 2), ids[1])
				return err
			}))
			return nil
		}))
	})
}

func TestIdentifiersWhose(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 1)
	ids := namesAdd(ctx, t, db,
		namesRow(ctx, 1, identity.KindPhone, "+15550100"),
		namesRow(ctx, 1, identity.KindPhone, "+15550101", namesTakenBack("", 20)))

	for _, tc := range []struct {
		name string
		ctx  context.Context
		id   string
		want string
	}{
		{"live", ctx, ids[0], storetest.AccountID(ctx, 1)},
		{"taken off", ctx, ids[1], ""},
		{"none", ctx, "nothing", ""},
		{"another project's", storetest.Project(t, db), ids[0], ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			userID, err := identifiers.Whose(tc.ctx, tc.id)
			require.NoError(t, err)
			assert.Equal(t, tc.want, userID)
		})
	}
	t.Run("it waits for nobody", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			if _, err := identifiers.ByID(inside, storetest.AccountID(ctx, 1), ids[0]); err != nil {
				return err
			}
			assert.False(t, namesWaits(ctx, t, db, func(ctx context.Context) error {
				_, err := identifiers.Whose(ctx, ids[0])
				return err
			}))
			return nil
		}))
	})
}

func TestIdentifiersByID(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 2)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	live := namesRow(ctx, 1, identity.KindEmail, "alice@example.com")
	ended := namesRow(ctx, 1, identity.KindEmail, "gone@example.com", namesTakenBack("", 20))
	namesAdd(ctx, t, db, live, ended)

	for _, tc := range []struct {
		name       string
		userID, id string
		want       *identity.Identifier
	}{
		{"there", alice, live.ID, &live},
		{"another account's", bob, live.ID, nil},
		{"taken back", alice, ended.ID, nil},
		{"none", alice, "nothing", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, err := identifiers.ByID(ctx, tc.userID, tc.id)
			require.NoError(t, err)
			assert.Equal(t, tc.want, found)
		})
	}
	t.Run("a second transaction waits", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			if _, err := identifiers.ByID(inside, alice, live.ID); err != nil {
				return err
			}
			assert.True(t, namesWaits(ctx, t, db, func(ctx context.Context) error {
				_, err := identifiers.ByID(ctx, alice, live.ID)
				return err
			}))
			return nil
		}))
	})
}

func TestIdentifiersOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 3)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	at := func(ms int64) func(*identity.Identifier) {
		return func(row *identity.Identifier) { row.AddedAtMs = ms }
	}
	main := func(row *identity.Identifier) { row.IsMain = true }
	ids := namesAdd(ctx, t, db,
		namesRow(ctx, 1, identity.KindEmail, "first@example.com", at(1)),
		namesRow(ctx, 1, identity.KindEmail, "main@example.com", at(3), main),
		namesRow(ctx, 1, identity.KindEmail, "offered@example.com", at(2), namesState(identity.IdentifierOffered)),
		namesRow(ctx, 1, identity.KindEmail, "unproved@example.com", at(4), namesState(identity.IdentifierUnproved)),
		namesRow(ctx, 1, identity.KindEmail, "suspended@example.com", at(5), namesState(identity.IdentifierSuspended)),
		namesRow(ctx, 1, identity.KindEmail, "gone@example.com", at(6), namesTakenBack("", 20)),
		namesRow(ctx, 2, identity.KindPhone, "+15550100", at(1)),
	)
	other := storetest.Project(t, db)

	ofAlice := []string{ids[1], ids[0], ids[2], ids[3], ids[4]}
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		userIDs []string
		want    []string
	}{
		{"the main one first, then as they were added", ctx, []string{alice}, ofAlice},
		{"two accounts", ctx, []string{bob, alice}, append(slices.Clone(ofAlice), ids[6])},
		{"an account with none", ctx, []string{storetest.AccountID(ctx, 3)}, nil},
		{"none asked", ctx, nil, nil},
		{"another project's", other, []string{alice}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, err := identifiers.Of(tc.ctx, tc.userIDs...)
			require.NoError(t, err)
			assert.Equal(t, tc.want, namesIDs(found))
		})
	}
}

func TestIdentifiersControlled(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 1)
	project := identity.ProjectOf(ctx).ID
	acme := project + "-acme"
	_, err := db.Exec(ctx, "INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($2, $1, 'Acme', 'claimed', 1, 1)", project, acme)
	require.NoError(t, err)
	mainDomain := project + "-main"
	require.NoError(t, store.Insert(ctx, db, "domains",
		identity.Domain{ID: mainDomain, ProjectID: project, TenantID: acme, Domain: "acme.example", VerificationMethod: "dns_txt", Status: "verified", VerifiedAtMs: 100},
		identity.Domain{ID: project + "-alias", ProjectID: project, TenantID: acme, Domain: "acme.test", VerificationMethod: "dns_txt", Status: "verified", VerifiedAtMs: 200, AliasOfDomainID: mainDomain},
		identity.Domain{ID: project + "-pending", ProjectID: project, TenantID: acme, Domain: "soon.example", VerificationMethod: "dns_txt", Status: "pending"}))

	type controller struct {
		tenantID, name string
		sinceMs        int64
	}
	nobody := controller{}
	cases := []struct {
		name string
		row  identity.Identifier
		want controller
	}{
		{"a public address", namesRow(ctx, 1, identity.KindEmail, "alice@example.com"), nobody},
		{"on a verified domain", namesRow(ctx, 1, identity.KindEmail, "alice@acme.example"), controller{acme, "Acme", 100}},
		{"on a domain below it", namesRow(ctx, 1, identity.KindEmail, "alice@mail.acme.example"), nobody},
		{"on one that is pending", namesRow(ctx, 1, identity.KindEmail, "alice@soon.example"), nobody},
		{"on an alias, since the alias was verified", namesRow(ctx, 1, identity.KindEmail, "a.lice@acme.example", func(row *identity.Identifier) {
			row.Address, row.Domain = "a.lice@acme.test", "acme.test"
		}), controller{acme, "Acme", 200}},
		{"a provider's account that names an address there", namesRow(ctx, 1, identity.KindProvider, "1001", namesAt("google", "alice@acme.example")), controller{acme, "Acme", 100}},
		{"a provider's account that names none", namesRow(ctx, 1, identity.KindProvider, "1002", func(row *identity.Identifier) { row.Source = "google" }), nobody},
		{"a phone", namesRow(ctx, 1, identity.KindPhone, "+15550100"), nobody},
		{"a username on a domain", namesRow(ctx, 1, identity.KindUsername, "evan@acme.example", func(row *identity.Identifier) {
			row.Address, row.Domain = "evan@acme.example", "acme.example"
		}), controller{acme, "Acme", 100}},
	}
	for n := range cases {
		cases[n].row.AddedAtMs = int64(n)
		namesAdd(ctx, t, db, cases[n].row)
	}
	namesAdd(ctx, t, db, namesRow(ctx, 1, identity.KindEmail, "gone@acme.example", namesTakenBack(acme, 20)))

	found, err := identifiers.Controlled(ctx, storetest.AccountID(ctx, 1))
	require.NoError(t, err)
	require.Len(t, found, len(cases), "one row for each live identifier")
	for n, tc := range cases {
		assert.Equal(t, tc.row, found[n].Identifier, tc.name)
		assert.Equal(t, tc.want, controller{found[n].TenantID, found[n].TenantName, found[n].VerifiedAtMs}, tc.name)
	}

	t.Run("the domain is lost", func(t *testing.T) {
		_, err := db.Exec(ctx, "UPDATE domains SET status = 'failed' WHERE project_id = $1 AND id = $2", project, mainDomain)
		require.NoError(t, err)
		found, err := identifiers.Controlled(ctx, storetest.AccountID(ctx, 1))
		require.NoError(t, err)
		require.Len(t, found, len(cases))
		for n, tc := range cases {
			assert.Empty(t, found[n].TenantID, tc.name)
			assert.Zero(t, found[n].VerifiedAtMs, tc.name)
		}
	})
}

func TestIdentifiersControlledOrTaken(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 2)
	other := storetest.Project(t, db)
	storetest.Accounts(other, t, db, 1)
	project := identity.ProjectOf(ctx).ID
	acme := project + "-acme"
	_, err := db.Exec(ctx, "INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($2, $1, 'Acme', 'claimed', 1, 1)", project, acme)
	require.NoError(t, err)
	require.NoError(t, store.Insert(ctx, db, "domains", identity.Domain{
		ID: project + "-main", ProjectID: project, TenantID: acme, Domain: "acme.example", VerificationMethod: "dns_txt",
		Status: "verified", VerifiedAtMs: 100,
	}))

	added := func(atMs int64) func(*identity.Identifier) {
		return func(row *identity.Identifier) { row.AddedAtMs = atMs }
	}
	main := func(row *identity.Identifier) { row.IsMain = true }
	ids := namesAdd(ctx, t, db,
		namesRow(ctx, 1, identity.KindPhone, "+15550100", added(1)),
		namesRow(ctx, 1, identity.KindEmail, "alice@example.com", added(9), main),
		namesRow(ctx, 1, identity.KindEmail, "once@acme.example", added(3), namesTakenBack(acme, 20)),
		namesRow(ctx, 1, identity.KindProvider, "1001", added(2), namesAt("google", "alice@acme.example"), namesTakenBack(acme, 21)),
		namesRow(ctx, 1, identity.KindEmail, "twice@acme.example", added(4), namesTakenBack(acme, 22)),
		namesRow(ctx, 1, identity.KindEmail, "twice@acme.example", added(5), namesTakenBack(acme, 40)),
		namesRow(ctx, 1, identity.KindEmail, "back@acme.example", added(6), namesTakenBack(acme, 23)),
		namesRow(ctx, 1, identity.KindEmail, "back@acme.example", added(7)),
		namesRow(ctx, 1, identity.KindEmail, "left@example.com", added(8), namesTakenBack("", 24)),
		// A company took it back once, and later its holder took it off themselves.
		namesRow(ctx, 1, identity.KindEmail, "declined@acme.example", added(3), namesTakenBack(acme, 26)),
		namesRow(ctx, 1, identity.KindEmail, "declined@acme.example", added(4), namesTakenBack("", 27)),
		namesRow(ctx, 2, identity.KindEmail, "bob@acme.example", namesTakenBack(acme, 25)),
		// Somebody else has the address by now, and it is still one that was taken back from this account.
		namesRow(ctx, 2, identity.KindEmail, "once@acme.example"),
	)
	namesAdd(other, t, db, namesRow(other, 1, identity.KindEmail, "alice@acme.example", namesTakenBack("tenant-beta", 20)))

	found, err := identifiers.ControlledOrTaken(ctx, storetest.AccountID(ctx, 1))
	require.NoError(t, err)
	var got []string
	for _, row := range found {
		got = append(got, row.ID)
	}
	assert.Equal(t, []string{ids[1], ids[0], ids[7], ids[3], ids[2], ids[5]}, got, "the live ones first, and then what a company took")
	require.Len(t, found, 6)
	assert.Equal(t, acme, found[5].TenantID)
	assert.Equal(t, "Acme", found[5].TenantName)
	assert.EqualValues(t, 100, found[5].VerifiedAtMs)
	assert.Equal(t, namesRead(ctx, t, db, ids[5]), found[5].Identifier)

	live, err := identifiers.Controlled(ctx, storetest.AccountID(ctx, 1))
	require.NoError(t, err)
	assert.Equal(t, found[:3], live, "who signs in with it is told of the live ones alone")
	for name, asked := range map[string]struct {
		ctx    context.Context
		userID string
	}{
		"nobody":            {ctx, "nobody"},
		"another project's": {other, storetest.AccountID(ctx, 1)},
	} {
		found, err := identifiers.ControlledOrTaken(asked.ctx, asked.userID)
		require.NoError(t, err)
		assert.Empty(t, found, name)
	}
}

func TestIdentifiersInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 2)

	full := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: storetest.AccountID(ctx, 1), Kind: identity.KindProvider,
		Value: "1001", Source: "google", Address: "alice@example.com", Domain: "example.com", Use: identity.ForRecovery, IsMain: true,
		State: identity.IdentifierOffered, AddedAtMs: 1, ProvedAtMs: 2, LastUsedAtMs: 3, HoldStartedAtMs: 4, TakenBackAtMs: 5,
		TakenBackByTenantID: "tenant-acme", TakenBackReason: "directory", Findable: true, OfferedByTenantID: "tenant-beta",
		OfferMovesPlace: true, SuspendedAtMs: 6, ValueKeyVersion: 7,
	}
	added, err := identifiers.Insert(ctx, full)
	require.NoError(t, err)
	require.True(t, added)
	assert.Equal(t, full, namesRead(ctx, t, db, full.ID), "every column")

	for _, tc := range []struct {
		name    string
		account int
	}{{"held by the same account", 1}, {"held by another account", 2}} {
		t.Run(tc.name, func(t *testing.T) {
			added, err := identifiers.Insert(ctx, namesRow(ctx, tc.account, identity.KindProvider, "1001", namesAt("google", "alice@example.com")))
			require.NoError(t, err)
			assert.False(t, added)
		})
	}
	t.Run("free again after it was taken back", func(t *testing.T) {
		_, err := identifiers.End(ctx, []string{full.ID}, "", "", 20)
		require.NoError(t, err)
		added, err := identifiers.Insert(ctx, namesRow(ctx, 2, identity.KindProvider, "1001", namesAt("google", "alice@example.com")))
		require.NoError(t, err)
		assert.True(t, added)
	})
	t.Run("two at once add one", func(t *testing.T) {
		var wrote [2]bool
		var errs [2]error
		start := make(chan struct{})
		var both sync.WaitGroup
		for n := range wrote {
			both.Go(func() {
				<-start
				wrote[n], errs[n] = identifiers.Insert(ctx, namesRow(ctx, n+1, identity.KindEmail, "race@example.com"))
			})
		}
		close(start)
		both.Wait()
		require.NoError(t, errors.Join(errs[:]...))
		assert.NotEqual(t, wrote[0], wrote[1])
	})
	t.Run("a second main one", func(t *testing.T) {
		main := func(row *identity.Identifier) { row.IsMain = true }
		added, err := identifiers.Insert(ctx, namesRow(ctx, 1, identity.KindEmail, "main@example.com", main))
		require.NoError(t, err)
		require.True(t, added)
		added, err = identifiers.Insert(ctx, namesRow(ctx, 1, identity.KindEmail, "other@example.com", main))
		require.Error(t, err)
		assert.False(t, added)
		assert.True(t, store.Violates(err, "identifiers_one_main"))
	})
}

func TestIdentifiersProve(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 1)
	proved := func(provedAtMs, usedAtMs int64) func(*identity.Identifier) {
		return func(row *identity.Identifier) { row.ProvedAtMs, row.LastUsedAtMs = provedAtMs, usedAtMs }
	}

	for n, tc := range []struct {
		name         string
		state        string
		proved, used int64
		live         bool
		wantState    string
		wantProved   int64
		wantUsed     int64
	}{
		{"active", identity.IdentifierActive, 50, 50, true, identity.IdentifierActive, 50, 50},
		{"unproved becomes active", identity.IdentifierUnproved, 50, 50, true, identity.IdentifierActive, 50, 50},
		{"offered stays offered", identity.IdentifierOffered, 50, 50, true, identity.IdentifierOffered, 50, 50},
		{"suspended stays", identity.IdentifierSuspended, 50, 50, true, identity.IdentifierSuspended, 50, 50},
		{"an older time changes no time", identity.IdentifierActive, 5, 6, true, identity.IdentifierActive, 10, 20},
		{"proved and not used", identity.IdentifierActive, 50, 0, true, identity.IdentifierActive, 50, 20},
		{"taken back", identity.IdentifierTakenBack, 50, 50, false, identity.IdentifierTakenBack, 10, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := namesRow(ctx, 1, identity.KindPhone, "+1555010"+strconv.Itoa(n), namesState(tc.state), proved(10, 20))
			namesAdd(ctx, t, db, row)
			live, err := identifiers.Prove(ctx, row.ID, tc.proved, tc.used)
			require.NoError(t, err)
			assert.Equal(t, tc.live, live)
			row.State, row.ProvedAtMs, row.LastUsedAtMs = tc.wantState, tc.wantProved, tc.wantUsed
			assert.Equal(t, row, namesRead(ctx, t, db, row.ID))
		})
	}
	t.Run("another project's", func(t *testing.T) {
		row := namesRow(ctx, 1, identity.KindPhone, "+15550199")
		namesAdd(ctx, t, db, row)
		live, err := identifiers.Prove(storetest.Project(t, db), row.ID, 50, 50)
		require.NoError(t, err)
		assert.False(t, live)
		assert.Equal(t, row, namesRead(ctx, t, db, row.ID))
	})
}

func TestIdentifiersName(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 1)
	at := namesRow(ctx, 1, identity.KindProvider, "1001", namesAt("google", "alice@example.com"))
	typed := namesRow(ctx, 1, identity.KindEmail, "alice@example.com")
	username := namesRow(ctx, 1, identity.KindUsername, "alice")
	ended := namesRow(ctx, 1, identity.KindCompany, "subject-1", namesAt("connection-1", "alice@acme.example"), namesTakenBack("tenant-acme", 20))
	namesAdd(ctx, t, db, at, typed, username, ended)
	version := func(id string) string {
		xmin, err := store.One[string](ctx, db, "SELECT xmin::text FROM identifiers WHERE project_id = $1 AND id = $2", identity.ProjectOf(ctx).ID, id)
		require.NoError(t, err)
		return *xmin
	}

	before := version(at.ID)
	require.NoError(t, identifiers.Name(ctx, at.ID, "alice@example.com", "example.com", 0))
	assert.Equal(t, before, version(at.ID), "the same address writes nothing")

	require.NoError(t, identifiers.Name(ctx, at.ID, "alice@acme.example", "acme.example", 0))
	at.Address, at.Domain = "alice@acme.example", "acme.example"
	assert.Equal(t, at, namesRead(ctx, t, db, at.ID), "another address")

	require.NoError(t, identifiers.Name(ctx, at.ID, "", "", 0))
	at.Address, at.Domain = "", ""
	assert.Equal(t, at, namesRead(ctx, t, db, at.ID), "none any more")

	require.NoError(t, identifiers.Name(ctx, at.ID, "", "acme.example", 2))
	at.Domain, at.ValueKeyVersion = "acme.example", 2
	assert.Equal(t, at, namesRead(ctx, t, db, at.ID), "another key")

	require.NoError(t, identifiers.Name(ctx, typed.ID, "alice+news@example.com", "example.com", 0))
	typed.Address = "alice+news@example.com"
	assert.Equal(t, typed, namesRead(ctx, t, db, typed.ID), "an address typed another way keeps its value")

	for _, row := range []identity.Identifier{username, ended} {
		require.NoError(t, identifiers.Name(ctx, row.ID, "other@example.com", "example.com", 0))
		assert.Equal(t, row, namesRead(ctx, t, db, row.ID), "neither a username nor one that was taken back")
	}
}

func TestIdentifiersMakeMain(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 2)
	alice := storetest.AccountID(ctx, 1)
	ids := namesAdd(ctx, t, db,
		namesRow(ctx, 1, identity.KindEmail, "one@example.com", func(row *identity.Identifier) { row.IsMain = true }),
		namesRow(ctx, 1, identity.KindEmail, "two@example.com"),
		namesRow(ctx, 1, identity.KindEmail, "gone@example.com", namesTakenBack("", 20)),
		namesRow(ctx, 2, identity.KindEmail, "bob@example.com", func(row *identity.Identifier) { row.IsMain = true }))
	mainOnes := func() []string {
		found, err := store.All[string](ctx, db, "SELECT id FROM identifiers WHERE project_id = $1 AND user_id = $2 AND is_main", identity.ProjectOf(ctx).ID, alice)
		require.NoError(t, err)
		return found
	}

	for _, tc := range []struct{ name, id string }{{"another", ids[1]}, {"the same again", ids[1]}, {"back", ids[0]}} {
		require.NoError(t, identifiers.MakeMain(ctx, alice, tc.id), tc.name)
		assert.Equal(t, []string{tc.id}, mainOnes(), tc.name)
	}
	for _, tc := range []struct{ name, id string }{{"one of another account", ids[3]}, {"one taken back", ids[2]}, {"none that exists", "nothing"}} {
		err := db.InTx(ctx, func(ctx context.Context) error { return identifiers.MakeMain(ctx, alice, tc.id) })
		require.Error(t, err, tc.name)
		assert.Equal(t, []string{ids[0]}, mainOnes(), "%s leaves the main one", tc.name)
	}
	assert.True(t, namesRead(ctx, t, db, ids[3]).IsMain)

	require.NoError(t, identifiers.MakeMain(ctx, alice, ""))
	assert.Empty(t, mainOnes(), "none")
	assert.True(t, namesRead(ctx, t, db, ids[3]).IsMain, "the other account's stays")
}

func TestIdentifiersChange(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 1)
	recovery, yes := identity.ForRecovery, true

	for n, tc := range []struct {
		name     string
		change   store.IdentifierChange
		use      string
		findable bool
	}{
		{"use", store.IdentifierChange{Use: &recovery}, identity.ForRecovery, false},
		{"findable", store.IdentifierChange{Findable: &yes}, identity.ForSignIn, true},
		{"both", store.IdentifierChange{Use: &recovery, Findable: &yes}, identity.ForRecovery, true},
		{"neither", store.IdentifierChange{}, identity.ForSignIn, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := namesRow(ctx, 1, identity.KindPhone, "+1555010"+strconv.Itoa(n))
			namesAdd(ctx, t, db, row)
			require.NoError(t, identifiers.Change(ctx, row.ID, tc.change))
			row.Use, row.Findable = tc.use, tc.findable
			assert.Equal(t, row, namesRead(ctx, t, db, row.ID))
		})
	}
	t.Run("taken back", func(t *testing.T) {
		row := namesRow(ctx, 1, identity.KindPhone, "+15550199", namesTakenBack("", 20))
		namesAdd(ctx, t, db, row)
		require.Error(t, identifiers.Change(ctx, row.ID, store.IdentifierChange{Use: &recovery}))
		assert.Equal(t, row, namesRead(ctx, t, db, row.ID))
	})
	t.Run("which company gave it", func(t *testing.T) {
		row := namesRow(ctx, 1, identity.KindEmail, "bob@acme.example")
		namesAdd(ctx, t, db, row)
		for _, company := range []string{"tenant-acme", "tenant-beta"} {
			require.NoError(t, identifiers.Change(ctx, row.ID, store.IdentifierChange{OfferedByTenantID: &company}))
			row.OfferedByTenantID = company
			assert.Equal(t, row, namesRead(ctx, t, db, row.ID))
		}
	})
	t.Run("what an offer takes with it", func(t *testing.T) {
		row := namesRow(ctx, 1, identity.KindEmail, "alice@acme.example", func(row *identity.Identifier) {
			row.State, row.OfferedByTenantID = identity.IdentifierOffered, "tenant-acme"
		})
		namesAdd(ctx, t, db, row)
		for _, moves := range []bool{true, false} {
			require.NoError(t, identifiers.Change(ctx, row.ID, store.IdentifierChange{OfferMovesPlace: &moves}))
			row.OfferMovesPlace = moves
			assert.Equal(t, row, namesRead(ctx, t, db, row.ID))
		}
	})
}

func TestIdentifiersEnd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 2)
	add := func(t *testing.T, account int, value string, change ...func(*identity.Identifier)) identity.Identifier {
		t.Helper()
		row := namesRow(ctx, account, identity.KindEmail, value, change...)
		namesAdd(ctx, t, db, row)
		return row
	}
	ended := func(row identity.Identifier, reason, tenantID string, atMs int64) identity.Identifier {
		row.State, row.IsMain, row.Findable = identity.IdentifierTakenBack, false, false
		row.TakenBackReason, row.TakenBackByTenantID, row.TakenBackAtMs = reason, tenantID, atMs
		return row
	}

	t.Run("a main one, and its name is free", func(t *testing.T) {
		row := add(t, 1, "main@example.com", func(row *identity.Identifier) { row.IsMain, row.Findable = true, true })
		found, err := identifiers.End(ctx, []string{row.ID}, "", "", 30)
		require.NoError(t, err)
		assert.Equal(t, []identity.Identifier{ended(row, "", "", 30)}, found)
		assert.Equal(t, found[0], namesRead(ctx, t, db, row.ID))
		added, err := identifiers.Insert(ctx, namesRow(ctx, 2, identity.KindEmail, "main@example.com"))
		require.NoError(t, err)
		assert.True(t, added)

		found, err = identifiers.End(ctx, []string{row.ID}, "address", "tenant-acme", 40)
		require.NoError(t, err)
		assert.Empty(t, found, "ended already")
		assert.Equal(t, ended(row, "", "", 30), namesRead(ctx, t, db, row.ID))
	})
	t.Run("three on two accounts", func(t *testing.T) {
		one, two, three := add(t, 1, "a@example.com"), add(t, 1, "b@example.com"), add(t, 2, "c@example.com")
		stays := add(t, 2, "d@example.com")
		found, err := identifiers.End(ctx, []string{one.ID, two.ID, three.ID}, "domain", "tenant-acme", 30)
		require.NoError(t, err)
		assert.ElementsMatch(t, []identity.Identifier{
			ended(one, "domain", "tenant-acme", 30), ended(two, "domain", "tenant-acme", 30), ended(three, "domain", "tenant-acme", 30),
		}, found)
		assert.Equal(t, stays, namesRead(ctx, t, db, stays.ID))
	})
	for _, reason := range []string{"removed", "address", "directory", "domain", "holder_from_before"} {
		t.Run("for "+reason, func(t *testing.T) {
			row := add(t, 1, reason+"@example.com")
			found, err := identifiers.End(ctx, []string{row.ID}, reason, "tenant-acme", 30)
			require.NoError(t, err)
			assert.Equal(t, []identity.Identifier{ended(row, reason, "tenant-acme", 30)}, found)
		})
	}
	t.Run("for a reason nobody knows", func(t *testing.T) {
		_, err := identifiers.End(ctx, []string{add(t, 1, "unknown@example.com").ID}, "bored", "tenant-acme", 30)
		require.Error(t, err)
	})
	t.Run("nothing named", func(t *testing.T) {
		found, err := identifiers.End(ctx, nil, "", "", 30)
		require.NoError(t, err)
		assert.Empty(t, found)
	})
}

func TestIdentifiersEnded(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 2)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	removed := namesRow(ctx, 1, identity.KindEmail, "removed@example.com", namesTakenBack("", 20))
	taken := namesRow(ctx, 1, identity.KindEmail, "taken@example.com", namesTakenBack("tenant-acme", 20))
	live := namesRow(ctx, 1, identity.KindEmail, "live@example.com")
	namesAdd(ctx, t, db, removed, taken, live)

	for _, tc := range []struct {
		name       string
		userID, id string
		want       *identity.Identifier
	}{
		{"removed by its holder", alice, removed.ID, &removed},
		{"taken back by a company", alice, taken.ID, nil},
		{"live", alice, live.ID, nil},
		{"another account's", bob, removed.ID, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, err := identifiers.Ended(ctx, tc.userID, tc.id)
			require.NoError(t, err)
			assert.Equal(t, tc.want, found)
		})
	}
}

func TestIdentifiersLastHolder(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 2)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	const acme = "tenant-acme"
	namesAdd(ctx, t, db,
		namesRow(ctx, 1, identity.KindEmail, "yesterday@acme.example", namesTakenBack(acme, 1000)),
		namesRow(ctx, 1, identity.KindEmail, "edge@acme.example", namesTakenBack(acme, 500)),
		namesRow(ctx, 1, identity.KindEmail, "long.ago@acme.example", namesTakenBack(acme, 100)),
		namesRow(ctx, 1, identity.KindEmail, "removed@acme.example", namesTakenBack("", 1000)),
		namesRow(ctx, 1, identity.KindEmail, "held@acme.example", namesTakenBack(acme, 1000)),
		namesRow(ctx, 2, identity.KindEmail, "held@acme.example"),
		namesRow(ctx, 1, identity.KindEmail, "older-digest", namesTakenBack(acme, 1000)),
		namesRow(ctx, 2, identity.KindEmail, "newer-digest"),
		namesRow(ctx, 1, identity.KindEmail, "both@acme.example", namesTakenBack(acme, 1000)),
		namesRow(ctx, 2, identity.KindEmail, "both@acme.example", namesTakenBack(acme, 2000)),
		namesRow(ctx, 2, identity.KindProvider, "1001", namesAt("google", "provider@acme.example"), namesTakenBack(acme, 1000)))

	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"taken back yesterday", []string{"yesterday@acme.example"}, alice},
		{"just after the edge", []string{"edge@acme.example"}, ""},
		{"too long ago", []string{"long.ago@acme.example"}, ""},
		{"removed by its holder", []string{"removed@acme.example"}, ""},
		{"held by somebody else now", []string{"held@acme.example"}, alice},
		{"held by somebody else now in its other form", []string{"newer-digest", "older-digest"}, alice},
		{"two accounts had it, the later one", []string{"both@acme.example"}, bob},
		{"in one of two forms", []string{"another-form", "yesterday@acme.example"}, alice},
		{"an account at a provider that named it", []string{"provider@acme.example"}, ""},
		{"nobody", []string{"nobody@acme.example"}, ""},
		{"nothing asked", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			userID, err := identifiers.LastHolder(ctx, tc.values, 500)
			require.NoError(t, err)
			assert.Equal(t, tc.want, userID)
		})
	}
}

func TestIdentifiersStartHold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 1)
	row := namesRow(ctx, 1, identity.KindEmail, "alice@example.com")
	ended := namesRow(ctx, 1, identity.KindEmail, "gone@example.com", namesTakenBack("", 20))
	namesAdd(ctx, t, db, row, ended)

	const week = 7
	for _, tc := range []struct {
		name string
		atMs int64
		want int64
	}{
		{"the first", 100, 100},
		{"again within the time", 106, 100},
		{"after it", 107, 107},
	} {
		require.NoError(t, identifiers.StartHold(ctx, row.ID, tc.atMs, tc.atMs-week), tc.name)
		row.HoldStartedAtMs = tc.want
		assert.Equal(t, row, namesRead(ctx, t, db, row.ID), tc.name)
	}
	require.NoError(t, identifiers.StartHold(ctx, ended.ID, 100, 100-week))
	assert.Equal(t, ended, namesRead(ctx, t, db, ended.ID), "one that was taken back")
}
