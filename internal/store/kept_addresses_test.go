package store_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// nobodysRow is an address that a company keeps for nobody, in a project that keeps every address as it is.
func nobodysRow(ctx context.Context, tenantID, address string) identity.KeptAddress {
	_, domain, _ := strings.Cut(address, "@")
	return identity.KeptAddress{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Value: address, Address: address, Domain: domain,
		Note: "The help desk", KeptBy: storetest.AccountID(ctx, 1), CreatedAtMs: 10, UpdatedAtMs: 10,
	}
}

// nobodysKeep keeps an address in a transaction of its own, and fails where that writes nothing.
func nobodysKeep(ctx context.Context, t *testing.T, db *store.DB, row identity.KeptAddress) {
	t.Helper()
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		kept, changed, err := store.NewKeptAddresses(db).Keep(ctx, row, nil)
		assert.True(t, kept != nil && changed)
		return err
	}))
}

// nobodysAll returns every kept address of the project as it is stored.
func nobodysAll(ctx context.Context, t *testing.T, db *store.DB) []identity.KeptAddress {
	t.Helper()
	rows, err := store.All[identity.KeptAddress](ctx, db, "SELECT "+store.Columns[identity.KeptAddress]()+
		" FROM kept_addresses WHERE project_id = $1 ORDER BY address, value", identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

func TestKeptAddressesKeep(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	addresses := store.NewKeptAddresses(db)
	acme := projectsCompany(ctx, t, db, "claimed")
	row := nobodysRow(ctx, acme, "support@acme.example")
	keep := func(row identity.KeptAddress, forms ...string) (now *identity.KeptAddress, changed bool) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) (err error) {
			now, changed, err = addresses.Keep(ctx, row, forms)
			return err
		}))
		return now, changed
	}

	_, _, err := addresses.Keep(ctx, row, nil)
	require.ErrorIs(t, err, store.ErrNoTransaction)

	now, changed := keep(row)
	assert.True(t, changed)
	assert.Equal(t, &row, now)
	assert.Equal(t, []identity.KeptAddress{row}, nobodysAll(ctx, t, db), "every column")

	again := row
	again.KeptBy, again.CreatedAtMs, again.UpdatedAtMs = "somebody-else", 20, 20
	now, changed = keep(again)
	assert.False(t, changed, "kept again with the same note")
	assert.Equal(t, &row, now)

	again.Note = "The help desk and sales"
	now, changed = keep(again)
	assert.True(t, changed)
	row.Note, row.UpdatedAtMs = again.Note, 20
	assert.Equal(t, &row, now, "it takes the note, and stays kept since when it was and by whom")
	assert.Equal(t, []identity.KeptAddress{row}, nobodysAll(ctx, t, db))

	other := nobodysRow(ctx, projectsCompany(ctx, t, db, "claimed"), row.Address)
	require.Error(t, db.InTx(ctx, func(ctx context.Context) error {
		_, _, err := addresses.Keep(ctx, other, nil)
		return err
	}), "another company's")
	assert.Equal(t, []identity.KeptAddress{row}, nobodysAll(ctx, t, db))
}

// Whatever has or names the address keeps it from being kept, and what was taken back does not.
func TestKeptAddressesKeepAsksWhoHasIt(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	addresses := store.NewKeptAddresses(db)
	const address, digest, alias = "support@acme.example", "digest-under-an-older-key", "support@acme.test"
	for _, tc := range []struct {
		name string
		row  func(ctx context.Context) identity.Identifier
		free bool
	}{
		{"nobody", nil, true},
		{"somebody", func(ctx context.Context) identity.Identifier {
			return namesRow(ctx, 1, identity.KindEmail, address)
		}, false},
		{"under another key", func(ctx context.Context) identity.Identifier {
			return namesRow(ctx, 1, identity.KindEmail, digest)
		}, false},
		{"never proved", func(ctx context.Context) identity.Identifier {
			return namesRow(ctx, 1, identity.KindEmail, address, namesState(identity.IdentifierUnproved))
		}, false},
		{"offered", func(ctx context.Context) identity.Identifier {
			return namesRow(ctx, 1, identity.KindEmail, address, namesState(identity.IdentifierOffered))
		}, false},
		{"as a username", func(ctx context.Context) identity.Identifier {
			return namesRow(ctx, 1, identity.KindUsername, address)
		}, false},
		{"at a provider that names it", func(ctx context.Context) identity.Identifier {
			return namesRow(ctx, 1, identity.KindProvider, "1001", namesAt("google", address))
		}, false},
		{"at a provider that names it on another name of the domain", func(ctx context.Context) identity.Identifier {
			return namesRow(ctx, 1, identity.KindProvider, "1001", namesAt("google", alias))
		}, false},
		{"taken back", func(ctx context.Context) identity.Identifier {
			return namesRow(ctx, 1, identity.KindEmail, address, namesTakenBack("tenant-acme", 5))
		}, true},
		{"another address", func(ctx context.Context) identity.Identifier {
			return namesRow(ctx, 1, identity.KindEmail, "alice@acme.example")
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			storetest.Accounts(ctx, t, db, 1)
			if tc.row != nil {
				namesAdd(ctx, t, db, tc.row(ctx))
			}
			row := nobodysRow(ctx, projectsCompany(ctx, t, db, "claimed"), address)
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				kept, changed, err := addresses.Keep(ctx, row, []string{digest, alias})
				assert.Equal(t, tc.free, kept != nil)
				assert.Equal(t, tc.free, changed)
				return err
			}))
		})
	}
	t.Run("somebody in another project", func(t *testing.T) {
		t.Parallel()
		ctx, other := storetest.Project(t, db), storetest.Project(t, db)
		storetest.Accounts(other, t, db, 1)
		namesAdd(other, t, db, namesRow(other, 1, identity.KindEmail, address))
		nobodysKeep(ctx, t, db, nobodysRow(ctx, projectsCompany(ctx, t, db, "claimed"), address))
	})
}

// No way of writing an identifier gets past an address that is kept. Each row is one of them, and none asks for it.
func TestNoIdentifierHasAKeptAddress(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	identifiers := store.NewIdentifiers(db)
	storetest.Accounts(ctx, t, db, 1)
	acme := projectsCompany(ctx, t, db, "claimed")
	const address, digest = "support@acme.example", "digest-of-support"
	plain, digested := nobodysRow(ctx, acme, address), nobodysRow(ctx, acme, "sales@acme.example")
	digested.Value, digested.ValueKeyVersion = digest, 2
	nobodysKeep(ctx, t, db, plain)
	nobodysKeep(ctx, t, db, digested)

	insert := func(kind, value string, change ...func(*identity.Identifier)) func(context.Context) error {
		return func(ctx context.Context) error {
			added, err := identifiers.Insert(ctx, namesRow(ctx, 1, kind, value, change...))
			assert.False(t, added)
			return err
		}
	}
	google := namesRow(ctx, 1, identity.KindProvider, "1001", namesAt("google", "alice@example.com"))
	alice := namesRow(ctx, 1, identity.KindEmail, "alice@acme.example")
	username := namesRow(ctx, 1, identity.KindUsername, "alice@acme.example")
	namesAdd(ctx, t, db, google, alice, username)

	for _, tc := range []struct {
		name  string
		write func(ctx context.Context) error
	}{
		{"an address", insert(identity.KindEmail, address)},
		{"an address never proved", insert(identity.KindEmail, address, namesState(identity.IdentifierUnproved))},
		{"one that is offered", insert(identity.KindEmail, address, namesState(identity.IdentifierOffered))},
		{"a digest", insert(identity.KindEmail, digest)},
		{"one for getting an account back", insert(identity.KindEmail, address, func(row *identity.Identifier) { row.Use = identity.ForRecovery })},
		{"a username", insert(identity.KindUsername, address)},
		{"a username where the address is kept as a digest", insert(identity.KindUsername, "sales@acme.example")},
		{"an account at a provider", insert(identity.KindProvider, "1002", namesAt("google", address))},
		{"an account at a company, as a digest", insert(identity.KindCompany, "subject", namesAt("connection", digest))},
		{"another value of an address", func(ctx context.Context) error {
			set, err := identifiers.SetValue(ctx, alice.ID, alice.Value, address, 0)
			assert.False(t, set)
			return err
		}},
		{"another username", func(ctx context.Context) error {
			renamed, err := identifiers.Rename(ctx, username.ID, identity.Name{Kind: identity.KindUsername, Value: address, Address: address, Domain: "acme.example"})
			assert.False(t, renamed)
			return err
		}},
		{"another address that a provider names", func(ctx context.Context) error {
			return identifiers.Name(ctx, google.ID, address, "acme.example", 0)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, tc.write(ctx), store.ErrAddressKept, "by itself")
			require.ErrorIs(t, db.InTx(ctx, tc.write), store.ErrAddressKept, "in a transaction")
		})
	}
	for _, row := range []identity.Identifier{google, alice, username} {
		assert.Equal(t, row, namesRead(ctx, t, db, row.ID), "the identifiers from before stay as they are")
	}

	for name, row := range map[string]identity.Identifier{
		"a username that is no address": namesRow(ctx, 1, identity.KindUsername, "support"),
		"a number":                      namesRow(ctx, 1, identity.KindPhone, "+15550100"),
		"a provider that names none":    namesRow(ctx, 1, identity.KindProvider, "1003"),
		"another address":               namesRow(ctx, 1, identity.KindEmail, "support@example.com"),
	} {
		added, err := identifiers.Insert(ctx, row)
		require.NoError(t, err, name)
		assert.True(t, added, name)
	}
	other := storetest.Project(t, db)
	storetest.Accounts(other, t, db, 1)
	added, err := identifiers.Insert(other, namesRow(other, 1, identity.KindEmail, address))
	require.NoError(t, err)
	assert.True(t, added, "in another project")
}

// Of keeping an address and giving it to somebody at the same moment one goes through, and never both.
func TestKeepingAndGivingAtOnce(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 1)
	identifiers, addresses := store.NewIdentifiers(db), store.NewKeptAddresses(db)
	acme := projectsCompany(ctx, t, db, "claimed")
	for n := range 20 {
		address := "support" + strconv.Itoa(n) + "@acme.example"
		var given, kept bool
		var gave, keeping error
		start := make(chan struct{})
		var both sync.WaitGroup
		both.Go(func() {
			<-start
			given, gave = identifiers.Insert(ctx, namesRow(ctx, 1, identity.KindEmail, address))
		})
		both.Go(func() {
			<-start
			keeping = db.InTx(ctx, func(ctx context.Context) error {
				row, _, err := addresses.Keep(ctx, nobodysRow(ctx, acme, address), nil)
				kept = row != nil
				return err
			})
		})
		close(start)
		both.Wait()
		require.NoError(t, keeping)
		assert.Equal(t, kept, errors.Is(gave, store.ErrAddressKept))
		assert.NotEqual(t, given, kept, "round %d", n)
	}
}

// Whoever comes second waits for the first, and then sees what it wrote: neither can look before the other is done.
func TestKeepingWaitsForGiving(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 2)
	identifiers, addresses := store.NewIdentifiers(db), store.NewKeptAddresses(db)
	row := nobodysRow(ctx, projectsCompany(ctx, t, db, "claimed"), "support@acme.example")
	give := func(account int, value string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := identifiers.Insert(ctx, namesRow(ctx, account, identity.KindEmail, value))
			return err
		}
	}
	keep := func(ctx context.Context) error {
		_, _, err := addresses.Keep(ctx, row, nil)
		return err
	}
	undo := errors.New("undone")

	require.ErrorIs(t, db.InTx(ctx, func(inside context.Context) error {
		require.NoError(t, give(1, row.Address)(inside))
		assert.True(t, namesWaits(ctx, t, db, keep), "keeping it while somebody is given it")
		assert.False(t, namesWaits(ctx, t, db, give(2, "bob@acme.example")), "giving somebody another one")
		return undo
	}), undo)
	require.ErrorIs(t, db.InTx(ctx, func(inside context.Context) error {
		require.NoError(t, keep(inside))
		assert.True(t, namesWaits(ctx, t, db, give(1, row.Address)), "giving it while it is kept")
		return undo
	}), undo)
}

func TestKeptAddressesFree(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	addresses := store.NewKeptAddresses(db)
	acme, beta := projectsCompany(ctx, t, db, "claimed"), projectsCompany(ctx, t, db, "claimed")
	row, stays := nobodysRow(ctx, acme, "support@acme.example"), nobodysRow(ctx, acme, "sales@acme.example")
	nobodysKeep(ctx, t, db, row)
	nobodysKeep(ctx, t, db, stays)

	other := storetest.Project(t, db)
	for name, by := range map[string]struct {
		ctx      context.Context
		tenantID string
	}{"another company": {ctx, beta}, "another project": {other, acme}} {
		freed, err := addresses.Free(by.ctx, by.tenantID, row.Address)
		require.NoError(t, err)
		assert.Nil(t, freed, name)
	}
	freed, err := addresses.Free(ctx, acme, row.Address)
	require.NoError(t, err)
	assert.Equal(t, &row, freed)
	freed, err = addresses.Free(ctx, acme, row.Address)
	require.NoError(t, err)
	assert.Nil(t, freed, "a second time")
	assert.Equal(t, []identity.KeptAddress{stays}, nobodysAll(ctx, t, db))
}

func TestKeptAddressesReads(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	addresses := store.NewKeptAddresses(db)
	acme, beta := projectsCompany(ctx, t, db, "claimed"), projectsCompany(ctx, t, db, "claimed")
	sales, support := nobodysRow(ctx, acme, "sales@acme.example"), nobodysRow(ctx, acme, "support@acme.example")
	support.Value, support.ValueKeyVersion = "digest-of-support", 1
	second, theirs := nobodysRow(ctx, acme, "help@second.example"), nobodysRow(ctx, beta, "help@beta.example")
	for _, row := range []identity.KeptAddress{sales, support, second, theirs} {
		nobodysKeep(ctx, t, db, row)
	}

	for _, tc := range []struct {
		name  string
		forms []string
		want  *identity.KeptAddress
	}{
		{"by its address", []string{sales.Address}, &sales},
		{"by one of several forms", []string{"digest-under-another-key", support.Value}, &support},
		{"by the address of one kept as a digest", []string{support.Address}, &support},
		{"one that is not kept", []string{"alice@acme.example"}, nil},
		{"none", nil, nil},
	} {
		found, err := addresses.Find(ctx, tc.forms...)
		require.NoError(t, err)
		assert.Equal(t, tc.want, found, tc.name)
	}
	found, err := addresses.Find(storetest.Project(t, db), sales.Address)
	require.NoError(t, err)
	assert.Nil(t, found, "in another project")

	first, err := addresses.Page(ctx, acme, "", 2)
	require.NoError(t, err)
	assert.Equal(t, []identity.KeptAddress{second, sales}, first)
	rest, err := addresses.Page(ctx, acme, sales.Address, 2)
	require.NoError(t, err)
	assert.Equal(t, []identity.KeptAddress{support}, rest)

	on, err := addresses.On(ctx, acme, "acme.example")
	require.NoError(t, err)
	assert.Equal(t, []identity.KeptAddress{sales, support}, on)
	on, err = addresses.On(ctx, beta, "acme.example")
	require.NoError(t, err)
	assert.Empty(t, on)

	gone, err := addresses.Drop(ctx, beta, "acme.example")
	require.NoError(t, err)
	assert.Zero(t, gone, "a company drops none of another's")
	gone, err = addresses.Drop(ctx, acme, "acme.example")
	require.NoError(t, err)
	assert.Equal(t, 2, gone)
	assert.Equal(t, []identity.KeptAddress{theirs, second}, nobodysAll(ctx, t, db))
}

func TestKeptAddressesAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	addresses := store.NewKeptAddresses(db)
	acme := projectsCompany(ctx, t, db, "claimed")
	there, second := nobodysRow(ctx, acme, "support@acme.example"), nobodysRow(ctx, acme, "sales@acme.example")
	nobodysKeep(ctx, t, db, there)
	again := there
	again.Note = "Another note"

	require.ErrorIs(t, addresses.Add(ctx, second), store.ErrNoTransaction)
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error { return addresses.Add(ctx) }), "none")
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error { return addresses.Add(ctx, again, second) }))
	assert.Equal(t, []identity.KeptAddress{second, there}, nobodysAll(ctx, t, db), "one that is there stays as it is")
}

func TestKeptAddressesRekey(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	addresses := store.NewKeptAddresses(db)
	acme := projectsCompany(ctx, t, db, "claimed")
	digested := func(ctx context.Context, tenantID, address, value string, version int32) identity.KeptAddress {
		row := nobodysRow(ctx, tenantID, address)
		row.Value, row.ValueKeyVersion = value, version
		return row
	}
	older := digested(ctx, acme, "sales@acme.example", "1:sales@acme.example", 1)
	newest := digested(ctx, acme, "support@acme.example", "as it is", 2)
	other := storetest.Project(t, db)
	theirs := digested(other, projectsCompany(other, t, db, "claimed"), "sales@acme.example", "1:sales@acme.example", 1)
	nobodysKeep(ctx, t, db, older)
	nobodysKeep(ctx, t, db, newest)
	nobodysKeep(other, t, db, theirs)

	for range 2 {
		require.NoError(t, addresses.Rekey(ctx, 2, func(address string) string { return "2:" + address }))
		older.Value, older.ValueKeyVersion = "2:sales@acme.example", 2
		assert.Equal(t, []identity.KeptAddress{older, newest}, nobodysAll(ctx, t, db))
	}
	assert.Equal(t, []identity.KeptAddress{theirs}, nobodysAll(other, t, db), "another project's")

	whole := storetest.Project(t, db)
	row := nobodysRow(whole, projectsCompany(whole, t, db, "claimed"), "support@acme.example")
	nobodysKeep(whole, t, db, row)
	require.NoError(t, addresses.Rekey(whole, 2, func(string) string { return "never asked" }))
	assert.Equal(t, []identity.KeptAddress{row}, nobodysAll(whole, t, db), "one that is kept as it is")
}
