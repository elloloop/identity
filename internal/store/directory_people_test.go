package store_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// The companies whose directories the tests of this file speak of. No row of one is needed, as a person of a directory
// names their company alone.
const (
	peopleAcme = "acme"
	peopleBeta = "beta"
)

// peopleRow is somebody Acme's directory sent under an id, who has no account yet, changed by change. It is not
// written.
func peopleRow(ctx context.Context, id string, change ...func(*identity.DirectoryHuman)) identity.DirectoryHuman {
	row := identity.DirectoryHuman{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, TenantID: peopleAcme, ExternalID: "their-" + id,
		UserName: id + "@acme.example", GivenName: "Alice", FamilyName: "Adams",
		Address: id + "@acme.example", Domain: "acme.example", Active: true, UpdatedAtMs: 1,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

// peopleWhole is a person every column of whose row is set.
func peopleWhole(ctx context.Context, id string) identity.DirectoryHuman {
	return peopleRow(ctx, id, func(row *identity.DirectoryHuman) {
		row.UserID, row.IdentifierID = "account-"+id, "identifier-"+id
		row.AskedAddress, row.AskedDomain = "new-"+id+"@acme.example", "acme.example"
		row.Waiting, row.AskedAtMs, row.UpdatedAtMs = "address", 5, 6
	})
}

// peopleOf puts a person into the directory of a company, or with an empty one into the project's own.
func peopleOf(tenantID string) func(*identity.DirectoryHuman) {
	return func(row *identity.DirectoryHuman) { row.TenantID = tenantID }
}

// peopleWith gives a person an account.
func peopleWith(userID string) func(*identity.DirectoryHuman) {
	return func(row *identity.DirectoryHuman) { row.UserID, row.IdentifierID = userID, "identifier-of-"+userID }
}

// peopleWaits makes a person wait for something the directory asked for at a time.
func peopleWaits(what string, atMs int64) func(*identity.DirectoryHuman) {
	return func(row *identity.DirectoryHuman) { row.Waiting, row.AskedAtMs = what, atMs }
}

// peopleGone makes a person one whom the directory deleted at a time.
func peopleGone(atMs int64) func(*identity.DirectoryHuman) {
	return func(row *identity.DirectoryHuman) {
		*row = identity.DirectoryHuman{ID: row.ID, ProjectID: row.ProjectID, TenantID: row.TenantID, AskedAtMs: row.AskedAtMs, RemovedAtMs: atMs}
	}
}

func peopleOff(row *identity.DirectoryHuman) { row.Active = false }

// peopleAdd writes people, each of whom has to be new.
func peopleAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.DirectoryHuman) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "directory_people", rows...))
}

// peopleRead returns what is in the table for a person, also one who was removed, or nil.
func peopleRead(ctx context.Context, t *testing.T, db *store.DB, id string) *identity.DirectoryHuman {
	t.Helper()
	row, err := store.One[identity.DirectoryHuman](ctx, db, `
		SELECT `+store.Columns[identity.DirectoryHuman]()+` FROM directory_people WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	return row
}

// peopleIDs returns the ids of people, in their order.
func peopleIDs(rows []identity.DirectoryHuman) []string {
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	return ids
}

// peopleFound asserts who a lookup found: the row as it is in the table, or nobody for an empty id.
func peopleFound(ctx context.Context, t *testing.T, db *store.DB, wantID string, got *identity.DirectoryHuman, err error) {
	t.Helper()
	require.NoError(t, err)
	if wantID == "" {
		assert.Nil(t, got)
		return
	}
	assert.Equal(t, peopleRead(ctx, t, db, wantID), got)
}

func TestDirectoryPeopleByID(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	peopleAdd(ctx, t, db,
		peopleWhole(ctx, "alice"), peopleRow(ctx, "own", peopleOf("")), peopleRow(ctx, "gone", peopleGone(9)))
	peopleAdd(other, t, db, peopleRow(other, "stranger"))

	for _, c := range []struct{ name, tenantID, id, want string }{
		{"there", peopleAcme, "alice", "alice"},
		{"of the project's own directory", "", "own", "own"},
		{"none", peopleAcme, "nobody", ""},
		{"another company's", peopleBeta, "alice", ""},
		{"a company's asked for by the project's directory", "", "alice", ""},
		{"the project's own asked for by a company", peopleAcme, "own", ""},
		{"another project's", peopleAcme, "stranger", ""},
		{"removed", peopleAcme, "gone", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := store.NewDirectoryPeople(db).ByID(ctx, c.tenantID, c.id)
			peopleFound(ctx, t, db, c.want, got, err)
		})
	}
}

func TestDirectoryPeopleByExternalID(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	under := func(externalID string) func(*identity.DirectoryHuman) {
		return func(row *identity.DirectoryHuman) { row.ExternalID = externalID }
	}
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "alice", under("0001")),
		peopleRow(ctx, "at-beta", under("0001"), peopleOf(peopleBeta)),
		peopleRow(ctx, "without", under("")),
		peopleRow(ctx, "gone", under("0002"), peopleGone(9)),
		peopleRow(ctx, "back", under("0002")))

	for _, c := range []struct{ name, tenantID, externalID, want string }{
		{"there", peopleAcme, "0001", "alice"},
		{"the same id at another company", peopleBeta, "0001", "at-beta"},
		{"none", peopleAcme, "0003", ""},
		{"an empty id is nobody's", peopleAcme, "", ""},
		{"removed, and sent again since", peopleAcme, "0002", "back"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := store.NewDirectoryPeople(db).ByExternalID(ctx, c.tenantID, c.externalID)
			peopleFound(ctx, t, db, c.want, got, err)
		})
	}
}

func TestDirectoryPeopleByAddress(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	kept := func(address string, atMs int64) func(*identity.DirectoryHuman) {
		return func(row *identity.DirectoryHuman) { row.Address, row.UpdatedAtMs = address, atMs }
	}
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "alice"),
		peopleRow(ctx, "at-beta", kept("alice@acme.example", 1), peopleOf(peopleBeta)),
		peopleRow(ctx, "digest", kept("1:earlier", 1)),
		peopleRow(ctx, "before", kept("1:turned", 1)),
		peopleRow(ctx, "after", kept("2:turned", 2)),
		peopleRow(ctx, "moves", func(row *identity.DirectoryHuman) {
			row.AskedAddress, row.AskedDomain, row.Waiting, row.AskedAtMs = "later@acme.example", "acme.example", "address", 5
		}),
		peopleRow(ctx, "without", kept("", 1)))

	for _, c := range []struct {
		name, tenantID string
		values         []string
		want           string
	}{
		{"there", peopleAcme, []string{"alice@acme.example"}, "alice"},
		{"the same address at another company", peopleBeta, []string{"alice@acme.example"}, "at-beta"},
		{"none", peopleAcme, []string{"nobody@acme.example"}, ""},
		{"no forms", peopleAcme, nil, ""},
		{"an empty address is nobody's", peopleAcme, []string{""}, ""},
		{"kept under the digest of an earlier key", peopleAcme, []string{"2:now", "1:earlier"}, "digest"},
		{"a key turned between two of them", peopleAcme, []string{"2:turned", "1:turned"}, "after"},
		{"an address that only waits to be theirs", peopleAcme, []string{"later@acme.example"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := store.NewDirectoryPeople(db).ByAddress(ctx, c.tenantID, c.values)
			peopleFound(ctx, t, db, c.want, got, err)
		})
	}
}

func TestDirectoryPeopleByUser(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "alice", peopleWith("one")),
		peopleRow(ctx, "at-beta", peopleWith("one"), peopleOf(peopleBeta)),
		peopleRow(ctx, "without"))

	for _, c := range []struct{ name, tenantID, userID, want string }{
		{"there", peopleAcme, "one", "alice"},
		{"the same account at another company", peopleBeta, "one", "at-beta"},
		{"none", peopleAcme, "two", ""},
		{"no account is nobody's", peopleAcme, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := store.NewDirectoryPeople(db).ByUser(ctx, c.tenantID, c.userID)
			peopleFound(ctx, t, db, c.want, got, err)
		})
	}
}

func TestDirectoryPeopleJoiner(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	people := store.NewDirectoryPeople(db)
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "waits", peopleWaits("holder", 0)),
		peopleRow(ctx, "invited"),
		peopleRow(ctx, "in", peopleWith("one")),
		peopleRow(ctx, "off", peopleOff),
		peopleRow(ctx, "gone", peopleGone(9)),
		peopleRow(ctx, "at-beta", peopleOf(peopleBeta)))

	for _, c := range []struct{ name, address, want string }{
		{"one who waits for a holder", "waits@acme.example", "waits"},
		{"one who was invited", "invited@acme.example", "invited"},
		{"one with an account", "in@acme.example", ""},
		{"one who is switched off", "off@acme.example", ""},
		{"one who was removed", "gone@acme.example", ""},
		{"another company's", "at-beta@acme.example", ""},
		{"nobody", "nobody@acme.example", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				got, err := people.Joiner(ctx, peopleAcme, []string{c.address})
				peopleFound(ctx, t, db, c.want, got, err)
				return nil
			}))
		})
	}

	t.Run("outside a transaction nothing would be held", func(t *testing.T) {
		_, err := people.Joiner(ctx, peopleAcme, []string{"waits@acme.example"})
		assert.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("a second waits, and then finds none", func(t *testing.T) {
		joined := func(ctx context.Context) (bool, error) {
			was, err := people.Joiner(ctx, peopleAcme, []string{"waits@acme.example"})
			if err != nil || was == nil {
				return false, err
			}
			now := *was
			now.UserID, now.Waiting = "two", ""
			return people.Change(ctx, *was, now)
		}
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			took, err := joined(ctx)
			assert.True(t, took)
			return err
		}, func(ctx context.Context) error {
			took, err := joined(ctx)
			assert.False(t, took)
			return err
		})
	})
}

func TestDirectoryPeopleAwaits(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "waits", peopleWaits("holder", 0)),
		peopleRow(ctx, "at-beta", peopleWaits("holder", 0), peopleOf(peopleBeta)),
		peopleRow(ctx, "off", peopleWaits("holder", 0), peopleOff),
		peopleRow(ctx, "admin", peopleWaits("off", 5)),
		peopleRow(ctx, "nothing"))
	peopleAdd(other, t, db, peopleRow(other, "stranger", peopleWaits("holder", 0)))

	for _, c := range []struct {
		name   string
		values []string
		want   bool
	}{
		{"one waits", []string{"waits@acme.example"}, true},
		{"one waits, by any form", []string{"1:other", "waits@acme.example"}, true},
		{"one waits at any company", []string{"at-beta@acme.example"}, true},
		{"nobody", []string{"nobody@acme.example"}, false},
		{"no forms", nil, false},
		{"one waits for an admin", []string{"admin@acme.example"}, false},
		{"one waits for nothing", []string{"nothing@acme.example"}, false},
		{"one was switched off while waiting", []string{"off@acme.example"}, false},
		{"one waits in another project", []string{"stranger@acme.example"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := store.NewDirectoryPeople(db).Awaits(ctx, c.values)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestDirectoryPeopleAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	people := store.NewDirectoryPeople(db)
	alice := peopleWhole(ctx, "alice")
	added, err := people.Add(ctx, alice)
	require.NoError(t, err)
	require.True(t, added)
	assert.Equal(t, &alice, peopleRead(ctx, t, db, "alice"), "every column is read back")

	for _, c := range []struct {
		name   string
		change func(*identity.DirectoryHuman)
		want   bool
	}{
		{"the external id is taken", func(row *identity.DirectoryHuman) { row.ExternalID = alice.ExternalID }, false},
		{"the address is taken", func(row *identity.DirectoryHuman) { row.Address = alice.Address }, false},
		{"the account is taken", func(row *identity.DirectoryHuman) { row.UserID = alice.UserID }, false},
		{"all three at another company", func(row *identity.DirectoryHuman) {
			row.TenantID, row.ExternalID, row.Address, row.UserID = peopleBeta, alice.ExternalID, alice.Address, alice.UserID
		}, true},
		{"none of the three", func(row *identity.DirectoryHuman) { row.ExternalID, row.Address = "", "" }, true},
		{"none of the three again", func(row *identity.DirectoryHuman) { row.ExternalID, row.Address = "", "" }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			row := peopleRow(ctx, "for "+c.name, c.change)
			added, err := people.Add(ctx, row)
			require.NoError(t, err)
			assert.Equal(t, c.want, added)
			assert.Equal(t, c.want, peopleRead(ctx, t, db, row.ID) != nil)
		})
	}

	t.Run("after a removal all three are free", func(t *testing.T) {
		removed, err := people.Remove(ctx, alice, 9)
		require.NoError(t, err)
		require.True(t, removed)
		again := alice
		again.ID = "again"
		added, err := people.Add(ctx, again)
		require.NoError(t, err)
		assert.True(t, added)
	})
	t.Run("two at once add one", func(t *testing.T) {
		var wrote atomic.Int32
		add := func(id string) func(ctx context.Context) error {
			return func(ctx context.Context) error {
				added, err := people.Add(ctx, peopleRow(ctx, id, func(row *identity.DirectoryHuman) {
					row.ExternalID, row.Address = "at-once", "at-once@acme.example"
				}))
				if added {
					wrote.Add(1)
				}
				return err
			}
		}
		sessionAtOnce(ctx, t, db, add("first"), add("second"))
		assert.EqualValues(t, 1, wrote.Load())
	})
}

func TestDirectoryPeopleChange(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	people := store.NewDirectoryPeople(db)
	holder := peopleRow(ctx, "holder", peopleWith("held"))
	peopleAdd(ctx, t, db, holder)

	t.Run("every column", func(t *testing.T) {
		was := peopleRow(ctx, "alice")
		peopleAdd(ctx, t, db, was)
		now := peopleWhole(ctx, "alice")
		now.ExternalID, now.UserName, now.GivenName, now.FamilyName = "other", "alice.brown", "Alicia", "Brown"
		now.Address, now.Domain, now.Active = "alicia@beta.example", "beta.example", false
		changed, err := people.Change(ctx, was, now)
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Equal(t, &now, peopleRead(ctx, t, db, "alice"))
	})
	t.Run("whose person it is never changes", func(t *testing.T) {
		was := peopleRow(ctx, "carol")
		peopleAdd(ctx, t, db, was)
		now := was
		now.ID, now.ProjectID, now.TenantID, now.GivenName = "dave", "other", peopleBeta, "Dave"
		changed, err := people.Change(ctx, was, now)
		require.NoError(t, err)
		assert.True(t, changed)
		was.GivenName = "Dave"
		assert.Equal(t, &was, peopleRead(ctx, t, db, "carol"))
	})

	for _, c := range []struct {
		name  string
		since func(*identity.DirectoryHuman)
	}{
		{"the account changed since", func(row *identity.DirectoryHuman) { row.UserID = "since" }},
		{"the state changed since", peopleOff},
		{"what waits changed since", peopleWaits("off", 5)},
		{"the address changed since", func(row *identity.DirectoryHuman) { row.Address = "since@acme.example" }},
		{"the domain changed since", func(row *identity.DirectoryHuman) { row.Domain = "beta.example" }},
		{"the address they are in by changed since", func(row *identity.DirectoryHuman) { row.IdentifierID = "since" }},
		{"the external id changed since", func(row *identity.DirectoryHuman) { row.ExternalID = "since" }},
		{"the user name changed since", func(row *identity.DirectoryHuman) { row.UserName = "since" }},
		{"the given name changed since", func(row *identity.DirectoryHuman) { row.GivenName = "since" }},
		{"the family name changed since", func(row *identity.DirectoryHuman) { row.FamilyName = "since" }},
		{"removed since", peopleGone(9)},
		{"another company's row", peopleOf(peopleBeta)},
	} {
		t.Run(c.name, func(t *testing.T) {
			was := peopleRow(ctx, "of "+c.name, func(row *identity.DirectoryHuman) { row.Address, row.ExternalID = "", "" })
			there := was
			c.since(&there)
			peopleAdd(ctx, t, db, there)
			now := was
			now.GivenName = "Alicia"
			changed, err := people.Change(ctx, was, now)
			require.NoError(t, err)
			assert.False(t, changed)
			assert.Equal(t, &there, peopleRead(ctx, t, db, was.ID))
		})
	}

	for _, c := range []struct {
		name   string
		change func(*identity.DirectoryHuman)
	}{
		{"an external id another has", func(row *identity.DirectoryHuman) { row.ExternalID = holder.ExternalID }},
		{"an address another has", func(row *identity.DirectoryHuman) { row.Address = holder.Address }},
		{"an account another is", func(row *identity.DirectoryHuman) { row.UserID = holder.UserID }},
	} {
		t.Run(c.name, func(t *testing.T) {
			was := peopleRow(ctx, "with "+c.name, func(row *identity.DirectoryHuman) { row.Address = "" })
			peopleAdd(ctx, t, db, was)
			now := was
			c.change(&now)
			changed, err := people.Change(ctx, was, now)
			require.NoError(t, err)
			assert.False(t, changed)
			assert.Equal(t, &was, peopleRead(ctx, t, db, was.ID))
		})
	}

	t.Run("a column the table refuses is an error", func(t *testing.T) {
		now := holder
		now.Waiting = "nothing there is"
		changed, err := people.Change(ctx, holder, now)
		require.Error(t, err)
		assert.False(t, changed)
	})
}

func TestDirectoryPeopleRemove(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	people := store.NewDirectoryPeople(db)
	alice := peopleWhole(ctx, "alice")
	peopleAdd(ctx, t, db, alice)

	t.Run("changed since", func(t *testing.T) {
		was := alice
		was.Waiting = ""
		removed, err := people.Remove(ctx, was, 9)
		require.NoError(t, err)
		assert.False(t, removed)
		assert.Equal(t, &alice, peopleRead(ctx, t, db, "alice"))
	})
	t.Run("nothing of the person is left", func(t *testing.T) {
		removed, err := people.Remove(ctx, alice, 9)
		require.NoError(t, err)
		assert.True(t, removed)
		assert.Equal(t, &identity.DirectoryHuman{
			ID: "alice", ProjectID: alice.ProjectID, TenantID: peopleAcme, AskedAtMs: alice.AskedAtMs, UpdatedAtMs: 9, RemovedAtMs: 9,
		}, peopleRead(ctx, t, db, "alice"))
	})
	t.Run("no lookup finds them", func(t *testing.T) {
		got, err := people.ByID(ctx, peopleAcme, "alice")
		peopleFound(ctx, t, db, "", got, err)
		got, err = people.ByExternalID(ctx, peopleAcme, alice.ExternalID)
		peopleFound(ctx, t, db, "", got, err)
		got, err = people.ByAddress(ctx, peopleAcme, []string{alice.Address})
		peopleFound(ctx, t, db, "", got, err)
		got, err = people.ByUser(ctx, peopleAcme, alice.UserID)
		peopleFound(ctx, t, db, "", got, err)
		listed, err := people.List(ctx, peopleAcme, nil, 0, 10)
		require.NoError(t, err)
		assert.Empty(t, listed)
	})
	t.Run("they still count for the limit", func(t *testing.T) {
		asked, err := people.AskedSince(ctx, peopleAcme, alice.AskedAtMs-1, "")
		require.NoError(t, err)
		assert.Equal(t, 1, asked)
	})
	t.Run("twice", func(t *testing.T) {
		removed, err := people.Remove(ctx, alice, 10)
		require.NoError(t, err)
		assert.False(t, removed)
		assert.EqualValues(t, 9, peopleRead(ctx, t, db, "alice").RemovedAtMs)
	})
}

func TestDirectoryPeopleAskedSince(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "before", peopleWaits("off", 100)),
		peopleRow(ctx, "after", peopleWaits("off", 101)),
		peopleRow(ctx, "done", peopleWaits("", 102), peopleOff),
		peopleRow(ctx, "gone", peopleWaits("", 103), peopleGone(104)),
		peopleRow(ctx, "never"),
		peopleRow(ctx, "at-beta", peopleWaits("off", 105), peopleOf(peopleBeta)))

	for _, c := range []struct {
		name     string
		tenantID string
		sinceMs  int64
		exceptID string
		want     int
	}{
		{"since a time, that moment not among them", peopleAcme, 100, "", 3},
		{"from the moment of the first", peopleAcme, 99, "", 4},
		{"one is left out", peopleAcme, 100, "after", 2},
		{"one who was removed is left out", peopleAcme, 100, "gone", 2},
		{"those never asked for are in no count", peopleAcme, -1, "", 4},
		{"since after all of them", peopleAcme, 103, "", 0},
		{"another company's", peopleBeta, 100, "", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := store.NewDirectoryPeople(db).AskedSince(ctx, c.tenantID, c.sinceMs, c.exceptID)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestDirectoryPeopleHeld(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "a", peopleWaits("address", 3)),
		peopleRow(ctx, "b", peopleWaits("off", 1)),
		peopleRow(ctx, "d", peopleWaits("delete", 2)),
		peopleRow(ctx, "c", peopleWaits("off", 2)),
		peopleRow(ctx, "joiner", peopleWaits("holder", 1)),
		peopleRow(ctx, "nothing"),
		peopleRow(ctx, "at-beta", peopleOf(peopleBeta)))

	for _, c := range []struct {
		name, tenantID string
		want           []string
	}{
		{"the three kinds, by when they were asked for and then by id", peopleAcme, []string{"b", "c", "d", "a"}},
		{"none", peopleBeta, []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := store.NewDirectoryPeople(db).Held(ctx, c.tenantID)
			require.NoError(t, err)
			assert.Equal(t, c.want, peopleIDs(got))
		})
	}
}

func TestDirectoryPeopleDropHeld(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	people := store.NewDirectoryPeople(db)
	moves := peopleWhole(ctx, "address")
	leaves := peopleRow(ctx, "delete", peopleWaits("delete", 2))
	off := peopleRow(ctx, "off", peopleWaits("off", 1), peopleOff)
	outAndMoves := peopleRow(ctx, "out", peopleWaits("address", 1), peopleOff)
	joiner := peopleRow(ctx, "joiner", peopleWaits("holder", 0))
	elsewhere := peopleRow(ctx, "at-beta", peopleWaits("off", 1), peopleOf(peopleBeta))
	peopleAdd(ctx, t, db, moves, leaves, off, outAndMoves, joiner, elsewhere)

	dropped, err := people.DropHeld(ctx, peopleAcme, 9)
	require.NoError(t, err)
	assert.Equal(t, 4, dropped)
	for _, was := range []identity.DirectoryHuman{moves, leaves, off, outAndMoves} {
		now := was
		now.Active, now.Waiting, now.AskedAtMs, now.UpdatedAtMs = was.ID != outAndMoves.ID, "", 0, 9
		now.AskedAddress, now.AskedDomain = "", ""
		assert.Equal(t, &now, peopleRead(ctx, t, db, was.ID))
	}
	assert.Equal(t, &joiner, peopleRead(ctx, t, db, "joiner"), "who waits for a holder stays")
	assert.Equal(t, &elsewhere, peopleRead(ctx, t, db, "at-beta"), "another company's stay")

	dropped, err = people.DropHeld(ctx, peopleAcme, 10)
	require.NoError(t, err)
	assert.Zero(t, dropped, "none is left")
}

// Only whom the directory itself switched off stays out to it.
func TestDirectoryPeopleDropHeldOfTheSuspended(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 5)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	cases := []struct {
		name, tenantID, status, by string
		active                     bool
	}{
		{"in", acme, identity.PlaceActive, "", true},
		{"switched off by the directory", acme, identity.PlaceSuspended, identity.SuspendedByDirectory, false},
		{"suspended by a person", acme, identity.PlaceSuspended, identity.SuspendedByPerson, true},
		{"removed by an admin", acme, identity.PlaceInactive, "", true},
		{"switched off by another company's directory", beta, identity.PlaceSuspended, identity.SuspendedByDirectory, true},
	}
	for n, c := range cases {
		userID := storetest.AccountID(ctx, n+1)
		placesAdd(ctx, t, db, placesRow(ctx, c.tenantID, userID, func(row *identity.TenantMembership) {
			row.Status, row.SuspendedBy = c.status, c.by
		}))
		peopleAdd(ctx, t, db,
			peopleRow(ctx, "off "+c.name, peopleOf(acme), peopleWith(userID), peopleWaits("delete", 2), peopleOff))
	}
	dropped, err := store.NewDirectoryPeople(db).DropHeld(ctx, acme, 9)
	require.NoError(t, err)
	assert.Equal(t, len(cases), dropped)
	for _, c := range cases {
		assert.Equal(t, c.active, peopleRead(ctx, t, db, "off "+c.name).Active, c.name)
	}
}

func TestDirectoryPeopleKeptOut(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 6)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	account := func(n int) string { return storetest.AccountID(ctx, n) }
	for _, place := range []struct {
		n                    int
		tenantID, status, by string
	}{
		{1, acme, identity.PlaceActive, ""},
		{2, acme, identity.PlaceSuspended, identity.SuspendedByDirectory},
		{3, acme, identity.PlaceSuspended, identity.SuspendedByPerson},
		{4, acme, identity.PlaceSuspended, identity.SuspendedByPerson},
		{5, beta, identity.PlaceSuspended, identity.SuspendedByPerson},
	} {
		placesAdd(ctx, t, db, placesRow(ctx, place.tenantID, account(place.n), func(row *identity.TenantMembership) {
			row.Status, row.SuspendedBy = place.status, place.by
		}))
	}
	users := store.NewUsers(db)
	for n, status := range map[int]string{1: identity.StatusDeactivated, 5: identity.StatusDeactivated, 6: "suspended"} {
		turned, err := users.SetStatus(ctx, account(n), identity.StatusActive, status, 1)
		require.NoError(t, err)
		require.True(t, turned)
	}

	rows := []identity.DirectoryHuman{peopleRow(ctx, "no account yet")}
	for _, n := range []int{1, 2, 3, 5, 6} {
		rows = append(rows, peopleRow(ctx, "somebody", peopleWith(account(n))))
	}
	people := store.NewDirectoryPeople(db)
	for _, c := range []struct {
		name, tenantID string
		rows           []identity.DirectoryHuman
		want           []string
	}{
		{"by a person at the company, and only of those asked about", acme, rows, []string{account(3)}},
		{"at the other company", beta, rows, []string{account(5)}},
		{"by the project's staff", "", rows, []string{account(1), account(5)}},
		{"nobody with an account", acme, rows[:1], nil},
		{"nobody", "", nil, nil},
	} {
		got, err := people.KeptOut(ctx, c.tenantID, c.rows)
		require.NoError(t, err, c.name)
		assert.ElementsMatch(t, c.want, got, c.name)
	}
	got, err := people.KeptOut(storetest.Project(t, db), acme, rows)
	require.NoError(t, err)
	assert.Empty(t, got, "from another project")
}

func TestDirectoryPeopleTally(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 4)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	in := func(n int, status string) string {
		userID := storetest.AccountID(ctx, n)
		placesAdd(ctx, t, db, placesRow(ctx, acme, userID, func(row *identity.TenantMembership) { row.Status = status }))
		return userID
	}
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "active", peopleOf(acme), peopleWith(in(1, identity.PlaceActive))),
		peopleRow(ctx, "off waits", peopleOf(acme), peopleWith(in(2, identity.PlaceActive)), peopleWaits("off", 5)),
		peopleRow(ctx, "suspended", peopleOf(acme), peopleWith(in(3, identity.PlaceSuspended)), peopleOff),
		peopleRow(ctx, "removed by an admin", peopleOf(acme), peopleWith(in(4, identity.PlaceInactive))),
		peopleRow(ctx, "no account yet", peopleOf(acme), peopleWaits("holder", 0)),
		peopleRow(ctx, "gone", peopleOf(acme), peopleGone(9)),
		peopleRow(ctx, "no place at beta", peopleOf(beta), peopleWith(storetest.AccountID(ctx, 1))))

	for _, c := range []struct {
		name, tenantID string
		want           store.PeopleTally
	}{
		{"one whose switching off waits is in both", acme, store.PeopleTally{Active: 2, Waiting: 1}},
		{"a place elsewhere is none here", beta, store.PeopleTally{}},
		{"nobody", "nowhere", store.PeopleTally{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := store.NewDirectoryPeople(db).Tally(ctx, c.tenantID)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestPeopleMatch(t *testing.T) {
	t.Parallel()
	forms := []string{"1:one", "alice@acme.example"}
	for _, c := range []struct {
		name  string
		match *store.PeopleMatch
		where string
		args  []any
	}{
		{"nil matches everybody", nil, "true", nil},
		{"everything empty matches nobody", &store.PeopleMatch{}, "false", nil},
		{"an external id", &store.PeopleMatch{ExternalID: "0001"}, "external_id = $3", []any{"0001"}},
		{"a user name", &store.PeopleMatch{UserName: "Alice"}, "lower(user_name) = lower($3)", []any{"Alice"}},
		{
			"a user name with addresses", &store.PeopleMatch{UserName: "Alice@acme.example", Addresses: forms},
			"(lower(user_name) = lower($3) OR address = ANY($4) OR user_name = ANY($4))",
			[]any{"Alice@acme.example", forms},
		},
		{"addresses alone", &store.PeopleMatch{Addresses: forms}, "address = ANY($3)", []any{forms}},
		{
			"every field", &store.PeopleMatch{ExternalID: "0001", UserName: "Alice", Addresses: forms},
			"external_id = $3 AND (lower(user_name) = lower($4) OR address = ANY($5) OR user_name = ANY($5))",
			[]any{"0001", "Alice", forms},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			where, args := store.PeopleMatchWhere(c.match, 3)
			assert.Equal(t, c.where, where)
			assert.Equal(t, c.args, args)
		})
	}
}

// peopleMatches are filters over the people peopleListed writes, with whom each finds.
var peopleMatches = []struct {
	name  string
	match *store.PeopleMatch
	want  []string
}{
	{"everybody", nil, []string{"a", "b", "c", "d", "e"}},
	{"an external id", &store.PeopleMatch{ExternalID: "their-b"}, []string{"b"}},
	{"a user name, in any case", &store.PeopleMatch{UserName: "B@ACME.example"}, []string{"b"}},
	{"a user name that is an address somebody else has", &store.PeopleMatch{UserName: "c@acme.example", Addresses: []string{"c@acme.example"}}, []string{"c", "d"}},
	{"a user name kept as a digest", &store.PeopleMatch{UserName: "e@acme.example", Addresses: []string{"1:e"}}, []string{"e"}},
	{"an address", &store.PeopleMatch{Addresses: []string{"c@acme.example"}}, []string{"d"}},
	{"nobody by this name", &store.PeopleMatch{UserName: "nobody"}, []string{}},
	{"a filter for nothing", &store.PeopleMatch{}, []string{}},
}

// peopleListed writes five people Acme's directory lists, and others it does not. D has the address that is C's name,
// and of E only digests are kept.
func peopleListed(ctx context.Context, t *testing.T, db *store.DB) {
	t.Helper()
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "d", func(row *identity.DirectoryHuman) { row.Address = "c@acme.example" }),
		peopleRow(ctx, "b", peopleOff),
		peopleRow(ctx, "a", peopleWaits("off", 5)),
		peopleRow(ctx, "e", func(row *identity.DirectoryHuman) { row.UserName, row.Address = "1:e", "1:e" }),
		peopleRow(ctx, "c", func(row *identity.DirectoryHuman) { row.Address = "other@acme.example" }),
		peopleRow(ctx, "leaves", peopleWaits("delete", 5)),
		peopleRow(ctx, "gone", peopleGone(9)),
		peopleRow(ctx, "at-beta", peopleOf(peopleBeta)))
}

func TestDirectoryPeopleList(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	people := store.NewDirectoryPeople(db)
	peopleListed(ctx, t, db)

	for _, c := range peopleMatches {
		t.Run(c.name, func(t *testing.T) {
			got, err := people.List(ctx, peopleAcme, c.match, 0, 10)
			require.NoError(t, err)
			assert.Equal(t, c.want, peopleIDs(got))
		})
	}
	t.Run("pages neither repeat nor miss", func(t *testing.T) {
		var got []string
		for skip := 0; skip < 6; skip += 2 {
			page, err := people.List(ctx, peopleAcme, nil, skip, 2)
			require.NoError(t, err)
			got = append(got, peopleIDs(page)...)
		}
		assert.Equal(t, []string{"a", "b", "c", "d", "e"}, got)
	})
	t.Run("a page after the last", func(t *testing.T) {
		page, err := people.List(ctx, peopleAcme, nil, 5, 2)
		require.NoError(t, err)
		assert.Empty(t, page)
	})
	t.Run("another company's", func(t *testing.T) {
		got, err := people.List(ctx, peopleBeta, nil, 0, 10)
		require.NoError(t, err)
		assert.Equal(t, []string{"at-beta"}, peopleIDs(got))
	})
}

func TestDirectoryPeopleCount(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	people := store.NewDirectoryPeople(db)
	peopleListed(ctx, t, db)

	for _, c := range peopleMatches {
		t.Run(c.name, func(t *testing.T) {
			got, err := people.Count(ctx, peopleAcme, c.match)
			require.NoError(t, err)
			assert.Equal(t, len(c.want), got)
		})
	}
	t.Run("more than a page", func(t *testing.T) {
		page, err := people.List(ctx, peopleAcme, nil, 0, 2)
		require.NoError(t, err)
		require.Len(t, page, 2)
		got, err := people.Count(ctx, peopleAcme, nil)
		require.NoError(t, err)
		assert.Equal(t, 5, got)
	})
}

func TestDirectoryPeopleForget(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "before", peopleGone(99)),
		peopleRow(ctx, "at the time", peopleGone(100)),
		peopleRow(ctx, "after", peopleGone(101)),
		peopleRow(ctx, "there"))
	peopleAdd(other, t, db, peopleRow(other, "stranger", peopleGone(1)))

	forgot, err := store.NewDirectoryPeople(db).Forget(ctx, 100)
	require.NoError(t, err)
	assert.Equal(t, 1, forgot)
	assert.Nil(t, peopleRead(ctx, t, db, "before"))
	assert.NotNil(t, peopleRead(ctx, t, db, "at the time"))
	assert.NotNil(t, peopleRead(ctx, t, db, "after"))
	assert.NotNil(t, peopleRead(ctx, t, db, "there"), "who was not removed stays, however old")
	assert.NotNil(t, peopleRead(other, t, db, "stranger"))
}

func TestDirectoryPeopleKnowsBoth(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "a1", peopleWith("one")), peopleRow(ctx, "a2", peopleWith("two")),
		peopleRow(ctx, "b1", peopleWith("one"), peopleOf(peopleBeta)), peopleRow(ctx, "b2", peopleWith("two"), peopleOf(peopleBeta)),
		peopleRow(ctx, "b3", peopleWith("three"), peopleOf(peopleBeta)),
		peopleRow(ctx, "g4", peopleWith("four"), peopleOf("gamma")),
		peopleRow(ctx, "g5", peopleWith("five"), peopleOf("gamma"), peopleGone(9)),
		peopleRow(ctx, "o6", peopleWith("six"), peopleOf("")), peopleRow(ctx, "o7", peopleWith("seven"), peopleOf("")),
		peopleRow(ctx, "without"))

	for _, c := range []struct{ name, userID, otherID, want string }{
		{"both at two companies, of which it is the first", "one", "two", peopleAcme},
		{"both at one company", "one", "three", peopleBeta},
		{"asked the other way round", "three", "one", peopleBeta},
		{"each at another", "three", "four", ""},
		{"only one of them", "one", "nobody", ""},
		{"one was removed", "four", "five", ""},
		{"both of the project's own directory", "six", "seven", ""},
		{"no account is nobody's", "one", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := store.NewDirectoryPeople(db).KnowsBoth(ctx, c.userID, c.otherID)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestDirectoryPeopleMoveAccount(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	people := store.NewDirectoryPeople(db)
	gone := peopleRow(ctx, "gone", peopleWith("from"), peopleOf("gamma"), peopleGone(9))
	bystander := peopleRow(ctx, "bystander", peopleWith("else"))
	peopleAdd(ctx, t, db, gone, bystander,
		peopleRow(ctx, "alice", peopleWith("from")),
		peopleRow(ctx, "at-beta", peopleWith("from"), peopleOf(peopleBeta)),
		peopleRow(ctx, "own from", peopleWith("from"), peopleOf("")),
		peopleRow(ctx, "own to", peopleWith("to"), peopleOf("")),
		peopleRow(ctx, "own else", peopleWith("else"), peopleOf("")))
	stranger := peopleRow(other, "stranger", peopleWith("from"))
	peopleAdd(other, t, db, stranger)

	require.NoError(t, people.MoveAccount(ctx, "nobody", "no one"), "nobody to move")
	require.NoError(t, people.MoveAccount(ctx, "from", "to"))

	for _, id := range []string{"alice", "at-beta"} {
		row := peopleRead(ctx, t, db, id)
		require.NotNil(t, row)
		assert.Equal(t, "to", row.UserID)
		assert.Equal(t, "identifier-of-from", row.IdentifierID, "the identifier moved with its id")
	}
	assert.Nil(t, peopleRead(ctx, t, db, "own from"), "the project's own directory loses both")
	assert.Nil(t, peopleRead(ctx, t, db, "own to"), "the project's own directory loses both")
	assert.NotNil(t, peopleRead(ctx, t, db, "own else"))
	assert.Equal(t, &gone, peopleRead(ctx, t, db, "gone"))
	assert.Equal(t, &bystander, peopleRead(ctx, t, db, "bystander"))
	assert.Equal(t, &stranger, peopleRead(other, t, db, "stranger"))
}
