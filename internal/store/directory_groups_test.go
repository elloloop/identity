package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// sentGroup is a group Acme's directory sent, changed by change. It is not written.
func sentGroup(ctx context.Context, name string, change ...func(*store.DirectoryGroup)) store.DirectoryGroup {
	row := store.DirectoryGroup{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: peopleAcme, Name: name, CreatedAtMs: 1, UpdatedAtMs: 2,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

func sentGroupTo(tenantID string) func(*store.DirectoryGroup) {
	return func(row *store.DirectoryGroup) { row.TenantID = tenantID }
}

func sentGroupAs(externalID string) func(*store.DirectoryGroup) {
	return func(row *store.DirectoryGroup) { row.ExternalID = externalID }
}

// sentGroupAdd writes a group that has to be new, and returns its id.
func sentGroupAdd(ctx context.Context, t *testing.T, db *store.DB, name string, change ...func(*store.DirectoryGroup)) string {
	t.Helper()
	row := sentGroup(ctx, name, change...)
	added, err := store.NewDirectoryGroups(db).Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row.ID
}

// sentGroupByHand writes a group a company made itself, and returns its id.
func sentGroupByHand(ctx context.Context, t *testing.T, db *store.DB, tenantID, name string) string {
	t.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `
		INSERT INTO groups (id, project_id, tenant_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, 1, 2)`,
		id, identity.ProjectOf(ctx).ID, tenantID, name)
	require.NoError(t, err)
	return id
}

// sentGroupPlace makes a place one in a state, by an address of its holder.
func sentGroupPlace(status string) func(*identity.TenantMembership) {
	return func(row *identity.TenantMembership) { row.Status, row.IdentifierID = status, "mail of "+row.UserID }
}

// sentGroupsLeft counts the groups of these ids that are there, whoever made them.
func sentGroupsLeft(ctx context.Context, t *testing.T, db *store.DB, ids ...string) int {
	t.Helper()
	n, err := store.One[int](ctx, db, `SELECT count(*) FROM groups WHERE id = ANY($1)`, ids)
	require.NoError(t, err)
	return *n
}

func TestDirectoryGroupsAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	groups := store.NewDirectoryGroups(db)
	first := sentGroup(ctx, "Crew", sentGroupAs("ext-1"))
	added, err := groups.Add(ctx, first)
	require.NoError(t, err)
	require.True(t, added)

	got, err := groups.ByID(ctx, peopleAcme, first.ID)
	require.NoError(t, err)
	assert.Equal(t, &first, got)
	sent, err := store.One[bool](ctx, db, `SELECT by_directory FROM groups WHERE id = $1`, first.ID)
	require.NoError(t, err)
	assert.True(t, *sent, "the row says who sent it")

	for _, c := range []struct {
		name string
		row  store.DirectoryGroup
		want bool
	}{
		{"another with its external id", sentGroup(ctx, "Night shift", sentGroupAs("ext-1")), false},
		{"another with its name", sentGroup(ctx, "Crew", sentGroupAs("ext-2")), true},
		{"one without an external id", sentGroup(ctx, "Crew"), true},
		{"a second without one", sentGroup(ctx, "Crew"), true},
		{"another company's with its external id", sentGroup(ctx, "Crew", sentGroupTo(peopleBeta), sentGroupAs("ext-1")), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			added, err := groups.Add(ctx, c.row)
			require.NoError(t, err)
			assert.Equal(t, c.want, added)
		})
	}
	added, err = groups.Add(other, sentGroup(other, "Crew", sentGroupAs("ext-1")))
	require.NoError(t, err)
	assert.True(t, added, "another project's")

	t.Run("no company", func(t *testing.T) {
		_, err := groups.Add(ctx, sentGroup(ctx, "Crew", sentGroupTo("")))
		assert.ErrorContains(t, err, "groups_directory_tenant_check")
	})
}

// No method that takes the id of a group reaches one the directory did not send.
func TestDirectoryGroupsReachOnlyTheirs(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	groups := store.NewDirectoryGroups(db)
	theirs := map[string]string{
		"of another company": sentGroupAdd(ctx, t, db, "Crew", sentGroupTo(peopleBeta)),
		"made by hand":       sentGroupByHand(ctx, t, db, peopleAcme, "Crew"),
		"of the project":     sentGroupByHand(ctx, t, db, "", "Crew"),
		"of another project": sentGroupAdd(other, t, db, "Crew"),
		"nobody's":           "nothing",
	}
	for name, id := range theirs {
		t.Run(name, func(t *testing.T) {
			got, err := groups.ByID(ctx, peopleAcme, id)
			require.NoError(t, err)
			assert.Nil(t, got)

			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				locked, err := groups.Lock(ctx, peopleAcme, id)
				assert.Nil(t, locked)
				return err
			}))
			changed, err := groups.Change(ctx, store.DirectoryGroup{ID: id, TenantID: peopleAcme, Name: "Taken"})
			require.NoError(t, err)
			assert.False(t, changed)
			deleted, err := groups.Delete(ctx, peopleAcme, id)
			require.NoError(t, err)
			assert.False(t, deleted)
			listed, err := groups.List(ctx, peopleAcme, &store.GroupsMatch{ID: id}, 0, 10)
			require.NoError(t, err)
			assert.Empty(t, listed)
		})
	}
	assert.Equal(t, 3, sentGroupsLeft(ctx, t, db, theirs["of another company"], theirs["made by hand"], theirs["of the project"]))
	assert.Equal(t, 1, sentGroupsLeft(other, t, db, theirs["of another project"]))
}

func TestDirectoryGroupsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	groups := store.NewDirectoryGroups(db)
	id := sentGroupAdd(ctx, t, db, "Crew")

	_, err := groups.Lock(ctx, peopleAcme, id)
	require.ErrorIs(t, err, store.ErrNoTransaction)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		got, err := groups.Lock(inside, peopleAcme, id)
		assert.NotNil(t, got)
		assert.True(t, usersWaits(ctx, t, db, func(ctx context.Context) error {
			_, err := store.NewGroups(db).Lock(ctx, id)
			return err
		}), "whoever lets somebody into an app by it waits")
		return err
	}))
}

func TestDirectoryGroupsChange(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	groups := store.NewDirectoryGroups(db)
	row := sentGroup(ctx, "Crew", sentGroupAs("ext-1"))
	_, err := groups.Add(ctx, row)
	require.NoError(t, err)
	beside := sentGroupAdd(ctx, t, db, "Office", sentGroupAs("ext-2"))

	row.Name, row.ExternalID, row.UpdatedAtMs = "Office", "ext-3", 9
	changed, err := groups.Change(ctx, row)
	require.NoError(t, err)
	assert.True(t, changed, "the name another one has")
	got, err := groups.ByID(ctx, peopleAcme, row.ID)
	require.NoError(t, err)
	assert.Equal(t, &row, got)

	taken := row
	taken.ExternalID = "ext-2"
	changed, err = groups.Change(ctx, taken)
	require.NoError(t, err)
	assert.False(t, changed, "the external id another one has")
	untouched, err := groups.ByID(ctx, peopleAcme, beside)
	require.NoError(t, err)
	assert.EqualValues(t, 2, untouched.UpdatedAtMs)
}

func TestDirectoryGroupsList(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	groups := store.NewDirectoryGroups(db)
	numbered := func(id string) func(*store.DirectoryGroup) {
		return func(row *store.DirectoryGroup) { row.ID = placesID(ctx, id) }
	}
	sentGroupAdd(ctx, t, db, "Crew", numbered("1"), sentGroupAs("Ext-1"))
	sentGroupAdd(ctx, t, db, "Office", numbered("2"))
	sentGroupAdd(ctx, t, db, "crew", numbered("3"))
	sentGroupAdd(ctx, t, db, "Crew", numbered("4"), sentGroupTo(peopleBeta), sentGroupAs("Ext-1"))
	sentGroupByHand(ctx, t, db, peopleAcme, "Crew")

	for _, c := range []struct {
		name        string
		match       *store.GroupsMatch
		skip, limit int
		want        []string
		count       int
	}{
		{"all of them", nil, 0, 10, []string{"1", "2", "3"}, 3},
		{"a page", nil, 1, 1, []string{"2"}, 3},
		{"past the end", nil, 3, 10, nil, 3},
		{"by name, in any case", &store.GroupsMatch{Name: "CREW"}, 0, 10, []string{"1", "3"}, 2},
		{"a page of those", &store.GroupsMatch{Name: "CREW"}, 1, 1, []string{"3"}, 2},
		{"by id", &store.GroupsMatch{ID: placesID(ctx, "2")}, 0, 10, []string{"2"}, 1},
		{"by external id", &store.GroupsMatch{ExternalID: "Ext-1"}, 0, 10, []string{"1"}, 1},
		{"an external id has its case", &store.GroupsMatch{ExternalID: "ext-1"}, 0, 10, nil, 0},
		{"both have to fit", &store.GroupsMatch{Name: "Office", ExternalID: "Ext-1"}, 0, 10, nil, 0},
		{"a match for nothing", &store.GroupsMatch{}, 0, 10, nil, 0},
		{"a % is a %", &store.GroupsMatch{Name: "%"}, 0, 10, nil, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rows, err := groups.List(ctx, peopleAcme, c.match, c.skip, c.limit)
			require.NoError(t, err)
			var want, got []string
			for _, id := range c.want {
				want = append(want, placesID(ctx, id))
			}
			for _, row := range rows {
				got = append(got, row.ID)
			}
			assert.Equal(t, want, got)
			n, err := groups.Count(ctx, peopleAcme, c.match)
			require.NoError(t, err)
			assert.Equal(t, c.count, n)
		})
	}
}

func TestDirectoryGroupsPeople(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	groups := store.NewDirectoryGroups(db)
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "alice"), peopleRow(ctx, "bob"), peopleRow(ctx, "off", peopleOff),
		peopleRow(ctx, "delete waits", peopleWaits("delete", 5)), peopleRow(ctx, "gone", peopleGone(9)))
	crew, office, empty := placesID(ctx, "crew"), placesID(ctx, "office"), placesID(ctx, "empty")
	for _, id := range []string{crew, office, empty} {
		sentGroupAdd(ctx, t, db, "Any", func(row *store.DirectoryGroup) { row.ID = id })
	}
	require.NoError(t, groups.Put(ctx, crew, []string{"bob", "alice", "off", "delete waits", "gone"}))
	require.NoError(t, groups.Put(ctx, crew, []string{"bob"}), "again")
	require.NoError(t, groups.Put(ctx, office, []string{"bob"}))

	people, err := groups.People(ctx, []string{office, crew, empty})
	require.NoError(t, err)
	assert.Equal(t, []store.GroupHuman{{crew, "alice"}, {crew, "bob"}, {crew, "off"}, {office, "bob"}}, people)
	sizes, err := groups.Sizes(ctx, []string{crew, office, empty})
	require.NoError(t, err)
	assert.Equal(t, map[string]int{crew: 3, office: 1}, sizes)

	named := func(among []string) []string {
		t.Helper()
		ids, err := groups.Named(ctx, crew, among)
		require.NoError(t, err)
		return ids
	}
	assert.Equal(t, []string{"alice", "bob", "delete waits", "gone", "off"}, named(nil))
	assert.Equal(t, []string{"bob"}, named([]string{"bob", "nobody"}))
	assert.Empty(t, named([]string{}), "among nobody is nobody")

	require.NoError(t, groups.Drop(ctx, crew, []string{"alice", "gone", "nobody"}))
	assert.Equal(t, []string{"bob", "delete waits", "off"}, named(nil))
	require.NoError(t, groups.DropHuman(ctx, "bob"))
	people, err = groups.People(ctx, []string{crew, office})
	require.NoError(t, err)
	assert.Equal(t, []store.GroupHuman{{crew, "off"}}, people)

	t.Run("nobody of another project", func(t *testing.T) {
		assert.Error(t, groups.Put(ctx, crew, []string{"stranger"}), "a person has to have a row")
	})
	t.Run("a group takes them with it", func(t *testing.T) {
		deleted, err := groups.Delete(ctx, peopleAcme, crew)
		require.NoError(t, err)
		assert.True(t, deleted)
		assert.Empty(t, named(nil))
	})
}

func TestDirectoryGroupsAccounts(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	groups := store.NewDirectoryGroups(db)
	peopleAdd(ctx, t, db,
		peopleRow(ctx, "bob", peopleWith("account-of-bob")), peopleRow(ctx, "alice"),
		peopleRow(ctx, "delete waits", peopleWith("another"), peopleWaits("delete", 5)),
		peopleRow(ctx, "gone", peopleGone(9)), peopleRow(ctx, "at-beta", peopleOf(peopleBeta)))
	asked := []string{"gone", "delete waits", "bob", "at-beta", "alice", "nobody"}
	want := []store.PersonAccount{{ID: "alice"}, {ID: "bob", UserID: "account-of-bob"}, {ID: "delete waits", UserID: "another", Deleted: true}}

	got, err := groups.Accounts(ctx, peopleAcme, asked)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	_, err = groups.HoldPeople(ctx, peopleAcme, asked)
	require.ErrorIs(t, err, store.ErrNoTransaction)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		held, err := groups.HoldPeople(inside, peopleAcme, asked)
		assert.Equal(t, want, held)
		joiner := func(ctx context.Context) error {
			_, err := store.NewDirectoryPeople(db).Joiner(ctx, peopleAcme, []string{"alice@acme.example"})
			return err
		}
		assert.True(t, usersWaits(ctx, t, db, joiner), "nobody gets an account meanwhile")
		return err
	}))
}

func TestDirectoryGroupsHoldAccounts(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 2)
	groups := store.NewDirectoryGroups(db)
	one, two := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)

	require.ErrorIs(t, groups.HoldAccounts(ctx, []string{one}), store.ErrNoTransaction)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		err := groups.HoldAccounts(inside, []string{one, "nobody"})
		locks := func(id string) func(ctx context.Context) error {
			return func(ctx context.Context) error {
				_, err := store.NewUsers(db).Lock(ctx, id)
				return err
			}
		}
		assert.True(t, usersWaits(ctx, t, db, locks(one)), "whoever changes their place waits")
		assert.False(t, usersWaits(ctx, t, db, locks(two)))
		assert.False(t, usersWaits(ctx, t, db, func(ctx context.Context) error {
			_, err := db.Exec(ctx, `SELECT FROM users WHERE id = $1 FOR KEY SHARE`, one)
			return err
		}), "a new session of theirs does not wait")
		return err
	}))
}

func TestDirectoryGroupsMembers(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 6)
	groups := store.NewDirectoryGroups(db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	in := func(n int, tenantID, status string) string {
		userID := storetest.AccountID(ctx, n)
		placesAdd(ctx, t, db, placesRow(ctx, tenantID, userID, sentGroupPlace(status)))
		return userID
	}
	active, suspended := in(1, acme, identity.PlaceActive), in(2, acme, identity.PlaceSuspended)
	removed, elsewhere := in(3, acme, identity.PlaceInactive), in(4, beta, identity.PlaceActive)
	nowhere, later := storetest.AccountID(ctx, 5), in(6, acme, identity.PlacePaused)
	crew := sentGroupAdd(ctx, t, db, "Crew", sentGroupTo(acme))
	office := sentGroupAdd(ctx, t, db, "Office", sentGroupTo(acme))

	everybody := []string{active, suspended, removed, elsewhere, nowhere}
	let, err := groups.LetIn(ctx, acme, crew, everybody, 7)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{active, suspended}, let, "only who has a place in the company")
	let, err = groups.LetIn(ctx, acme, crew, append(everybody, later), 8)
	require.NoError(t, err)
	assert.Equal(t, []string{later}, let, "whoever is in it stays")
	_, err = groups.LetIn(ctx, acme, office, []string{active}, 8)
	require.NoError(t, err)

	members, err := groups.Members(ctx, crew)
	require.NoError(t, err)
	assert.Equal(t, []string{active, suspended, later}, members)
	since, err := store.One[int64](ctx, db, `SELECT created_at_ms FROM group_memberships WHERE group_id = $1 AND user_id = $2`, crew, active)
	require.NoError(t, err)
	assert.EqualValues(t, 7, *since)

	out, err := groups.TakeOut(ctx, crew, []string{active, nowhere})
	require.NoError(t, err)
	assert.Equal(t, []string{active}, out)
	members, err = groups.Members(ctx, office)
	require.NoError(t, err)
	assert.Equal(t, []string{active}, members, "in the other group they stay")

	_, err = groups.Delete(ctx, acme, crew)
	require.NoError(t, err)
	members, err = groups.Members(ctx, crew)
	require.NoError(t, err)
	assert.Empty(t, members)
}

func TestDirectoryGroupsJoin(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 2)
	groups := store.NewDirectoryGroups(db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	placesAdd(ctx, t, db, placesRow(ctx, acme, alice, sentGroupPlace(identity.PlaceActive)),
		placesRow(ctx, acme, bob, sentGroupPlace(identity.PlaceInactive)))
	peopleAdd(ctx, t, db, peopleRow(ctx, "alice", peopleOf(acme)), peopleRow(ctx, "bob", peopleOf(acme)))
	crew, office := sentGroupAdd(ctx, t, db, "Crew", sentGroupTo(acme)), sentGroupAdd(ctx, t, db, "Office", sentGroupTo(acme))
	theirs, last := sentGroupAdd(ctx, t, db, "Crew", sentGroupTo(beta)), sentGroupAdd(ctx, t, db, "Last", sentGroupTo(acme))
	sentGroupAdd(ctx, t, db, "Without them", sentGroupTo(acme))
	for _, id := range []string{crew, office, theirs} {
		require.NoError(t, groups.Put(ctx, id, []string{"alice", "bob"}))
	}

	joined, err := groups.Join(ctx, acme, "alice", alice, 7)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{crew, office}, joined, "those of their company that name them")
	joined, err = groups.Join(ctx, acme, "alice", alice, 8)
	require.NoError(t, err)
	assert.Empty(t, joined, "again")
	joined, err = groups.Join(ctx, acme, "bob", bob, 7)
	require.NoError(t, err)
	assert.Empty(t, joined, "somebody without a place")
	members, err := groups.Members(ctx, crew)
	require.NoError(t, err)
	assert.Equal(t, []string{alice}, members)

	t.Run("a group that is deleted at that moment", func(t *testing.T) {
		require.NoError(t, groups.Put(ctx, last, []string{"alice"}))
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			_, err := groups.Delete(ctx, acme, last)
			return err
		}, func(ctx context.Context) error {
			joined, err := groups.Join(ctx, acme, "alice", alice, 9)
			assert.Empty(t, joined)
			return err
		})
	})
}

func TestDirectoryGroupsInside(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 7)
	id := func(n int) string { return storetest.AccountID(ctx, n) }
	registrationApps(ctx, t, db, "", "wiki", "mail", "board", "crew")
	registrationLines(ctx, t, db, "wiki", registrationLine("role", "admin"), registrationLine("group", "crew"))
	registrationLines(ctx, t, db, "mail", registrationLine("group", "office"))
	registrationLines(ctx, t, db, "board", registrationLine("group", "others"), registrationLine("everyone", ""))
	registrationLines(ctx, t, db, "crew", registrationLine("person", "crew"))
	appSessionAdd(ctx, t, db, "by a group", appSessionOf("wiki", peopleAcme, id(1), "s1"))
	appSessionAdd(ctx, t, db, "a second by one", appSessionOf("mail", "", id(1), "s1"))
	appSessionAdd(ctx, t, db, "over", appSessionOf("wiki", peopleAcme, id(2), "s2"), appSessionOver(5))
	appSessionAdd(ctx, t, db, "of somebody else", appSessionOf("wiki", peopleAcme, id(3), "s3"))
	appSessionAdd(ctx, t, db, "in an app no line of which names them", appSessionOf("board", "", id(4), "s4"))
	appSessionAdd(ctx, t, db, "in one whose line names a person called so", appSessionOf("crew", "", id(4), "s4"))
	grant := func(userID string, change func(*identity.ProgramGrant)) {
		row := identity.ProgramGrant{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, ClientID: "helper",
			Resource: "https://api.example", Scopes: []string{"read"}, Proofs: json.RawMessage(`[]`), MadeAtMs: 1,
		}
		change(&row)
		require.NoError(t, store.Insert(ctx, db, "program_grants", row))
	}
	grant(id(5), func(*identity.ProgramGrant) {})
	grant(id(6), func(row *identity.ProgramGrant) { row.EndedAtMs, row.EndedWhy = 5, "by_human" })

	ruled := domainTenant(ctx, t, db, "Acme")
	appSessionAdd(ctx, t, db, "in an app of a company with a rule for a group", appSessionOf("board", ruled, id(7), "s7"))
	appSessionAdd(ctx, t, db, "over there", appSessionOf("board", ruled, id(2), "s2"), appSessionOver(5))
	ruleSave(ctx, t, db, ruleRow(ctx, ruled, func(row *identity.TenantRule) {
		row.Groups = json.RawMessage(`[{"group_id": "nurses", "rule": {"two_steps": true}}, {"group_id": "doctors", "rule": {}}]`)
	}), 0)

	asked := []string{id(1), id(2), id(4), id(5), id(6), id(7)}
	for _, c := range []struct {
		name   string
		groups []string
		want   []string
	}{
		{"groups that open two of the apps", []string{"crew", "office"}, []string{id(1), id(5)}},
		{"another", []string{"others"}, []string{id(4), id(5), id(7)}},
		{"one that opens nothing", []string{"empty"}, []string{id(5)}},
		{"one that the rule of an app's company has a part for", []string{"empty", "doctors"}, []string{id(5), id(7)}},
	} {
		inside, err := store.NewDirectoryGroups(db).Inside(ctx, asked, c.groups)
		require.NoError(t, err)
		assert.Equal(t, c.want, inside, c.name)
	}
}
