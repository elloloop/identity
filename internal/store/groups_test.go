package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// groupsID is the id of the group of that name that groupsRow makes for the project of ctx.
func groupsID(ctx context.Context, name string) string {
	return identity.ProjectOf(ctx).ID + "-group-" + name
}

// groupsRow is a group of the project of ctx itself. It is not written.
func groupsRow(ctx context.Context, name string) store.Group {
	return store.Group{
		ID: groupsID(ctx, name), ProjectID: identity.ProjectOf(ctx).ID, Name: name, Description: "About " + name,
		CreatedBy: "alice", CreatedAtMs: 1, UpdatedAtMs: 1,
	}
}

// groupsOf is a group that a company of the project of ctx made. It is not written. Its id is that of the name with the
// company before it.
func groupsOf(ctx context.Context, tenantID, name string) store.Group {
	row := groupsRow(ctx, name)
	row.ID, row.TenantID = groupsID(ctx, tenantID+" "+name), tenantID
	return row
}

// groupsAdd writes groups of these names, each with these accounts in it.
func groupsAdd(ctx context.Context, t *testing.T, db *store.DB, names []string, userIDs ...string) {
	t.Helper()
	for _, name := range names {
		groupsWrite(ctx, t, db, groupsRow(ctx, name), userIDs...)
	}
}

// groupsWrite writes a group that has to be new, with these accounts in it.
func groupsWrite(ctx context.Context, t *testing.T, db *store.DB, row store.Group, userIDs ...string) {
	t.Helper()
	groups := store.NewGroups(db)
	added, err := groups.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added, row.Name)
	for _, userID := range userIDs {
		put, err := groups.Put(ctx, row.ID, userID, 1)
		require.NoError(t, err)
		require.True(t, put, userID)
	}
}

// groupsRead returns what is in the table for a group, or nil.
func groupsRead(ctx context.Context, t *testing.T, db *store.DB, name string) *store.Group {
	t.Helper()
	row, err := store.One[store.Group](ctx, db, `SELECT `+store.Columns[store.Group]()+` FROM groups WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, groupsID(ctx, name))
	require.NoError(t, err)
	return row
}

// groupsPeople returns who is in a group by the table, in the order of their ids.
func groupsPeople(ctx context.Context, t *testing.T, db *store.DB, name string) []string {
	t.Helper()
	ids, err := store.All[string](ctx, db, `SELECT user_id FROM group_memberships WHERE project_id = $1 AND group_id = $2 ORDER BY user_id`,
		identity.ProjectOf(ctx).ID, groupsID(ctx, name))
	require.NoError(t, err)
	return ids
}

func groupsNames(rows []store.Group) []string {
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		names = append(names, row.Name)
	}
	return names
}

func TestGroupsAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	groups := store.NewGroups(db)

	want := store.Group{
		ID: groupsID(ctx, "Crew"), ProjectID: identity.ProjectOf(ctx).ID, Name: "Crew", Description: "Who sails",
		CreatedBy: "alice", CreatedAtMs: 1000, UpdatedAtMs: 2000,
	}
	added, err := groups.Add(ctx, want)
	require.NoError(t, err)
	assert.True(t, added)
	assert.Equal(t, &want, groupsRead(ctx, t, db, "Crew"), "every column is kept")

	again := groupsRow(ctx, "Crew")
	again.ID = groupsID(ctx, "another")
	added, err = groups.Add(ctx, again)
	require.NoError(t, err)
	assert.False(t, added, "the project has one of that name")
	assert.Nil(t, groupsRead(ctx, t, db, "another"))
	assert.Equal(t, &want, groupsRead(ctx, t, db, "Crew"))

	added, err = groups.Add(other, groupsRow(other, "Crew"))
	require.NoError(t, err)
	assert.True(t, added, "another project has names of its own")
	small := groupsRow(ctx, "crew")
	added, err = groups.Add(ctx, small)
	require.NoError(t, err)
	assert.True(t, added, "a name of the project's has its case")

	one, two := groupsRow(ctx, "Deck"), groupsRow(ctx, "Deck")
	two.ID = groupsID(ctx, "Deck too")
	won := make([]bool, 2)
	sessionAtOnce(ctx, t, db, func(ctx context.Context) (err error) {
		won[0], err = groups.Add(ctx, one)
		return err
	}, func(ctx context.Context) (err error) {
		won[1], err = groups.Add(ctx, two)
		return err
	})
	assert.NotEqual(t, won[0], won[1], "of two at once one is added")
	ids, err := store.All[string](ctx, db, `SELECT id FROM groups WHERE project_id = $1 AND name = 'Deck'`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	assert.Len(t, ids, 1)
}

func TestGroupsAddOfACompany(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	groups := store.NewGroups(db)
	added := func(row store.Group) bool {
		t.Helper()
		ok, err := groups.Add(ctx, row)
		require.NoError(t, err)
		return ok
	}

	finance := groupsOf(ctx, "acme", "Finance")
	assert.True(t, added(finance))
	assert.Equal(t, &finance, groupsRead(ctx, t, db, "acme Finance"), "every column is kept")

	for _, name := range []string{"Finance", "FINANCE"} {
		again := groupsOf(ctx, "acme", name)
		again.ID = groupsID(ctx, "another")
		assert.False(t, added(again), "the company has one named %s", name)
		assert.Nil(t, groupsRead(ctx, t, db, "another"))
	}
	assert.Equal(t, &finance, groupsRead(ctx, t, db, "acme Finance"))

	assert.True(t, added(groupsOf(ctx, "beta", "Finance")), "two companies may each have one")
	assert.True(t, added(groupsRow(ctx, "Finance")), "and so may the project")
	sent := groupsOf(ctx, "acme", "Finance")
	sent.ID, sent.ByDirectory, sent.ExternalID = groupsID(ctx, "sent"), true, "ext-1"
	assert.True(t, added(sent), "and what the directory sends takes no name")
	assert.Equal(t, &sent, groupsRead(ctx, t, db, "sent"))

	one, two := groupsOf(ctx, "acme", "Deck"), groupsOf(ctx, "acme", "deck")
	won := make([]bool, 2)
	sessionAtOnce(ctx, t, db, func(ctx context.Context) (err error) {
		won[0], err = groups.Add(ctx, one)
		return err
	}, func(ctx context.Context) (err error) {
		won[1], err = groups.Add(ctx, two)
		return err
	})
	assert.NotEqual(t, won[0], won[1], "of two at once one is added")
}

func TestGroupsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	groups := store.NewGroups(db)
	groupsAdd(ctx, t, db, []string{"Crew"})

	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		got, err := groups.Lock(ctx, groupsID(ctx, "Crew"))
		require.NoError(t, err)
		want := groupsRow(ctx, "Crew")
		assert.Equal(t, &want, got)

		got, err = groups.Lock(ctx, groupsID(ctx, "nobody's"))
		require.NoError(t, err)
		assert.Nil(t, got)
		return nil
	}))
	require.NoError(t, db.InTx(other, func(other context.Context) error {
		got, err := groups.Lock(other, groupsID(ctx, "Crew"))
		require.NoError(t, err)
		assert.Nil(t, got, "another project's is none")
		return nil
	}))

	// The second is told what the first left, so it waited for it.
	type answer struct {
		group *store.Group
		err   error
	}
	second := make(chan answer, 1)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if _, err := groups.Lock(inside, groupsID(ctx, "Crew")); err != nil {
			return err
		}
		go func() {
			var got answer
			got.err = db.InTx(ctx, func(ctx context.Context) (err error) {
				got.group, err = groups.Lock(ctx, groupsID(ctx, "Crew"))
				return err
			})
			second <- got
		}()
		for waits := false; !waits && len(second) == 0; {
			var err error
			if waits, err = onceWaits(inside, ctx, db); err != nil {
				return err
			}
		}
		assert.Empty(t, second, "it waits for the first")
		changed, err := groups.Change(inside, groupsID(ctx, "Crew"), "Sailors", "", 2)
		assert.True(t, changed)
		return err
	}))
	got := <-second
	require.NoError(t, got.err)
	require.NotNil(t, got.group)
	assert.Equal(t, "Sailors", got.group.Name)
}

func TestGroupsByID(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	groups := store.NewGroups(db)
	groupsAdd(ctx, t, db, []string{"Crew", "Deck"})
	want := groupsRow(ctx, "Crew")

	for name, test := range map[string]struct {
		ctx  context.Context
		id   string
		want *store.Group
	}{
		"there":             {ctx: ctx, id: groupsID(ctx, "Crew"), want: &want},
		"none":              {ctx: ctx, id: groupsID(ctx, "nobody's")},
		"no id":             {ctx: ctx},
		"another project's": {ctx: other, id: groupsID(ctx, "Crew")},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := groups.ByID(test.ctx, test.id)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestGroupsChange(t *testing.T) {
	t.Parallel()

	t.Run("one after another", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		other := storetest.Project(t, db)
		groups := store.NewGroups(db)
		groupsAdd(ctx, t, db, []string{"Crew", "Deck"})
		groupsAdd(other, t, db, []string{"Sailors"})
		changed := func(ctx context.Context, id, name, description string) bool {
			t.Helper()
			ok, err := groups.Change(ctx, id, name, description, 5000)
			require.NoError(t, err)
			return ok
		}

		assert.True(t, changed(ctx, groupsID(ctx, "Crew"), "Sailors", "Who sails"), "a name of another project is free")
		want := groupsRow(ctx, "Crew")
		want.Name, want.Description, want.UpdatedAtMs = "Sailors", "Who sails", 5000
		assert.Equal(t, &want, groupsRead(ctx, t, db, "Crew"), "who made it and when stay")

		assert.True(t, changed(ctx, groupsID(ctx, "Crew"), "Sailors", ""), "its own name again")
		want.Description = ""
		assert.Equal(t, &want, groupsRead(ctx, t, db, "Crew"))

		assert.False(t, changed(ctx, groupsID(ctx, "Crew"), "Deck", "On deck"), "another group has the name")
		assert.False(t, changed(ctx, groupsID(ctx, "nobody's"), "Hold", ""))
		assert.False(t, changed(other, groupsID(ctx, "Crew"), "Hold", ""), "another project's is none")
		assert.Equal(t, &want, groupsRead(ctx, t, db, "Crew"))
		deck := groupsRow(ctx, "Deck")
		assert.Equal(t, &deck, groupsRead(ctx, t, db, "Deck"))
	})

	t.Run("a company's", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		groups := store.NewGroups(db)
		for _, row := range []store.Group{
			groupsOf(ctx, "acme", "Crew"), groupsOf(ctx, "acme", "Deck"), groupsOf(ctx, "beta", "Finance"), groupsRow(ctx, "Sales"),
		} {
			groupsWrite(ctx, t, db, row)
		}
		changed := func(name string) bool {
			t.Helper()
			ok, err := groups.Change(ctx, groupsID(ctx, "acme Crew"), name, "", 5000)
			require.NoError(t, err)
			return ok
		}

		assert.False(t, changed("Deck"), "another group of the company has the name")
		assert.False(t, changed("DECK"), "in whatever case")
		want := groupsOf(ctx, "acme", "Crew")
		assert.Equal(t, &want, groupsRead(ctx, t, db, "acme Crew"))
		for _, name := range []string{"CREW", "Finance", "Sales"} {
			assert.True(t, changed(name), "its own name in another case, another company's and the project's are free: %s", name)
			assert.Equal(t, name, groupsRead(ctx, t, db, "acme Crew").Name)
		}
	})

	for _, tenantID := range []string{"", "acme"} {
		t.Run("two are given one name at once, of "+tenantID, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t, sessionConns)
			groups := store.NewGroups(db)
			crew, deck := groupsOf(ctx, tenantID, "Crew"), groupsOf(ctx, tenantID, "Deck")
			groupsWrite(ctx, t, db, crew)
			groupsWrite(ctx, t, db, deck)

			type answer struct {
				changed bool
				err     error
			}
			second := make(chan answer, 1)
			require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
				changed, err := groups.Change(inside, crew.ID, "Sailors", "", 5000)
				if err != nil {
					return err
				}
				assert.True(t, changed)
				go func() {
					changed, err := groups.Change(ctx, deck.ID, "Sailors", "", 5000)
					second <- answer{changed, err}
				}()
				for waits := false; !waits && len(second) == 0; {
					if waits, err = onceWaits(inside, ctx, db); err != nil {
						return err
					}
				}
				return nil
			}))
			got := <-second
			require.NoError(t, got.err)
			assert.False(t, got.changed, "the first has the name")
			assert.Equal(t, &deck, groupsRead(ctx, t, db, tenantID+" Deck"))
		})
	}
}

func TestGroupsDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	groups := store.NewGroups(db)
	groupsAdd(ctx, t, db, []string{"Crew", "Deck"}, storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2))
	groupsAdd(ctx, t, db, []string{"Empty"})

	for _, test := range []struct {
		name string
		ctx  context.Context
		id   string
		want bool
	}{
		{name: "another project's", ctx: other, id: groupsID(ctx, "Crew")},
		{name: "with members", ctx: ctx, id: groupsID(ctx, "Crew"), want: true},
		{name: "empty", ctx: ctx, id: groupsID(ctx, "Empty"), want: true},
		{name: "gone already", ctx: ctx, id: groupsID(ctx, "Crew")},
	} {
		deleted, err := groups.Delete(test.ctx, test.id)
		require.NoError(t, err, test.name)
		assert.Equal(t, test.want, deleted, test.name)
	}

	assert.Nil(t, groupsRead(ctx, t, db, "Crew"))
	assert.Empty(t, groupsPeople(ctx, t, db, "Crew"))
	assert.Nil(t, groupsRead(ctx, t, db, "Empty"))
	assert.NotNil(t, groupsRead(ctx, t, db, "Deck"))
	assert.Len(t, groupsPeople(ctx, t, db, "Deck"), 2, "another group keeps its members")
}

func TestGroupsPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	groups := store.NewGroups(db)
	groupsAdd(ctx, t, db, []string{"Deck", "All of 100%", "Crew", "night_shift", "Day crew"})
	groupsWrite(ctx, t, db, groupsOf(ctx, "acme", "Crew of Acme")) // No list of the project's shows it.
	groupsAdd(other, t, db, []string{"Beta"})

	for name, test := range map[string]struct {
		ctx    context.Context
		filter store.GroupFilter
		want   []string
	}{
		"by name":                 {ctx, store.GroupFilter{Limit: 10}, []string{"All of 100%", "Crew", "Day crew", "Deck", "night_shift"}},
		"no more than asked for":  {ctx, store.GroupFilter{Limit: 2}, []string{"All of 100%", "Crew"}},
		"the next page":           {ctx, store.GroupFilter{After: "Crew", Limit: 2}, []string{"Day crew", "Deck"}},
		"after the last":          {ctx, store.GroupFilter{After: "night_shift", Limit: 2}, []string{}},
		"a filter in other case":  {ctx, store.GroupFilter{Name: "CREW", Limit: 10}, []string{"Crew", "Day crew"}},
		"a filter and a page":     {ctx, store.GroupFilter{Name: "crew", After: "Crew", Limit: 10}, []string{"Day crew"}},
		"a per cent sign":         {ctx, store.GroupFilter{Name: "%", Limit: 10}, []string{"All of 100%"}},
		"an underscore":           {ctx, store.GroupFilter{Name: "_", Limit: 10}, []string{"night_shift"}},
		"nothing has it":          {ctx, store.GroupFilter{Name: "Hold", Limit: 10}, []string{}},
		"another project's alone": {other, store.GroupFilter{Limit: 10}, []string{"Beta"}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := groups.Page(test.ctx, test.filter)
			require.NoError(t, err)
			assert.Equal(t, test.want, groupsNames(got))
		})
	}
}

func TestGroupsPut(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 2)
	groups := store.NewGroups(db)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	groupsAdd(ctx, t, db, []string{"Crew"})

	put, err := groups.Put(ctx, groupsID(ctx, "Crew"), alice, 1000)
	require.NoError(t, err)
	assert.True(t, put)
	put, err = groups.Put(ctx, groupsID(ctx, "Crew"), alice, 2000)
	require.NoError(t, err)
	assert.False(t, put, "they are in it")
	at, err := store.All[int64](ctx, db, `SELECT created_at_ms FROM group_memberships WHERE project_id = $1 AND user_id = $2`,
		identity.ProjectOf(ctx).ID, alice)
	require.NoError(t, err)
	assert.Equal(t, []int64{1000}, at)

	put, err = groups.Put(ctx, groupsID(ctx, "Crew"), storetest.AccountID(ctx, 3), 1000)
	require.Error(t, err, "there is no such account")
	assert.False(t, put)

	won := make([]bool, 2)
	calls := make([]func(context.Context) error, len(won))
	for i := range calls {
		calls[i] = func(ctx context.Context) (err error) {
			won[i], err = groups.Put(ctx, groupsID(ctx, "Crew"), bob, 1000)
			return err
		}
	}
	sessionAtOnce(ctx, t, db, calls...)
	assert.NotEqual(t, won[0], won[1], "of two at once one adds them")
	assert.Equal(t, []string{alice, bob}, groupsPeople(ctx, t, db, "Crew"))
}

func TestGroupsDrop(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	groups := store.NewGroups(db)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	groupsAdd(ctx, t, db, []string{"Crew", "Deck"}, alice, bob)

	for _, test := range []struct {
		name   string
		ctx    context.Context
		userID string
		want   bool
	}{
		{name: "another project's", ctx: other, userID: alice},
		{name: "there", ctx: ctx, userID: alice, want: true},
		{name: "not there any more", ctx: ctx, userID: alice},
		{name: "nobody", ctx: ctx, userID: storetest.AccountID(ctx, 3)},
	} {
		dropped, err := groups.Drop(test.ctx, groupsID(ctx, "Crew"), test.userID)
		require.NoError(t, err, test.name)
		assert.Equal(t, test.want, dropped, test.name)
	}
	assert.Equal(t, []string{bob}, groupsPeople(ctx, t, db, "Crew"))
	assert.Equal(t, []string{alice, bob}, groupsPeople(ctx, t, db, "Deck"), "they stay in the other group")
}

func TestGroupsMembers(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	groups := store.NewGroups(db)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	groupsAdd(ctx, t, db, []string{"Crew"}, bob, alice)
	groupsAdd(ctx, t, db, []string{"Empty"})

	for name, test := range map[string]struct {
		ctx  context.Context
		id   string
		want []string
	}{
		"two in the order of their ids": {ctx: ctx, id: groupsID(ctx, "Crew"), want: []string{alice, bob}},
		"empty":                         {ctx: ctx, id: groupsID(ctx, "Empty"), want: []string{}},
		"unknown":                       {ctx: ctx, id: groupsID(ctx, "nobody's"), want: []string{}},
		"another project's":             {ctx: other, id: groupsID(ctx, "Crew"), want: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := groups.Members(test.ctx, test.id)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestGroupsMembersPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 4)
	alice, bob, carol, dave := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3), storetest.AccountID(ctx, 4)
	groupsAdd(ctx, t, db, []string{"Crew"}, carol, alice, bob)
	groupsAdd(ctx, t, db, []string{"Deck"}, dave)

	for name, test := range map[string]struct {
		ctx   context.Context
		group string
		after string
		limit int
		want  []string
	}{
		"the first of them":  {ctx, "Crew", "", 2, []string{alice, bob}},
		"the next":           {ctx, "Crew", bob, 2, []string{carol}},
		"after the last":     {ctx, "Crew", carol, 2, []string{}},
		"after one who left": {ctx, "Crew", alice + "x", 9, []string{bob, carol}},
		"unknown":            {ctx, "nobody's", "", 9, []string{}},
		"another project's":  {other, "Crew", "", 9, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewGroups(db).MembersPage(test.ctx, groupsID(ctx, test.group), test.after, test.limit)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestGroupsOfUser(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	groups := store.NewGroups(db)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	groupsAdd(ctx, t, db, []string{"Deck"}, alice, bob)
	groupsAdd(ctx, t, db, []string{"Crew"}, alice)
	groupsAdd(ctx, t, db, []string{"Empty"})

	got, err := groups.OfUser(ctx, alice)
	require.NoError(t, err)
	assert.Equal(t, []store.Group{groupsRow(ctx, "Crew"), groupsRow(ctx, "Deck")}, got, "by name")

	got, err = groups.OfUser(ctx, bob)
	require.NoError(t, err)
	assert.Equal(t, []string{"Deck"}, groupsNames(got))

	got, err = groups.OfUser(ctx, storetest.AccountID(ctx, 3))
	require.NoError(t, err)
	assert.Empty(t, got)

	got, err = groups.OfUser(other, alice)
	require.NoError(t, err)
	assert.Empty(t, got, "another project says nothing of them")
}

func TestGroupsSome(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	groups := store.NewGroups(db)
	groupsAdd(ctx, t, db, []string{"Deck", "Crew", "Hold"})
	crew, deck := groupsID(ctx, "Crew"), groupsID(ctx, "Deck")

	for name, test := range map[string]struct {
		ctx  context.Context
		ids  []string
		want []string
	}{
		"two, and one nobody has": {ctx, []string{deck, groupsID(ctx, "nobody's"), crew}, []string{"Crew", "Deck"}},
		"one named twice":         {ctx, []string{crew, crew}, []string{"Crew"}},
		"none asked for":          {ctx, nil, []string{}},
		"another project's":       {other, []string{crew, deck}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := groups.Some(test.ctx, test.ids)
			require.NoError(t, err)
			assert.Equal(t, test.want, groupsNames(got))
		})
	}
}
