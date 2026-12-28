package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// groupsSent is a group that the directory of a company sent. It is not written.
func groupsSent(ctx context.Context, tenantID, name, externalID string) store.Group {
	row := groupsOf(ctx, tenantID, name)
	row.ID, row.ByDirectory, row.ExternalID = groupsID(ctx, externalID), true, externalID
	return row
}

func groupsOfTenantNames(rows []store.TenantGroup) []string {
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		names = append(names, row.Name)
	}
	return names
}

func TestGroupsInTenant(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	groups := store.NewGroups(db)
	crew, sent, own := groupsOf(ctx, "acme", "Crew"), groupsSent(ctx, "acme", "Crew", "ext-1"), groupsRow(ctx, "Crew")
	long := groupsSent(ctx, "acme", strings.Repeat("E", 200), "ext-2")
	groupsWrite(ctx, t, db, crew, storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2))
	for _, row := range []store.Group{sent, own, long} {
		groupsWrite(ctx, t, db, row)
	}

	for name, test := range map[string]struct {
		ctx      context.Context
		tenantID string
		groupID  string
		want     *store.TenantGroup
	}{
		"one with two in it":     {ctx, "acme", crew.ID, &store.TenantGroup{Group: crew, People: 2, SortedBy: "crew"}},
		"one of the directory":   {ctx, "acme", sent.ID, &store.TenantGroup{Group: sent, SortedBy: "crew"}},
		"one with a long name":   {ctx, "acme", long.ID, &store.TenantGroup{Group: long, SortedBy: strings.Repeat("e", 100)}},
		"another company's":      {ctx, "beta", crew.ID, nil},
		"the project's own":      {ctx, "acme", own.ID, nil},
		"no company is no owner": {ctx, "", own.ID, nil},
		"another project's":      {other, "acme", crew.ID, nil},
		"nobody's":               {ctx, "acme", groupsID(ctx, "nobody's"), nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := groups.InTenant(test.ctx, test.tenantID, test.groupID)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestGroupsPageOfTenant(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	groups := store.NewGroups(db)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	groupsWrite(ctx, t, db, groupsOf(ctx, "acme", "deck"), alice, bob)
	groupsWrite(ctx, t, db, groupsOf(ctx, "acme", "Crew"), alice)
	groupsWrite(ctx, t, db, groupsOf(ctx, "acme", "Finance"))
	groupsWrite(ctx, t, db, groupsSent(ctx, "acme", "Deck", "ext-1"), alice) // Its id is after that of the other.
	groupsWrite(ctx, t, db, groupsOf(ctx, "beta", "Beta's"), alice)
	groupsWrite(ctx, t, db, groupsRow(ctx, "The project's"), alice)
	groupsWrite(other, t, db, groupsOf(other, "acme", "Another"))

	for name, test := range map[string]struct {
		ctx      context.Context
		tenantID string
		filter   store.TenantGroupFilter
		want     []string
	}{
		"by name, whatever the case": {ctx, "acme", store.TenantGroupFilter{Limit: 10}, []string{"Crew", "deck", "Deck", "Finance"}},
		"no more than asked for":     {ctx, "acme", store.TenantGroupFilter{Limit: 2}, []string{"Crew", "deck"}},
		"after one of two names that are the same": {
			ctx, "acme", store.TenantGroupFilter{After: "deck", AfterID: groupsID(ctx, "acme deck"), Limit: 10}, []string{"Deck", "Finance"},
		},
		"after the last": {
			ctx, "acme", store.TenantGroupFilter{After: "finance", AfterID: groupsID(ctx, "acme Finance"), Limit: 10}, []string{},
		},
		"somebody's": {ctx, "acme", store.TenantGroupFilter{UserID: alice, Limit: 10}, []string{"Crew", "deck", "Deck"}},
		"a page of somebody's": {
			ctx, "acme", store.TenantGroupFilter{UserID: alice, After: "crew", AfterID: groupsID(ctx, "acme Crew"), Limit: 1}, []string{"deck"},
		},
		"of somebody who is in none": {ctx, "acme", store.TenantGroupFilter{UserID: storetest.AccountID(ctx, 3), Limit: 10}, []string{}},
		"another company's":          {ctx, "beta", store.TenantGroupFilter{Limit: 10}, []string{"Beta's"}},
		"no company":                 {ctx, "", store.TenantGroupFilter{Limit: 10}, []string{}},
		"another project's":          {other, "acme", store.TenantGroupFilter{Limit: 10}, []string{"Another"}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := groups.PageOfTenant(test.ctx, test.tenantID, test.filter)
			require.NoError(t, err)
			assert.Equal(t, test.want, groupsOfTenantNames(got))
		})
	}

	got, err := groups.PageOfTenant(ctx, "acme", store.TenantGroupFilter{UserID: bob, Limit: 10})
	require.NoError(t, err)
	assert.Equal(t, []store.TenantGroup{{Group: groupsOf(ctx, "acme", "deck"), People: 2, SortedBy: "deck"}}, got,
		"it says how many are in it, and not only the one asked for")
}

func TestGroupsPeopleInTenant(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	storetest.Accounts(ctx, t, db, 5)
	groups := store.NewGroups(db)
	ids := make([]string, 5)
	for n := range ids {
		ids[n] = storetest.AccountID(ctx, n+1)
	}
	// Two have one name in another case, one has none, and one is not in the group.
	for n, name := range []string{"cleo", "Bob", "", "bob", "Alice"} {
		placesAccount(ctx, t, db, ids[n], "name", name)
	}
	mail, private := heldAddress(placesID(ctx, "mail"), "bob@acme.example"), heldAddress(placesID(ctx, "private"), "bob@example.com")
	placesHuman(ctx, t, db, 2).identifiers(mail, private)
	placesAccount(ctx, t, db, ids[1], "managed_by_tenant_id", acme)
	bobs := placesRow(ctx, acme, ids[1], func(row *identity.TenantMembership) {
		row.IdentifierID, row.AskedIdentifierID = mail.ID, private.ID
	})
	// Of cleo's address the project keeps only a digest.
	digest := identity.Identifier{
		ID: placesID(ctx, "digest"), Kind: "email", Value: "a digest", Domain: "acme.example", ValueKeyVersion: 1, State: "active", AddedAtMs: 1,
	}
	placesHuman(ctx, t, db, 1).identifiers(digest)
	cleos := placesRow(ctx, acme, ids[0], func(row *identity.TenantMembership) {
		row.IdentifierID, row.AskedIdentifierID = digest.ID, digest.ID
	})
	placesAdd(ctx, t, db, cleos, bobs, placesRow(ctx, acme, ids[2]), placesRow(ctx, acme, ids[3]),
		placesRow(ctx, acme, ids[4]), placesRow(ctx, beta, ids[0]), placesRow(ctx, beta, ids[4]))
	crew, betas, own := groupsOf(ctx, acme, "Crew"), groupsOf(ctx, beta, "Crew"), groupsRow(ctx, "Crew")
	groupsWrite(ctx, t, db, crew, ids[:4]...)
	groupsWrite(ctx, t, db, betas, ids[4])
	groupsWrite(ctx, t, db, own, ids[4])

	for name, test := range map[string]struct {
		tenantID, groupID string
		after, afterID    string
		limit             int
		want              []string
	}{
		"by name, whatever the case": {tenantID: acme, groupID: crew.ID, limit: 10, want: []string{ids[2], ids[1], ids[3], ids[0]}},
		"no more than asked for":     {tenantID: acme, groupID: crew.ID, limit: 2, want: []string{ids[2], ids[1]}},
		"after one without a name":   {tenantID: acme, groupID: crew.ID, afterID: ids[2], limit: 1, want: []string{ids[1]}},
		"after one of two of a name": {tenantID: acme, groupID: crew.ID, after: "bob", afterID: ids[1], limit: 10, want: []string{ids[3], ids[0]}},
		"after the last":             {tenantID: acme, groupID: crew.ID, after: "cleo", afterID: ids[0], limit: 10, want: []string{}},
		"another company's":          {tenantID: beta, groupID: betas.ID, limit: 10, want: []string{ids[4]}},
		"by the wrong company":       {tenantID: beta, groupID: crew.ID, limit: 10, want: []string{}},
		"the project's own":          {tenantID: acme, groupID: own.ID, limit: 10, want: []string{}},
		"no company":                 {groupID: own.ID, limit: 10, want: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := groups.PeopleInTenant(ctx, test.tenantID, test.groupID, test.after, test.afterID, test.limit)
			require.NoError(t, err)
			userIDs := make([]string, 0, len(got))
			for _, person := range got {
				userIDs = append(userIDs, person.UserID)
			}
			assert.Equal(t, test.want, userIDs)
		})
	}

	got, err := groups.PeopleInTenant(ctx, acme, crew.ID, "", ids[2], 1)
	require.NoError(t, err)
	assert.Equal(t, []store.TenantGroupMember{{SortedBy: "bob", Member: store.Member{
		TenantMembership: bobs, Through: "bob@acme.example", AskedThrough: "bob@example.com",
		AccountKind: identity.UserKindHuman, ManagedByTenant: acme,
	}}}, got, "as the list of the company shows them")

	got, err = groups.PeopleInTenant(ctx, acme, crew.ID, "bob", ids[3], 1)
	require.NoError(t, err)
	assert.Equal(t, []store.TenantGroupMember{{SortedBy: "cleo", Member: store.Member{
		TenantMembership: cleos, AccountKind: identity.UserKindHuman,
	}}}, got, "a digest is shown to nobody")
}

func TestGroupsWithPlace(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	statuses := []string{
		identity.PlaceActive, identity.PlacePaused, identity.PlaceSuspended, identity.PlacePending, identity.PlaceInactive,
	}
	storetest.Accounts(ctx, t, db, len(statuses)+2)
	asked := make([]string, 0, len(statuses)+2)
	for n, status := range statuses {
		userID := storetest.AccountID(ctx, n+1)
		placesAdd(ctx, t, db, placesRow(ctx, acme, userID, func(row *identity.TenantMembership) { row.Status = status }))
		asked = append(asked, userID)
	}
	elsewhere, nowhere := storetest.AccountID(ctx, len(statuses)+1), storetest.AccountID(ctx, len(statuses)+2)
	placesAdd(ctx, t, db, placesRow(ctx, beta, elsewhere))
	asked = append(asked, elsewhere, nowhere)
	groups := store.NewGroups(db)

	got, err := groups.WithPlace(ctx, acme, asked)
	require.NoError(t, err)
	assert.Equal(t, asked[:3], got, "who was only invited and who left do not belong to it")
	got, err = groups.WithPlace(ctx, acme, []string{asked[1]})
	require.NoError(t, err)
	assert.Equal(t, []string{asked[1]}, got, "nobody who was not asked for")
	got, err = groups.WithPlace(ctx, acme, nil)
	require.NoError(t, err)
	assert.Empty(t, got)
	got, err = groups.WithPlace(storetest.Project(t, db), acme, asked)
	require.NoError(t, err)
	assert.Empty(t, got, "another project's company is none")
}

func TestGroupsPutAll(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 3)
	groups := store.NewGroups(db)
	alice, bob, cleo := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3)
	crew := groupsOf(ctx, "acme", "Crew")
	groupsWrite(ctx, t, db, crew, bob)

	put, err := groups.PutAll(ctx, crew.ID, nil, 1000)
	require.NoError(t, err)
	assert.Empty(t, put)
	put, err = groups.PutAll(ctx, crew.ID, []string{cleo, bob, alice}, 1000)
	require.NoError(t, err)
	assert.Equal(t, []string{alice, cleo}, put, "Bob was in it")
	assert.Equal(t, []string{alice, bob, cleo}, groupsPeople(ctx, t, db, "acme Crew"))
	at, err := store.All[int64](ctx, db, `SELECT created_at_ms FROM group_memberships WHERE project_id = $1 ORDER BY user_id`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	assert.Equal(t, []int64{1000, 1, 1000}, at)

	put, err = groups.PutAll(ctx, crew.ID, []string{storetest.AccountID(ctx, 4)}, 1000)
	require.Error(t, err, "there is no such account")
	assert.Empty(t, put)

	deck := groupsOf(ctx, "acme", "Deck")
	groupsWrite(ctx, t, db, deck)
	won := make([][]string, 2)
	calls := make([]func(context.Context) error, len(won))
	for i := range calls {
		calls[i] = func(ctx context.Context) (err error) {
			won[i], err = groups.PutAll(ctx, deck.ID, []string{alice, bob}, 1000)
			return err
		}
	}
	sessionAtOnce(ctx, t, db, calls...)
	assert.Equal(t, 2, len(won[0])+len(won[1]), "each is said to have come in once")
	assert.Equal(t, []string{alice, bob}, groupsPeople(ctx, t, db, "acme Deck"))
}

func TestGroupsDropAll(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 3)
	groups := store.NewGroups(db)
	alice, bob, cleo := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3)
	crew, deck := groupsOf(ctx, "acme", "Crew"), groupsOf(ctx, "acme", "Deck")
	groupsWrite(ctx, t, db, crew, alice, bob, cleo)
	groupsWrite(ctx, t, db, deck, alice)

	for _, test := range []struct {
		name string
		ctx  context.Context
		ids  []string
		want []string
	}{
		{name: "nobody", ctx: ctx},
		{name: "another project's", ctx: other, ids: []string{alice}},
		{name: "two", ctx: ctx, ids: []string{cleo, alice}, want: []string{alice, cleo}},
		{name: "one who is out already", ctx: ctx, ids: []string{alice}},
	} {
		dropped, err := groups.DropAll(test.ctx, crew.ID, test.ids)
		require.NoError(t, err, test.name)
		assert.ElementsMatch(t, test.want, dropped, test.name)
		assert.IsIncreasing(t, append([]string{""}, dropped...), test.name)
	}
	assert.Equal(t, []string{bob}, groupsPeople(ctx, t, db, "acme Crew"))
	assert.Equal(t, []string{alice}, groupsPeople(ctx, t, db, "acme Deck"), "they stay in the other group")
}

func TestGroupsLeaveAll(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	groups := store.NewGroups(db)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	groupsWrite(ctx, t, db, groupsOf(ctx, "acme", "Crew"), alice, bob)
	groupsWrite(ctx, t, db, groupsSent(ctx, "acme", "Deck", "sent"), alice)
	groupsWrite(ctx, t, db, groupsOf(ctx, "beta", "Crew"), alice)
	groupsWrite(ctx, t, db, groupsRow(ctx, "Crew"), alice)

	require.NoError(t, groups.LeaveAll(other, "acme", alice))
	assert.Equal(t, []string{alice, bob}, groupsPeople(ctx, t, db, "acme Crew"), "another project's company is none")
	require.Error(t, groups.LeaveAll(ctx, "", alice), "the project's own groups are left one by one")
	require.NoError(t, groups.LeaveAll(ctx, "acme", alice))
	assert.Equal(t, []string{bob}, groupsPeople(ctx, t, db, "acme Crew"))
	assert.Empty(t, groupsPeople(ctx, t, db, "sent"), "those of the directory too")
	assert.Equal(t, []string{alice}, groupsPeople(ctx, t, db, "beta Crew"))
	assert.Equal(t, []string{alice}, groupsPeople(ctx, t, db, "Crew"), "the project's own")
	require.NoError(t, groups.LeaveAll(ctx, "acme", alice), "twice is once")
}

func TestGroupsOpens(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	groups := store.NewGroups(db)
	registrationApps(ctx, t, db, "acme", "wiki", "board", "unnamed", "closed")
	registrationApps(other, t, db, "acme", "theirs")
	_, err := db.Exec(ctx, `UPDATE oidc_clients SET name = '' WHERE project_id = $1 AND id = 'unnamed'`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	crew, everyone := registrationLine("group", "crew"), registrationLine("everyone", "")
	registrationLines(ctx, t, db, "wiki", everyone, crew, crew)
	registrationLines(ctx, t, db, "board", crew)
	registrationLines(ctx, t, db, "unnamed", crew)
	registrationLines(ctx, t, db, "closed", registrationLine("person", "crew"), registrationLine("group", "deck"))
	registrationLines(other, t, db, "theirs", crew)

	for name, test := range map[string]struct {
		groupID string
		want    []string
	}{
		"three apps, each once":    {"crew", []string{"The board", "The wiki", "unnamed"}},
		"one":                      {"deck", []string{"The closed"}},
		"a group nothing opens by": {"nobody's", []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := groups.Opens(ctx, test.groupID)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}
