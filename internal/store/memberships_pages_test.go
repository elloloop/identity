package store_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// manyNames are the names of members in the order of a list.
func manyNames(ctx context.Context, t *testing.T, db *store.DB, rows []store.ListedMember) []string {
	t.Helper()
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		name, err := store.One[string](ctx, db, `SELECT name FROM users WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, row.UserID)
		require.NoError(t, err)
		require.NotNil(t, name)
		names = append(names, *name)
	}
	return names
}

func TestMembershipsPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	people := []struct {
		name, address, role, status string
		atMs                        int64
	}{
		{"Alice Ames", "alice@acme.example", identity.RoleOwner, identity.PlaceActive, 1},
		{"Bob Bell", "robert@acme.example", identity.RoleMember, identity.PlaceActive, 2},
		{"alina Cole", "cole@acme.example", identity.RoleMember, identity.PlaceSuspended, 2},
		{"100% Dana", "dana_d@acme.example", identity.RoleAdmin, identity.PlaceActive, 3},
		{"Erin", "danae@acme.example", identity.RoleGuest, identity.PlacePending, 4},
	}
	storetest.Accounts(ctx, t, db, len(people))
	for n, p := range people {
		account := placesHuman(ctx, t, db, n+1)
		placesAccount(ctx, t, db, account.id, "name", p.name)
		account.identifiers(heldAddress(account.id+"/mail", p.address), heldAddress(account.id+"/private", fmt.Sprintf("zoe%d@example.com", n)))
		placesAdd(ctx, t, db, placesRow(ctx, acme, account.id, func(row *identity.TenantMembership) {
			row.Role, row.Status, row.CreatedAtMs = p.role, p.status, p.atMs
		}))
	}
	placesAdd(ctx, t, db, placesRow(ctx, beta, storetest.AccountID(ctx, 1)))
	after := func(n int, f store.MemberFilter) store.MemberFilter {
		f.AfterMs, f.AfterID = people[n-1].atMs, acme+"/"+storetest.AccountID(ctx, n)
		return f
	}

	for name, tc := range map[string]struct {
		projectID, tenantID string
		filter              store.MemberFilter
		want                []string
	}{
		"the longest there first": {
			filter: store.MemberFilter{Limit: 10}, want: []string{"Alice Ames", "Bob Bell", "alina Cole", "100% Dana", "Erin"},
		},
		"no more than asked for":              {filter: store.MemberFilter{Limit: 2}, want: []string{"Alice Ames", "Bob Bell"}},
		"after the first of one millisecond":  {filter: after(2, store.MemberFilter{Limit: 2}), want: []string{"alina Cole", "100% Dana"}},
		"after the second of one millisecond": {filter: after(3, store.MemberFilter{Limit: 9}), want: []string{"100% Dana", "Erin"}},
		"after the last":                      {filter: after(5, store.MemberFilter{Limit: 9}), want: []string{}},
		"a role":                              {filter: store.MemberFilter{Role: identity.RoleMember, Limit: 9}, want: []string{"Bob Bell", "alina Cole"}},
		"a status":                            {filter: store.MemberFilter{Status: identity.PlacePending, Limit: 9}, want: []string{"Erin"}},
		"a role and a status": {
			filter: store.MemberFilter{Role: identity.RoleMember, Status: identity.PlaceSuspended, Limit: 9}, want: []string{"alina Cole"},
		},
		"a filter and a page":     {filter: after(1, store.MemberFilter{Query: "al", Limit: 9}), want: []string{"alina Cole"}},
		"a name in other case":    {filter: store.MemberFilter{Query: "ALI", Limit: 9}, want: []string{"Alice Ames", "alina Cole"}},
		"a name from its middle":  {filter: store.MemberFilter{Query: "Ames", ByAddress: true, Limit: 9}, want: []string{}},
		"an address":              {filter: store.MemberFilter{Query: "Robert@", ByAddress: true, Limit: 9}, want: []string{"Bob Bell"}},
		"an address nobody shows": {filter: store.MemberFilter{Query: "robert@", Limit: 9}, want: []string{}},
		"an address they do not belong by": {
			filter: store.MemberFilter{Query: "zoe1@example.com", ByAddress: true, Limit: 9}, want: []string{},
		},
		"a per cent sign alone": {filter: store.MemberFilter{Query: "%", ByAddress: true, Limit: 9}, want: []string{}},
		"a per cent sign":       {filter: store.MemberFilter{Query: "100%", Limit: 9}, want: []string{"100% Dana"}},
		"an underscore":         {filter: store.MemberFilter{Query: "dana_", ByAddress: true, Limit: 9}, want: []string{"100% Dana"}},
		"a role there is not":   {filter: store.MemberFilter{Role: "emperor", Limit: 9}, want: []string{}},
		"another company":       {tenantID: beta, filter: store.MemberFilter{Limit: 9}, want: []string{"Alice Ames"}},
		"another project":       {projectID: "elsewhere", filter: store.MemberFilter{Limit: 9}, want: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.projectID == "" {
				tc.projectID = project
			}
			if tc.tenantID == "" {
				tc.tenantID = acme
			}
			got, err := store.NewMemberships(db).Page(ctx, tc.projectID, tc.tenantID, tc.filter)
			require.NoError(t, err)
			assert.Equal(t, tc.want, manyNames(ctx, t, db, got))
		})
	}

	t.Run("each as List has them", func(t *testing.T) {
		want, err := store.NewMemberships(db).List(ctx, project, acme, "")
		require.NoError(t, err)
		got, err := store.NewMemberships(db).Page(ctx, project, acme, store.MemberFilter{Limit: 10})
		require.NoError(t, err)
		members := make([]store.Member, 0, len(got))
		for _, row := range got {
			members = append(members, row.Member)
			assert.Zero(t, row.LastInAtMs, "nobody was ever in the company")
		}
		assert.Equal(t, want, members)
	})
}

func TestMembershipsPageLastIn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	storetest.Accounts(ctx, t, db, 3)
	const alice, bob, carol = 0, 1, 2
	places := make([]identity.TenantMembership, 3)
	for n := range places {
		places[n] = placesRow(ctx, acme, storetest.AccountID(ctx, n+1), func(row *identity.TenantMembership) { row.CreatedAtMs = int64(n + 1) })
	}
	atBeta := placesRow(ctx, beta, places[bob].UserID)
	placesAdd(ctx, t, db, append(places, atBeta)...)
	visitAdd(ctx, t, db, identity.TenantVisit{SID: "phone", TenantID: acme, MembershipID: places[alice].ID, EnteredAtMs: 10, LastUsedAtMs: 500})
	visitAdd(ctx, t, db, identity.TenantVisit{SID: "laptop", TenantID: acme, MembershipID: places[alice].ID, EnteredAtMs: 20, LastUsedAtMs: 900, EndedAtMs: 950})
	visitAdd(ctx, t, db, identity.TenantVisit{SID: "tablet", TenantID: acme, MembershipID: places[alice].ID, EnteredAtMs: 30, LastUsedAtMs: 700})
	visitAdd(ctx, t, db, identity.TenantVisit{SID: "desk", TenantID: beta, MembershipID: atBeta.ID, EnteredAtMs: 40, LastUsedAtMs: 800})

	got, err := store.NewMemberships(db).Page(ctx, project, acme, store.MemberFilter{Limit: 10})

	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, int64(900), got[alice].LastInAtMs, "the last of all their sessions, also one that ended")
	assert.Zero(t, got[bob].LastInAtMs, "Acme does not learn that they were at Beta")
	assert.Zero(t, got[carol].LastInAtMs)
}
