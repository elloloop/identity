package store_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestMemberRemovalsRecord(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	alice, _ := heldAccounts(ctx, t, db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	removals := store.NewMemberRemovals(db)

	for _, step := range []struct {
		name     string
		tenantID string
		atMs     int64
		want     []int64 // when Alice was removed from Acme, then from Beta
	}{
		{"first", acme, 10, []int64{10}},
		{"again, later", acme, 30, []int64{30}},
		{"again, with an earlier time", acme, 20, []int64{30}},
		{"from another company", beta, 5, []int64{30, 5}},
	} {
		require.NoError(t, removals.Record(ctx, project, step.tenantID, alice.id, step.atMs), step.name)
		got, err := store.All[int64](ctx, db, `
			SELECT removed_at_ms FROM tenant_member_removals WHERE project_id = $1 AND user_id = $2 ORDER BY tenant_id`, project, alice.id)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.want, got, step.name)
	}
}

func TestMemberRemovalsRecordNeedsAdmin(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	alice, _ := heldAccounts(ctx, t, db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	removals := store.NewMemberRemovals(db)
	kept := func(tenantID string) store.MemberRemoval {
		removal, err := removals.Of(ctx, project, tenantID, alice.id)
		require.NoError(t, err)
		require.NotNil(t, removal)
		return *removal
	}

	require.NoError(t, removals.Record(ctx, project, acme, alice.id, 10))
	assert.Equal(t, store.MemberRemoval{RemovedAtMs: 10}, kept(acme))
	require.NoError(t, removals.RecordNeedsAdmin(ctx, project, acme, alice.id, 30))
	assert.Equal(t, store.MemberRemoval{RemovedAtMs: 30, NeedsAdmin: true}, kept(acme))
	require.NoError(t, removals.Record(ctx, project, acme, alice.id, 40))
	assert.Equal(t, store.MemberRemoval{RemovedAtMs: 40, NeedsAdmin: true}, kept(acme), "a later removal does not let them back in")
	require.NoError(t, removals.RecordNeedsAdmin(ctx, project, acme, alice.id, 20))
	assert.Equal(t, store.MemberRemoval{RemovedAtMs: 40, NeedsAdmin: true}, kept(acme))

	require.NoError(t, removals.Record(ctx, project, beta, alice.id, 1))
	assert.Equal(t, store.MemberRemoval{RemovedAtMs: 1}, kept(beta), "another company's word")

	cleared, err := removals.Clear(ctx, project, acme, alice.id)
	require.NoError(t, err)
	require.True(t, cleared)
	require.NoError(t, removals.Record(ctx, project, acme, alice.id, 50))
	assert.Equal(t, store.MemberRemoval{RemovedAtMs: 50}, kept(acme), "whoever was let in begins without it")
}

func TestMemberRemovalsClear(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	alice, _ := heldAccounts(ctx, t, db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	removals := store.NewMemberRemovals(db)
	require.NoError(t, removals.Record(ctx, project, acme, alice.id, 1))
	require.NoError(t, removals.Record(ctx, project, beta, alice.id, 1))

	for _, step := range []struct {
		name    string
		project string
		there   bool
	}{
		{"another project's", "another", false},
		{"there", project, true},
		{"none any more", project, false},
	} {
		cleared, err := removals.Clear(ctx, step.project, acme, alice.id)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.there, cleared, step.name)
	}
	removed, err := removals.Has(ctx, project, beta, alice.id)
	require.NoError(t, err)
	assert.True(t, removed, "another company's stays")
}

func TestMemberRemovalsHas(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	alice, bob := heldAccounts(ctx, t, db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	removals := store.NewMemberRemovals(db)
	require.NoError(t, removals.Record(ctx, project, acme, alice.id, 1))
	require.NoError(t, removals.Record(ctx, project, beta, bob.id, 1))
	_, err := removals.Clear(ctx, project, beta, bob.id)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		project, tenantID, userID string
		want                      bool
	}{
		"removed":                {project, acme, alice.id, true},
		"let in since":           {project, beta, bob.id, false},
		"never":                  {project, acme, bob.id, false},
		"from another company":   {project, beta, alice.id, false},
		"from another project's": {"another", acme, alice.id, false},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := removals.Has(ctx, tc.project, tc.tenantID, tc.userID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			removal, err := removals.Of(ctx, tc.project, tc.tenantID, tc.userID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, removal != nil)
		})
	}
}
