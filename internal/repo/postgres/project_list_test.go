package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// TestProjectStore_ListProjects_Smoke runs the project listing against a live
// Postgres pointed to by GATEWAY_TEST_POSTGRES_DSN. Skips without a backend;
// the dockerpostgres variant runs the same body in a throwaway container.
func TestProjectStore_ListProjects_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping project listing smoke test")
	}
	runListProjectsSmoke(t, dsn)
}

func listedIDs(projects []*service.ProjectSummary) []string {
	ids := make([]string, 0, len(projects))
	for _, p := range projects {
		ids = append(ids, p.ID)
	}
	return ids
}

// runListProjectsSmoke asserts the listing's order, its paging, every field
// of a row, and that the primary host it reports is the one the resolver
// uses under each verified-domain policy.
func runListProjectsSmoke(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	require.NoError(t, truncateAll(ctx, dsn))
	store := newProjectStore(ctx, t, dsn)

	empty, err := store.ListProjects(ctx, "", 10)
	require.NoError(t, err)
	require.Empty(t, empty, "no projects is an empty page, not an error")

	// Created out of id order, so the order asserted below is the listing's
	// and not the order of insertion.
	for _, p := range []*Project{
		{ID: "p-b", StorageScopeID: "scope-b", Name: "Beta", CreatedAtMs: 2000},
		{ID: "p-a", StorageScopeID: "scope-a", Name: "Alpha", CreatedAtMs: 3000},
		{ID: "p-c", StorageScopeID: "scope-c", Name: "Gamma", Status: "suspended", CreatedAtMs: 1000},
	} {
		_, err := store.createProject(ctx, p)
		require.NoError(t, err)
	}

	// p-a has a verified primary host, p-b a primary that is not verified
	// yet, and p-c a verified host that is not its primary.
	require.NoError(t, store.EnsureAuthDomain(ctx, "p-a", "signin.alpha.test", true, 5000))
	_, err = store.CreateProjectAuthDomain(ctx, &ProjectAuthDomain{ProjectID: "p-b", Hostname: "signin.beta.test", IsPrimary: true})
	require.NoError(t, err)
	require.NoError(t, store.EnsureAuthDomain(ctx, "p-c", "signin.gamma.test", false, 5000))

	// Two config writes move p-b to version 2 and stamp its updated_at.
	_, version, err := store.UpdateProjectConfig(ctx, "p-b", 0, `{"anonymous":{"enabled":true}}`)
	require.NoError(t, err)
	_, version, err = store.UpdateProjectConfig(ctx, "p-b", version, `{}`)
	require.NoError(t, err)
	require.EqualValues(t, 2, version)

	all, err := store.ListProjects(ctx, "", 10)
	require.NoError(t, err)
	require.Equal(t, []string{"p-a", "p-b", "p-c"}, listedIDs(all), "projects of every status, in id order")

	require.Equal(t, &service.ProjectSummary{
		ID: "p-a", Name: "Alpha", Status: "active", StorageScopeID: "scope-a",
		CreatedAtMs: 3000, UpdatedAtMs: 3000, ConfigVersion: 0, PrimaryAuthDomain: "signin.alpha.test",
	}, all[0])

	beta := all[1]
	require.Equal(t, "Beta", beta.Name)
	require.EqualValues(t, 2, beta.ConfigVersion, "the listing reports the version GetProjectConfig does")
	_, stored, err := store.GetProjectConfig(ctx, "p-b")
	require.NoError(t, err)
	require.Equal(t, stored, beta.ConfigVersion)
	require.EqualValues(t, 2000, beta.CreatedAtMs)
	require.Greater(t, beta.UpdatedAtMs, beta.CreatedAtMs, "a config write stamps updated_at")
	require.Empty(t, beta.PrimaryAuthDomain, "an unverified primary host is not reported while verified hosts are required")

	gamma := all[2]
	require.Equal(t, "suspended", gamma.Status)
	require.Empty(t, gamma.PrimaryAuthDomain, "a host that is not the primary is not reported")

	// The primary host is the resolver's: a store that allows unverified
	// primaries reports p-b's, as it resolves it.
	lax := newProjectStoreWith(ctx, t, dsn, false)
	laxAll, err := lax.ListProjects(ctx, "", 10)
	require.NoError(t, err)
	require.Equal(t, "signin.beta.test", laxAll[1].PrimaryAuthDomain)
	for _, p := range all {
		resolved, err := store.primaryAuthHostname(ctx, p.ID)
		require.NoError(t, err)
		require.Equal(t, resolved, p.PrimaryAuthDomain, "project %s", p.ID)
	}

	// Paging: each page starts strictly after the id it is given.
	first, err := store.ListProjects(ctx, "", 2)
	require.NoError(t, err)
	require.Equal(t, []string{"p-a", "p-b"}, listedIDs(first))
	second, err := store.ListProjects(ctx, "p-b", 2)
	require.NoError(t, err)
	require.Equal(t, []string{"p-c"}, listedIDs(second))
	past, err := store.ListProjects(ctx, "p-c", 2)
	require.NoError(t, err)
	require.Empty(t, past)

	// A project created while a caller pages appears if its id sorts after
	// the cursor, and never moves one the caller has already seen.
	_, err = store.createProject(ctx, &Project{ID: "p-d", StorageScopeID: "scope-d"})
	require.NoError(t, err)
	_, err = store.createProject(ctx, &Project{ID: "p-0", StorageScopeID: "scope-0"})
	require.NoError(t, err)
	after, err := store.ListProjects(ctx, "p-b", 10)
	require.NoError(t, err)
	require.Equal(t, []string{"p-c", "p-d"}, listedIDs(after))

	_, err = store.ListProjects(ctx, "", 0)
	require.ErrorIs(t, err, service.ErrInvalidArgument)
}
