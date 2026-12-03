package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
)

// TestHostDefaultAdoption_IDVRequirement is the upgrade of a deployment with
// GATEWAY_IDV_REQUIRED=true against the real store: every project that was
// held to the server's requirement keeps it, recorded as its own choice of
// the host default; a project that chose otherwise keeps its choice; the step
// is recorded and never runs again, so a project made after it starts with
// no requirement.
func TestHostDefaultAdoption_IDVRequirement(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	// The steps of an earlier test's boot would make this run a no-op.
	_, err = pool.Exec(ctx, `DELETE FROM upgrade_steps`)
	require.NoError(t, err)
	store := newProjectStore(ctx, t, dsn)

	create := func(scope, config string) string {
		t.Helper()
		id, err := store.CreateProject(ctx, &service.AdminProject{StorageScopeID: scope, Name: scope})
		require.NoError(t, err)
		_, _, err = store.UpdateProjectConfig(ctx, id, 0, config)
		require.NoError(t, err)
		return id
	}
	held := create("scope-acme", `{"branding":{"product_name":"Acme"}}`)
	chose := create("scope-globex", `{"idv":{"required_source":"none"}}`)
	own := create("scope-initech", `{"idv":{"required":true}}`)

	adoption := service.NewHostDefaultAdoption(store, store, service.HostDefaults{IDVRequired: true},
		audit.NewLogger(nil, "test-project", zap.NewNop()), zap.NewNop())
	result, err := adoption.Run(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, result.Adopted)

	config := func(id string) string {
		t.Helper()
		got, _, err := store.GetProjectConfig(ctx, id)
		require.NoError(t, err)
		return got
	}
	require.JSONEq(t, `{"branding":{"product_name":"Acme"},"idv":{"required_source":"host_default"}}`, config(held))
	require.JSONEq(t, `{"idv":{"required_source":"none"}}`, config(chose))
	require.JSONEq(t, `{"idv":{"required":true}}`, config(own))
	_, done, err := store.UpgradeStepDoneAt(ctx, "host_default_sources.idv_required")
	require.NoError(t, err)
	require.True(t, done)

	late := create("scope-umbrella", `{}`)
	result, err = adoption.Run(ctx)
	require.NoError(t, err)
	require.Zero(t, result.Adopted)
	require.JSONEq(t, `{}`, config(late))
}
