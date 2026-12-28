package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// TestPageTenantsMigrationRoundTrip asserts 0048 adds the paging index and
// 0049 then drops the project-only one, each in its own file, and that both
// downs put them back.
func TestPageTenantsMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()

	indexDef := func(name string) string {
		t.Helper()
		var def string
		err := raw.QueryRow(ctx, `SELECT indexdef FROM pg_indexes WHERE tablename = 'tenants' AND indexname = $1`, name).Scan(&def)
		if errors.Is(err, pgx.ErrNoRows) {
			return ""
		}
		require.NoError(t, err)
		return def
	}
	for _, step := range []struct {
		version              uint
		paging, projectIndex bool
	}{
		{version: 49, paging: true},
		{version: 48, paging: true, projectIndex: true},
		{version: 47, projectIndex: true},
		{version: 48, paging: true, projectIndex: true},
		{version: 49, paging: true},
	} {
		migrateToVersion(t, scratch, step.version)
		paging, projectOnly := indexDef("tenants_project_created_idx"), indexDef("tenants_project_idx")
		if step.paging {
			require.Contains(t, paging, "(project_id, created_at_ms, id)", "version %d", step.version)
		} else {
			require.Empty(t, paging, "version %d", step.version)
		}
		if step.projectIndex {
			require.Contains(t, projectOnly, "(project_id)", "version %d", step.version)
		} else {
			require.Empty(t, projectOnly, "version %d", step.version)
		}
	}
}
