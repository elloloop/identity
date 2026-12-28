package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

const (
	grantStaffProject = "staff"
	grantOtherProject = "acme"
)

// platformAdminFixture is a staff project and another project, each with a
// repository to make accounts in.
type platformAdminFixture struct {
	staff, other *pgRepository
}

func newPlatformAdminFixture(ctx context.Context, t *testing.T, dsn string) *platformAdminFixture {
	t.Helper()
	require.NoError(t, truncateAll(ctx, dsn))
	open := func(projectID string) *pgRepository {
		repo, err := New(ctx, Config{DSN: dsn, MaxConns: 10, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: projectID})
		require.NoError(t, err)
		t.Cleanup(repo.Close)
		seedProject(ctx, t, repo, projectID)
		return repo
	}
	return &platformAdminFixture{staff: open(grantStaffProject), other: open(grantOtherProject)}
}

func platformAdminDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset: skipping the platform-admin store tests")
	}
	return dsn
}

// TestProjectStore_EnsureStaffProject: the staff project is created with
// sign-up by invitation only and its own storage scope, an existing project
// is adopted unchanged, and a storage scope taken by another project fails.
func TestProjectStore_EnsureStaffProject(t *testing.T) {
	dsn := platformAdminDSN(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newPlatformAdminFixture(ctx, t, dsn)
	store := NewProjectStore(f.staff, false, nil)

	created, isNew, err := store.EnsureStaffProject(ctx, "ops", "Staff")
	require.NoError(t, err)
	require.True(t, isNew)
	require.Equal(t, "ops", created.StorageScopeID)
	config, _, err := store.GetProjectConfig(ctx, "ops")
	require.NoError(t, err)
	require.JSONEq(t, staffProjectConfig, config)

	again, isNew, err := store.EnsureStaffProject(ctx, "ops", "Staff")
	require.NoError(t, err)
	require.False(t, isNew)
	require.Equal(t, created.ID, again.ID)

	// An existing project is adopted as it is: its config is not touched.
	_, _, err = store.UpdateProjectConfig(ctx, grantOtherProject, 0, `{"access":{"mode":"open"}}`)
	require.NoError(t, err)
	adopted, isNew, err := store.EnsureStaffProject(ctx, grantOtherProject, "Staff")
	require.NoError(t, err)
	require.False(t, isNew)
	require.Equal(t, grantOtherProject, adopted.ID)
	config, _, err = store.GetProjectConfig(ctx, grantOtherProject)
	require.NoError(t, err)
	require.JSONEq(t, `{"access":{"mode":"open"}}`, config)

	// A storage scope another project already maps onto is never adopted.
	_, err = f.staff.pool.Exec(ctx, `INSERT INTO projects (id, storage_scope_id, name, status, config_json, created_at_ms, updated_at_ms)
		VALUES ('squatter', 'taken', '', 'active', '{}'::jsonb, 1, 1)`)
	require.NoError(t, err)
	_, _, err = store.EnsureStaffProject(ctx, "taken", "Staff")
	require.ErrorIs(t, err, service.ErrAlreadyExists)
}
