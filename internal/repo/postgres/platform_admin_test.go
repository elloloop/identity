package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

const (
	grantStaffProject = "staff"
	grantOtherProject = "acme"
)

// platformAdminFixture is a platform-admin store beside a staff project and
// another project, each with a repository to make accounts in.
type platformAdminFixture struct {
	store        *PlatformAdminStore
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
	f := &platformAdminFixture{staff: open(grantStaffProject), other: open(grantOtherProject)}
	f.store = NewPlatformAdminStore(f.staff)
	return f
}

func (f *platformAdminFixture) account(ctx context.Context, t *testing.T, repo *pgRepository, email string) string {
	t.Helper()
	now := time.Now()
	id, err := repo.CreateUser(ctx, &service.User{Email: email, Status: service.StatusActive, CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	return id
}

func grant(projectID, userID string) service.PlatformAdminGrant {
	return service.PlatformAdminGrant{ProjectID: projectID, UserID: userID, CreatedAtMs: time.Now().UnixMilli()}
}

func platformAdminDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset: skipping the platform-admin store tests")
	}
	return dsn
}

// TestPlatformAdminStore_Smoke runs the store's contract against the Postgres
// GATEWAY_TEST_POSTGRES_DSN names; TestPlatformAdminStore_Container runs the
// same body in a throwaway container.
func TestPlatformAdminStore_Smoke(t *testing.T) {
	runPlatformAdminSmoke(t, platformAdminDSN(t))
}

func runPlatformAdminSmoke(t *testing.T, dsn string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	f := newPlatformAdminFixture(ctx, t, dsn)
	ops := f.account(ctx, t, f.staff, "ops@acme.test")
	colleague := f.account(ctx, t, f.staff, "colleague@acme.test")
	outsider := f.account(ctx, t, f.other, "outsider@acme.test")

	// Only an account of the staff project can be granted.
	_, err := f.store.GrantPlatformAdmin(ctx, grant(grantStaffProject, outsider), false)
	require.ErrorIs(t, err, service.ErrNotFound, "an account of another project is not the staff project's")
	_, err = f.store.GrantPlatformAdmin(ctx, grant(grantStaffProject, "no-such-account"), false)
	require.ErrorIs(t, err, service.ErrNotFound)

	// The first grant; a second first-only grant is refused.
	created, err := f.store.GrantPlatformAdmin(ctx, grant(grantStaffProject, ops), true)
	require.NoError(t, err)
	require.True(t, created)
	_, err = f.store.GrantPlatformAdmin(ctx, grant(grantStaffProject, colleague), true)
	require.ErrorIs(t, err, service.ErrPlatformAdminExists)

	// An ordinary grant, and its idempotent repeat.
	g := grant(grantStaffProject, colleague)
	g.GrantedBy = ops
	created, err = f.store.GrantPlatformAdmin(ctx, g, false)
	require.NoError(t, err)
	require.True(t, created)
	created, err = f.store.GrantPlatformAdmin(ctx, g, false)
	require.NoError(t, err)
	require.False(t, created, "a repeated grant changes nothing")

	held, err := f.store.IsPlatformAdmin(ctx, grantStaffProject, colleague)
	require.NoError(t, err)
	require.True(t, held)
	held, err = f.store.IsPlatformAdmin(ctx, grantOtherProject, colleague)
	require.NoError(t, err)
	require.False(t, held, "a grant counts only in the project it was made in")

	list, err := f.store.ListPlatformAdmins(ctx, grantStaffProject)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, ops, list[0].UserID, "oldest first")
	require.Equal(t, ops, list[1].GrantedBy)

	// Revoking: the last grant needs allowLast.
	revoked, err := f.store.RevokePlatformAdmin(ctx, grantStaffProject, colleague, false)
	require.NoError(t, err)
	require.True(t, revoked)
	revoked, err = f.store.RevokePlatformAdmin(ctx, grantStaffProject, colleague, false)
	require.NoError(t, err)
	require.False(t, revoked, "revoking a grant nobody holds changes nothing")
	_, err = f.store.RevokePlatformAdmin(ctx, grantStaffProject, ops, false)
	require.ErrorIs(t, err, service.ErrLastPlatformAdmin)
	revoked, err = f.store.RevokePlatformAdmin(ctx, grantStaffProject, ops, true)
	require.NoError(t, err)
	require.True(t, revoked)

	// Deleting an account deletes its grant.
	_, err = f.store.GrantPlatformAdmin(ctx, grant(grantStaffProject, ops), true)
	require.NoError(t, err)
	_, err = f.staff.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, ops)
	require.NoError(t, err)
	held, err = f.store.IsPlatformAdmin(ctx, grantStaffProject, ops)
	require.NoError(t, err)
	require.False(t, held)

	// Concurrent first grants make exactly one.
	const racers = 16
	ids := make([]string, racers)
	for i := range ids {
		ids[i] = f.account(ctx, t, f.staff, fmt.Sprintf("race-%d@acme.test", i))
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, gErr := f.store.GrantPlatformAdmin(ctx, grant(grantStaffProject, ids[i]), true)
			if gErr != nil && !errors.Is(gErr, service.ErrPlatformAdminExists) {
				t.Errorf("grant %d: %v", i, gErr)
				return
			}
			if ok {
				mu.Lock()
				won++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	require.Equal(t, 1, won, "exactly one concurrent first grant succeeds")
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
