package postgres

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// TestPostgres_NonHumanIdentitySweepReadsTheNonHumanIndexUnderRLS: the sweep
// finds a project's non-human identities through
// users_project_non_human_idx, which holds only them, and not by reading every
// account of the project, the humans and the anonymous ones among them. The
// plan is read as a role that does not bypass row-level security, as the
// service runs.
func TestPostgres_NonHumanIdentitySweepReadsTheNonHumanIndexUnderRLS(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, runMigrations(dsn))
	projectID := fmt.Sprintf("non-human-sweep-plan-%d", time.Now().UnixNano())
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ConnTimeout: 5 * time.Second, ProjectID: projectID})
	require.NoError(t, err)
	defer repo.Close()
	seedProject(ctx, t, repo, projectID)
	app, err := pgx.Connect(ctx, provisionRLSAppRole(ctx, t, dsn))
	require.NoError(t, err)
	defer func() { _ = app.Close(ctx) }()
	var super, bypass bool
	require.NoError(t, app.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&super, &bypass))
	require.False(t, super || bypass)
	_, err = app.Exec(ctx, `SELECT set_config($1, $2, false)`, rlsGUC, projectID)
	require.NoError(t, err)
	// Few identities among many humans, as a project is.
	const humans, identities = 6000, 60
	_, err = app.Exec(ctx, `INSERT INTO users (id, project_id, email, kind, owner_user_id, created_at_ms, updated_at_ms)
		SELECT $1 || '-' || g, $1, CASE WHEN g <= $2 THEN 'human' || g || '@example.test' ELSE '' END,
		CASE WHEN g > $2 THEN 'non_human' ELSE 'human' END,
		CASE WHEN g > $2 THEN $1 || '-1' ELSE '' END, g, g FROM generate_series(1, $2::int + $3::int) AS g`, projectID, humans, identities)
	require.NoError(t, err)
	owner, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = owner.Close(ctx) }()
	_, err = owner.Exec(ctx, `VACUUM ANALYZE users`)
	require.NoError(t, err)

	policy := service.NonHumanIdentitySweepPolicy{Dormant: 90 * 24 * time.Hour, OrphanGrace: 7 * 24 * time.Hour}
	s := sweepSuspension(policy, service.MaxNonHumanIdentitySweepLimit)
	args := append([]any{projectID}, s.args...)
	rows, err := app.Query(ctx, `EXPLAIN (COSTS OFF) `+suspensionSQL(s), args...)
	require.NoError(t, err)
	plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	text := strings.Join(plan, "\n")
	require.Contains(t, text, "users_project_non_human_idx", "plan:\n%s", text)
}
