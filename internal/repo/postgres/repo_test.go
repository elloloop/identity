package postgres

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// seedProject inserts the projects(id) row a project-scoped data-plane write
// needs to satisfy the project_id foreign key added in migration 0015. The
// storage scope is derived from the id so two distinct projects never
// collide on the projects.storage_scope_id unique index.
func seedProject(ctx context.Context, t *testing.T, repo *pgRepository, projectID string) {
	t.Helper()
	_, err := NewProjectStore(repo, true, nil).createProject(ctx, &Project{
		ID:             projectID,
		StorageScopeID: "scope-" + projectID,
		Name:           projectID,
	})
	require.NoError(t, err)
}

// seedAccount adds an account to the project repo is bound to.
func seedAccount(ctx context.Context, t *testing.T, repo *pgRepository, projectID, userID string) {
	t.Helper()
	_, err := repo.pool.Exec(ctx, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, $1, 1, 1)`, userID, projectID)
	require.NoError(t, err)
}

// truncateAll wipes every table the postgres repo owns. We do this
// directly via a fresh pool because the service.Repository interface
// has no truncate method (and shouldn't).
func truncateAll(ctx context.Context, dsn string) error {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()

	// Migrate up so the tables exist before truncate.
	if err := runMigrations(dsn); err != nil {
		return err
	}

	const stmt = `
		TRUNCATE TABLE
			non_human_identity_creation_receipts,
			admin_help_requests,
			login_challenges,
			recovery_codes,
			totp_secrets,
			passkey_challenges,
			passkeys,
			qr_login_sessions,
			oauth_one_time_codes,
			native_token_redemptions,
			attested_devices,
			assurance_challenges,
			user_invitations,
			audit_events,
			group_memberships,
			groups,
			oauth_identities,
			email_change_tokens,
			email_verification_tokens,
			password_reset_tokens,
			sessions,
			refresh_tokens,
			tenant_invitations,
			tenant_member_removals,
			tenant_memberships,
			login_policies,
			domains,
			tenants,
			project_auth_domains,
			project_credentials,
			platform_admin_grants,
			projects,
			users
		RESTART IDENTITY CASCADE`
	_, err = pool.Exec(ctx, stmt)
	return err
}

// TestPostgres_ConfigValidation exercises the env / default plumbing.
// It does not require a running Postgres.
func TestPostgres_ConfigValidation(t *testing.T) {
	cfg := Config{}
	cfg.applyDefaults()
	require.Equal(t, DefaultMaxConns, cfg.MaxConns)
	require.Equal(t, DefaultConnTimeout, cfg.ConnTimeout)

	require.Error(t, cfg.validate(), "empty DSN must fail validation")

	cfg.DSN = "postgres://x:y@localhost:5432/db"
	require.Error(t, cfg.validate(), "missing tenant must fail")

	cfg.ProjectID = "test"
	require.NoError(t, cfg.validate())
}
