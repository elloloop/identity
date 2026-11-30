package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// TestGovernanceRevocationMigrationRoundTrip asserts 0046 down restores 0041's
// project-wide triggers and indexes, and up puts the scoped ones back.
func TestGovernanceRevocationMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	source, err := iofs.New(migrationFS, "migrations")
	require.NoError(t, err)
	defer func() { _ = source.Close() }()
	previous, err := source.Prev(46)
	require.NoError(t, err)
	raw, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = raw.Close(ctx) }()

	triggerFunction := func(table, trigger string) string {
		t.Helper()
		var fn string
		err := raw.QueryRow(ctx, `SELECT p.proname FROM pg_trigger tr JOIN pg_proc p ON p.oid=tr.tgfoid
			WHERE tr.tgname=$1 AND tr.tgrelid=to_regclass($2)`, trigger, table).Scan(&fn)
		if errors.Is(err, pgx.ErrNoRows) {
			return ""
		}
		require.NoError(t, err)
		return fn
	}
	exists := func(relation string) bool {
		t.Helper()
		var ok bool
		require.NoError(t, raw.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, relation).Scan(&ok))
		return ok
	}
	for _, version := range []uint{46, previous, 46} {
		migrateToVersion(t, scratch, version)
		scoped := version == 46
		require.Equal(t, scoped, exists("domain_attempts"))
		require.Equal(t, scoped, exists("domains_project_email_domain_idx"))
		require.Equal(t, !scoped, exists("domains_project_tenant_idx"))
		require.Equal(t, !scoped, exists("tenant_invitations_project_tenant_idx"))
		require.Equal(t, scoped, exists("tenant_invitations_project_inviter_created_idx"))
		if scoped {
			require.Equal(t, "revoke_agent_oauth_tenant_governance", triggerFunction("tenants", "agent_oauth_tenant_policy"))
			require.Equal(t, "revoke_agent_oauth_domain_governance", triggerFunction("domains", "agent_oauth_domain_policy"))
			require.Equal(t, "revoke_agent_oauth_domain_governance", triggerFunction("domains", "agent_oauth_domain_delete"))
			require.Equal(t, "revoke_agent_oauth_domain_governance", triggerFunction("domains", "agent_oauth_verified_domain"))
		} else {
			require.Equal(t, "revoke_agent_oauth_governance_policy", triggerFunction("tenants", "agent_oauth_tenant_policy"))
			require.Equal(t, "revoke_agent_oauth_governance_policy", triggerFunction("domains", "agent_oauth_domain_policy"))
			require.Empty(t, triggerFunction("domains", "agent_oauth_domain_delete"))
			require.Equal(t, "revoke_agent_oauth_governance_policy", triggerFunction("domains", "agent_oauth_verified_domain"))
		}
	}
}
