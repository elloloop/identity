package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// roleProvenanceVersion is the migration that adds tenant_memberships'
// role_granted_by.
const roleProvenanceVersion = 84

// TestRoleProvenanceMigration: 0084, run by a role under forced row-level
// security, gives every membership that exists no grantor (”), and the
// column takes a value from then on; rolled back, the column is gone and the
// membership with it untouched; it applies a second time, again with no
// grantor for what exists, whatever was written while it was there.
func TestRoleProvenanceMigration(t *testing.T) {
	adminDSN := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if adminDSN == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dsn := ownedScratchDatabase(ctx, t, adminDSN)
	migrateToVersion(t, dsn, roleProvenanceVersion-1)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	d := machineRemovalDB{ctx: ctx, t: t, conn: conn}

	d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('acme','acme',1,1)`)
	d.scope("acme")
	d.exec(`INSERT INTO users(id,project_id,email,created_at_ms,updated_at_ms) VALUES('ann','acme','ann@example.test',1,1),('bob','acme','bob@example.test',1,1)`)
	d.exec(`INSERT INTO tenants(id,project_id,status,created_at_ms,updated_at_ms) VALUES('tenant','acme','claimed',1,1)`)
	d.exec(`INSERT INTO tenant_memberships(id,project_id,tenant_id,user_id,source,role,status,created_at_ms,updated_at_ms)
		VALUES('ann-membership','acme','tenant','ann','added','owner','active',1,1)`)

	grantors := func() map[string]string {
		t.Helper()
		rows, err := conn.Query(ctx, `SELECT user_id, role_granted_by FROM tenant_memberships WHERE project_id = 'acme'`)
		require.NoError(t, err)
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var user, by string
			require.NoError(t, rows.Scan(&user, &by))
			out[user] = by
		}
		require.NoError(t, rows.Err())
		return out
	}
	columnExists := func() bool {
		t.Helper()
		return hasColumn(ctx, t, conn, "tenant_memberships", "role_granted_by")
	}

	require.False(t, columnExists())
	migrateToVersion(t, dsn, roleProvenanceVersion)
	require.True(t, columnExists())
	require.Equal(t, map[string]string{"ann": ""}, grantors(), "what exists has no grantor")

	d.exec(`INSERT INTO tenant_memberships(id,project_id,tenant_id,user_id,source,role,role_granted_by,status,created_at_ms,updated_at_ms)
		VALUES('bob-membership','acme','tenant','bob','added','admin','ann','active',1,1)`)
	require.Equal(t, map[string]string{"ann": "", "bob": "ann"}, grantors())

	migrateToVersion(t, dsn, roleProvenanceVersion-1)
	require.False(t, columnExists(), "rolled back, the column is gone")
	var roles int
	require.NoError(t, conn.QueryRow(ctx, `SELECT count(*) FROM tenant_memberships WHERE project_id = 'acme'`).Scan(&roles))
	require.Equal(t, 2, roles, "and the memberships are as they were")

	migrateToVersion(t, dsn, roleProvenanceVersion)
	require.Equal(t, map[string]string{"ann": "", "bob": ""}, grantors(), "migrated again, what exists has no grantor")
}
