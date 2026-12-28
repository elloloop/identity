package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// Each test here asserts the behaviour the upgrade should have, so it fails
// while the defect it describes is present.

// The schema a v5 database is at, and the one v6.0.0 migrates it to.
const (
	redTeamV5Schema = 78
	redTeamV6Schema = 83
)

// redTeamV5 opens a database at the v5 schema, owned by a role under forced
// row-level security, with one project.
func redTeamV5(t *testing.T) (context.Context, string, machineRemovalDB) {
	t.Helper()
	adminDSN := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if adminDSN == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	dsn := ownedScratchDatabase(ctx, t, adminDSN)
	migrateToVersion(t, dsn, redTeamV5Schema)
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(ctx)) })
	d := machineRemovalDB{ctx: ctx, t: t, conn: conn}
	d.exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('acme','acme',1,1)`)
	d.scope("acme")
	return ctx, dsn, d
}

// redTeamV5Human inserts a v5 person.
func redTeamV5Human(d machineRemovalDB, id string, createdAtMs int64) {
	d.t.Helper()
	d.exec(`INSERT INTO users(id,project_id,email,password_hash,email_verified,created_at_ms,updated_at_ms)
		VALUES($1,'acme',$2,'hash',TRUE,$3,$3)`, id, id+"@example.test", createdAtMs)
}

// redTeamV5Agent inserts a v5 agent that owner owns.
func redTeamV5Agent(d machineRemovalDB, id, owner string, createdAtMs int64) {
	d.t.Helper()
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms)
		VALUES($1,'acme',$2,'agent',$3,$4,$4)`, id, id+"@example.test", owner, createdAtMs)
}

// redTeamV6Repo opens the v6 store over dsn as an operator starts it: the
// schema migrated to the latest first, as `identity migrate` does, because New
// refuses to serve from an older one when auto-migrate is off.
func redTeamV6Repo(ctx context.Context, t *testing.T, dsn string) *pgRepository {
	t.Helper()
	migrateToVersion(t, dsn, uint(latestEmbeddedVersion(t)))
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ProjectID: "acme"})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	return repo
}

// TestRedTeamRenameRefusesAnOwnerlessAgent: the rename must never turn a v5
// agent into a human. A row v5's checks do not hold for is to stop the
// upgrade, as 0083's header says a hand-edited table does.
//
// It fails today. 0082 marks a row non-human only where
// owner_user_id <> ” AND kind = 'agent', and every other row takes the new
// column's default, 'human'. It trusts users_agent_owner_check for that, a
// check 0038 added NOT VALID and no migration ever validated, so the
// database never proved it of the rows it holds. An agent with no owner
// (written here while the check was off, as a repair by hand or a restore
// would) is relabelled a human, and 0083 validates the result without
// complaint. The account is then outside every non-human identity control
// and is a human's to every human path.
func TestRedTeamRenameRefusesAnOwnerlessAgent(t *testing.T) {
	ctx, dsn, d := redTeamV5(t)
	redTeamV5Human(d, "owner", 1)
	redTeamV5Agent(d, "owned-agent", "owner", 1)
	d.exec(`ALTER TABLE users DROP CONSTRAINT users_agent_owner_check`)
	d.exec(`INSERT INTO users(id,project_id,email,kind,owner_user_id,created_at_ms,updated_at_ms)
		VALUES('ownerless-agent','acme','ownerless-agent@example.test','agent','',1,1)`)
	// Exactly as 0038 leaves it, so the schema is v5's again.
	d.exec(`ALTER TABLE users ADD CONSTRAINT users_agent_owner_check CHECK ((kind = 'agent') = (owner_user_id <> '')) NOT VALID`)

	err := withMigrator(t, dsn, func(m *migrate.Migrate) error { return m.Migrate(redTeamV6Schema) })
	if err != nil {
		return // refused: the operator repairs the row before upgrading
	}
	var kind string
	require.NoError(t, redTeamV6Repo(ctx, t, dsn).pool.QueryRow(ctx,
		`SELECT kind FROM users WHERE project_id = 'acme' AND id = 'ownerless-agent'`).Scan(&kind))
	require.NotEqual(t, identity.UserKindHuman, kind, "the upgrade applied and a v5 agent is a human after it")
}
