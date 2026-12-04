package postgres

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// The migration that gives OAuth clients a consent revision.
const oauthClientConsentRevisionVersion = 92

// From 0092 every client's consent revision is its revision, so the upgrade
// revokes no grant; only a consent revision change revokes the client's
// grants, and a consent revision past the revision is refused. Down drops the
// column and a revision change revokes again.
func TestOAuthClientConsentRevisionMigrationRoundTrip(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	scratch := createScratchDatabase(ctx, t, dsn)
	migrateToVersion(t, scratch, oauthClientConsentRevisionVersion-1)
	conn, err := pgx.Connect(ctx, scratch)
	require.NoError(t, err)
	defer func() { _ = conn.Close(ctx) }()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := conn.Exec(ctx, query, args...)
		require.NoError(t, err, query)
	}
	exec(`INSERT INTO projects(id,storage_scope_id,created_at_ms,updated_at_ms) VALUES('acme','acme',1,1)`)
	exec(`SELECT set_config('app.current_project_id', 'acme', false)`)
	exec(`INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('acme','client','native_public','{}',3,1,1)`)
	grants := 0
	grant := func() string {
		t.Helper()
		grants++
		id := fmt.Sprintf("grant-%d", grants)
		exec(`INSERT INTO non_human_identity_authorizations(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('acme',$1,'client','{}',1,60000)`, id)
		return id
	}
	revoked := func(id string) bool {
		t.Helper()
		var at int64
		require.NoError(t, conn.QueryRow(ctx, `SELECT revoked_at_ms FROM non_human_identity_authorizations WHERE project_id='acme' AND id=$1`, id).Scan(&at))
		return at != 0
	}
	before := grant()

	migrateToVersion(t, scratch, oauthClientConsentRevisionVersion)
	var consent int64
	require.NoError(t, conn.QueryRow(ctx, `SELECT consent_revision FROM oauth_clients WHERE project_id='acme' AND id='client'`).Scan(&consent))
	require.EqualValues(t, 3, consent, "the revision the client's grants were approved under")
	require.False(t, revoked(before), "the upgrade revokes no grant")

	exec(`UPDATE oauth_clients SET revision=revision+1 WHERE id='client'`)
	require.False(t, revoked(before), "a revision change alone keeps the grants")
	exec(`UPDATE oauth_clients SET revision=revision+1, consent_revision=consent_revision+1 WHERE id='client'`)
	require.True(t, revoked(before), "a consent revision change revokes them")
	_, err = conn.Exec(ctx, `UPDATE oauth_clients SET consent_revision=revision+1 WHERE id='client'`)
	require.Error(t, err, "a consent revision past the revision")
	_, err = conn.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('acme','unset','native_public','{}',1,1,1)`)
	require.Error(t, err, "every new client sets its consent revision")

	migrateToVersion(t, scratch, oauthClientConsentRevisionVersion-1)
	require.False(t, hasColumn(ctx, t, conn, "oauth_clients", "consent_revision"))
	after := grant()
	exec(`UPDATE oauth_clients SET revision=revision+1 WHERE id='client'`)
	require.True(t, revoked(after), "rolled back, a revision change revokes again")
}
