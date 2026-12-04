package sqlite

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// The migration that gives OAuth clients a consent revision.
const oauthClientConsentRevisionVersion = 46

// TestOAuthClientConsentRevisionMigrationRoundTrip: 0046 gives every client
// its revision as its consent revision, so the upgrade revokes no grant; from
// then on only a consent revision change revokes the client's grants, and a
// consent revision past the revision is refused. Rolled back, a revision
// change revokes again.
func TestOAuthClientConsentRevisionMigrationRoundTrip(t *testing.T) {
	repo := newTestRepo(t, "acme")
	ctx := context.Background()
	exec := func(query string) {
		t.Helper()
		_, err := repo.db.Exec(ctx, query)
		require.NoError(t, err, query)
	}
	grants := 0
	grant := func() string {
		t.Helper()
		grants++
		id := fmt.Sprintf("grant-%d", grants)
		_, err := repo.db.Exec(ctx, `INSERT INTO `+latestTable+`(project_id,id,client_id,data_json,revision,expires_at_ms) VALUES('acme',$1,'client','{}',1,60000)`, id)
		require.NoError(t, err)
		return id
	}
	revoked := func(id string) bool {
		t.Helper()
		var at int64
		require.NoError(t, repo.db.QueryRow(ctx, `SELECT revoked_at_ms FROM `+latestTable+` WHERE project_id='acme' AND id=$1`, id).Scan(&at))
		return at != 0
	}

	migrateTo(t, repo.db.db, oauthClientConsentRevisionVersion-1)
	exec(`INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('acme','client','native_public','{}',3,1,1)`)
	before := grant()

	migrateTo(t, repo.db.db, oauthClientConsentRevisionVersion)
	var consent int64
	require.NoError(t, repo.db.QueryRow(ctx, `SELECT consent_revision FROM oauth_clients WHERE project_id='acme' AND id='client'`).Scan(&consent))
	require.EqualValues(t, 3, consent, "the revision the client's grants were approved under")
	require.False(t, revoked(before), "the upgrade revokes no grant")

	exec(`UPDATE oauth_clients SET revision=revision+1 WHERE id='client'`)
	require.False(t, revoked(before), "a revision change alone keeps the grants")
	exec(`UPDATE oauth_clients SET revision=revision+1, consent_revision=consent_revision+1 WHERE id='client'`)
	require.True(t, revoked(before), "a consent revision change revokes them")
	_, err := repo.db.Exec(ctx, `UPDATE oauth_clients SET consent_revision=revision+1 WHERE id='client'`)
	require.Error(t, err, "a consent revision past the revision")
	_, err = repo.db.Exec(ctx, `UPDATE oauth_clients SET consent_revision=0 WHERE id='client'`)
	require.Error(t, err, "a consent revision that is not positive")

	migrateTo(t, repo.db.db, oauthClientConsentRevisionVersion-1)
	var columns int
	require.NoError(t, repo.db.QueryRow(ctx, `SELECT count(*) FROM pragma_table_info('oauth_clients') WHERE name='consent_revision'`).Scan(&columns))
	require.Zero(t, columns)
	after := grant()
	exec(`UPDATE oauth_clients SET revision=revision+1 WHERE id='client'`)
	require.True(t, revoked(after), "rolled back, a revision change revokes again")
	migrateTo(t, repo.db.db, oauthClientConsentRevisionVersion)
}
