package postgres

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// A stored grant is read only while its record names the human, identity and
// human session of the columns its revocation triggers find it by. One whose
// record and columns disagree, however it came to be stored, is refused
// wherever it is read, so it can never escape the revocation of the one it
// names.
func TestNonHumanIdentityAuthorization_RefusesARecordItsKeysDoNotMatch(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	project := fmt.Sprintf("grant-keys-%d", time.Now().UnixNano())
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 2, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: project})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	seedProject(ctx, t, repo, project)
	_, err = repo.pool.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,consent_revision,created_at_ms,updated_at_ms) VALUES($1,'client','native_public','{}',1,1,1,1)`, project)
	require.NoError(t, err)

	for column, other := range map[string]string{
		"owner_id":              "another-human",
		"non_human_identity_id": "another-identity",
		"human_sid":             "another-session",
	} {
		t.Run(column, func(t *testing.T) {
			id := "grant-" + column
			_, err := repo.pool.Exec(ctx, `INSERT INTO non_human_identity_authorizations(project_id,id,client_id,owner_id,non_human_identity_id,human_sid,code_hash,data_json,revision,expires_at_ms)
				VALUES($1,$2,'client','human-1','identity-1','session-1',$3,$4::jsonb,1,60000)`,
				project, id, "code-"+column, `{"ID":"`+id+`","OwnerID":"human-1","NonHumanIdentityID":"identity-1","HumanSID":"session-1"}`)
			require.NoError(t, err)
			stored, err := repo.GetNonHumanIdentityAuthorization(ctx, id)
			require.NoError(t, err)
			require.Equal(t, "identity-1", stored.NonHumanIdentityID, "a record that matches its keys is read")

			_, err = repo.pool.Exec(ctx, `UPDATE non_human_identity_authorizations SET `+column+`=$3 WHERE project_id=$1 AND id=$2`, project, id, other)
			require.NoError(t, err)
			_, err = repo.GetNonHumanIdentityAuthorization(ctx, id)
			require.ErrorIs(t, err, service.ErrPermissionDenied)
			_, err = repo.FindNonHumanIdentityAuthorizationByCode(ctx, "code-"+column)
			require.ErrorIs(t, err, service.ErrPermissionDenied, "by its code too")
		})
	}
}
