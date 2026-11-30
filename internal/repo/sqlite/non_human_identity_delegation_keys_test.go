package sqlite

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// A stored grant is read only while its record names the human, identity and
// human session of the columns it is stored and revoked by. One whose record
// and columns disagree, however it came to be stored, is refused wherever it
// is read, so it can never escape the revocation of the one it names.
func TestNonHumanIdentityAuthorization_RefusesARecordItsKeysDoNotMatch(t *testing.T) {
	ctx := context.Background()
	repo := newTestRepo(t, "grants")
	_, err := repo.db.Exec(ctx, `INSERT INTO oauth_clients(project_id,id,kind,registration_json,revision,created_at_ms,updated_at_ms) VALUES('grants','client','native_public','{}',1,1,1)`)
	require.NoError(t, err)
	for column, other := range map[string]string{
		"owner_id":              "another-human",
		"non_human_identity_id": "another-identity",
		"human_sid":             "another-session",
	} {
		t.Run(column, func(t *testing.T) {
			id := "grant-" + column
			_, err := repo.db.Exec(ctx, `INSERT INTO non_human_identity_authorizations(project_id,id,client_id,owner_id,non_human_identity_id,human_sid,code_hash,data_json,revision,expires_at_ms)
				VALUES('grants',$1,'client','human-1','identity-1','session-1',$2,$3,1,60000)`,
				id, "code-"+column, `{"ID":"`+id+`","OwnerID":"human-1","NonHumanIdentityID":"identity-1","HumanSID":"session-1"}`)
			require.NoError(t, err)
			stored, err := repo.GetNonHumanIdentityAuthorization(ctx, id)
			require.NoError(t, err)
			require.Equal(t, "identity-1", stored.NonHumanIdentityID, "a record that matches its keys is read")

			_, err = repo.db.Exec(ctx, `UPDATE non_human_identity_authorizations SET `+column+`=$2 WHERE project_id='grants' AND id=$1`, id, other)
			require.NoError(t, err)
			_, err = repo.GetNonHumanIdentityAuthorization(ctx, id)
			require.ErrorIs(t, err, service.ErrPermissionDenied)
			_, err = repo.FindNonHumanIdentityAuthorizationByCode(ctx, "code-"+column)
			require.ErrorIs(t, err, service.ErrPermissionDenied, "by its code too")
		})
	}
}

// The check itself, as every driver applies it.
func TestNonHumanIdentityAuthorization_MatchesStoredKeys(t *testing.T) {
	grant := &service.NonHumanIdentityAuthorization{ID: "g", OwnerID: "h", NonHumanIdentityID: "n", HumanSID: "s"}
	require.NoError(t, grant.MatchesStoredKeys("h", "n", "s"))
	require.NoError(t, (&service.NonHumanIdentityAuthorization{ID: "pending"}).MatchesStoredKeys("", "", ""), "a pending request names nobody yet")
	for _, keys := range [][3]string{{"x", "n", "s"}, {"h", "x", "s"}, {"h", "n", "x"}, {"", "", ""}} {
		require.ErrorIs(t, grant.MatchesStoredKeys(keys[0], keys[1], keys[2]), service.ErrPermissionDenied, "%v", keys)
	}
}
