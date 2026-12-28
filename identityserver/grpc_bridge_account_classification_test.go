package identityserver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

func TestAccountClassificationNativeLiveStanding(t *testing.T) {
	client, deps, pair := nativeChildFixture(t)
	req := &identitypb.ClassifyAccountsRequest{UserIds: []string{pair.GuardianUserId, pair.ChildUserId}}
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-project-key", "pk_native", "x-account-classifier-key", "ak_native.fixture-secret"))
	result, err := client.ClassifyAccounts(ctx, req)
	require.NoError(t, err)
	require.Equal(t, identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_ADULT, result.Accounts[0].Classification)
	require.Equal(t, identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_MINOR, result.Accounts[1].Classification)
	db, kept := databaseOf(t, deps.Repo, nativeChildProject)
	_, err = db.Exec(kept, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`,
		nativeChildProject, pair.ChildUserId, identity.StatusPendingDeletion)
	require.NoError(t, err)
	result, err = client.ClassifyAccounts(ctx, req)
	require.NoError(t, err)
	require.Equal(t, identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_DENIED, result.Accounts[1].Classification)
	// Without a project's key a call is of the server's own project, which is the one of the classifier's key here.
	result, err = client.ClassifyAccounts(metadata.NewOutgoingContext(context.Background(),
		metadata.Pairs("x-account-classifier-key", "ak_native.fixture-secret")), req)
	require.NoError(t, err)
	require.Equal(t, identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_ADULT, result.Accounts[0].Classification)
	for key, want := range map[string]codes.Code{
		"pk_invalid": codes.Unauthenticated, "pk_other": codes.Unauthenticated,
		"pk_empty": codes.NotFound, // The resolver answers a project without an id, which is none.
	} {
		bad := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-project-key", key, "x-account-classifier-key", "ak_native.fixture-secret"))
		_, err = client.ClassifyAccounts(bad, req)
		require.Equal(t, want, status.Code(err), key)
	}
	bad := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-project-key", "pk_error", "x-account-classifier-key", "ak_native.fixture-secret"))
	_, err = client.ClassifyAccounts(bad, req)
	require.Equal(t, codes.Unavailable, status.Code(err))
}
