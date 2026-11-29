package postgres

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// revokedNonHumanIdentityKeyExternalIDs are the external ids of repo's project
// recorded as revoked before they had a key, in order.
func revokedNonHumanIdentityKeyExternalIDs(ctx context.Context, t *testing.T, repo *pgRepository) []string {
	t.Helper()
	rows, err := repo.pool.Query(ctx, `SELECT external_id FROM non_human_identity_key_revoked_external_ids WHERE project_id=$1 ORDER BY external_id`, repo.projectID)
	require.NoError(t, err)
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var externalID string
		require.NoError(t, rows.Scan(&externalID))
		ids = append(ids, externalID)
	}
	require.NoError(t, rows.Err())
	return ids
}

// A key works only while the credential that registered it is active:
// revoking the credential stops its keys at their next challenge or
// exchange, and no other credential's.
func TestNonHumanIdentityKeyStopsWithItsProvisioner(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	second := "second-" + nonHumanIdentityKeyProvisioner(repo)
	seedNonHumanIdentityKeyProvisioner(ctx, t, repo, second)
	_, err := registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "external-a", 1))
	require.NoError(t, err)
	bySecond := nonHumanIdentityKey(repo, "external-b", 2)
	bySecond.ProvisionerCredentialID = second
	_, err = registerApproved(ctx, t, repo, bySecond)
	require.NoError(t, err)
	byNobody := nonHumanIdentityKey(repo, "external-c", 3)
	byNobody.ProvisionerCredentialID = "no-such-credential"
	_, err = registerApproved(ctx, t, repo, byNobody)
	require.NoError(t, err)
	challenge := func(id, keyID string) *service.NonHumanIdentityKeyChallenge {
		return &service.NonHumanIdentityKeyChallenge{ID: id, KeyID: keyID, Message: "m", CreatedAtMs: 2000, ExpiresAtMs: 62000}
	}
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, challenge("pending-a", "key-external-a")))
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, challenge("pending-b", "key-external-b")))
	require.ErrorIs(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, challenge("pending-c", "key-external-c")), service.ErrUnauthenticated, "a key no credential of the project registered")

	require.NoError(t, NewProjectStore(repo, true, nil).RevokeProjectCredential(ctx, repo.projectID, nonHumanIdentityKeyProvisioner(repo), 2500))

	consumed, _, err := repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "pending-a", "key-external-a", 3000)
	require.NoError(t, err)
	require.False(t, consumed, "a challenge made before the credential was revoked")
	require.ErrorIs(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, challenge("late-a", "key-external-a")), service.ErrUnauthenticated)
	key, err := repo.GetNonHumanIdentityKey(ctx, "key-external-a")
	require.NoError(t, err)
	require.Zero(t, key.RevokedAtMs, "the key is not rewritten: its provisioner decides")

	consumed, _, err = repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "pending-b", "key-external-b", 3000)
	require.NoError(t, err)
	require.True(t, consumed, "another credential's key keeps working")
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, challenge("late-b", "key-external-b")))
}

// An approval registers a key only for the non-human identity's owner it was
// made under.
func TestNonHumanIdentityKeyApprovalIsForTheOwnerItWasMadeUnder(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, nonHumanIdentityKeyApproval("approval-external-a")))
	transferred := nonHumanIdentityKey(repo, "external-a", 1)
	transferred.NonHumanIdentityOwnerUserID = "owner-2"
	_, err := repo.RegisterNonHumanIdentityKey(ctx, transferred)
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyApprovalRefused, "the non-human identity has another owner now")
	stored, err := repo.RegisterNonHumanIdentityKey(ctx, nonHumanIdentityKey(repo, "external-a", 1))
	require.NoError(t, err, "the refusal left the approval unused")
	require.Equal(t, storedNonHumanIdentityKey(repo, "external-a", 1), stored)

	unrecorded := nonHumanIdentityKeyApproval("approval-external-b")
	unrecorded.NonHumanIdentityOwnerUserID = ""
	require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, unrecorded))
	ownerless := nonHumanIdentityKey(repo, "external-b", 2)
	ownerless.NonHumanIdentityOwnerUserID = ""
	_, err = repo.RegisterNonHumanIdentityKey(ctx, ownerless)
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyApprovalRefused, "an approval that names no owner registers nothing")
}

// Revoking an external id that has no key ends it: a registration
// that arrives afterwards is refused, and leaves its approval unused.
func TestNonHumanIdentityKeyExternalIDRevokedBeforeItsKeyNeverGetsOne(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	revocation, err := repo.RevokeNonHumanIdentityKey(ctx, "external-early", service.NonHumanIdentityKeyRetired, 9000, 3000)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityKeyRevocation{Changed: true}, revocation, "no key stops, and the external id is recorded")
	revocation, err = repo.RevokeNonHumanIdentityKey(ctx, "external-early", service.NonHumanIdentityKeyCompromised, 4000, 4000)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityKeyRevocation{}, revocation, "a repeat records nothing")
	var revokedAt int64
	var reason string
	require.NoError(t, repo.pool.QueryRow(ctx, `SELECT revoked_at_ms,revocation_reason FROM non_human_identity_key_revoked_external_ids WHERE project_id=$1 AND external_id='external-early'`, repo.projectID).Scan(&revokedAt, &reason))
	require.Equal(t, int64(3000), revokedAt, "it ended when it was revoked, whatever the deadline")
	require.Equal(t, service.NonHumanIdentityKeyRetired, reason)

	_, err = registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "external-early", 1))
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyExternalIDRevoked)
	missing, err := repo.GetNonHumanIdentityKey(ctx, "key-external-early")
	require.NoError(t, err)
	require.Nil(t, missing)
	next := nonHumanIdentityKey(repo, "external-next", 1)
	next.ApprovalID = "approval-external-early"
	_, err = repo.RegisterNonHumanIdentityKey(ctx, next)
	require.NoError(t, err, "the refused registration left its approval and its key unused")

	other, ok := repo.WithProject("another-project").(*pgRepository)
	require.True(t, ok)
	require.Empty(t, revokedNonHumanIdentityKeyExternalIDs(ctx, t, other), "another project sees none of it")
}

// Registering and revoking one external id at the same moment end one of two
// ways: the key is stored and revoked, or the external id is recorded as
// revoked and has no key. A working key for a revoked external id never
// results.
func TestNonHumanIdentityKeyExternalIDRegistrationAndRevocationNeverInterleave(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	const rounds = 24
	for i := range rounds {
		externalID := fmt.Sprintf("external-race-%d", i)
		key := nonHumanIdentityKey(repo, externalID, byte(i))
		require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, nonHumanIdentityKeyApproval(key.ApprovalID)))
		var wg sync.WaitGroup
		var registerErr, revokeErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, registerErr = repo.RegisterNonHumanIdentityKey(ctx, key)
		}()
		go func() {
			defer wg.Done()
			_, revokeErr = repo.RevokeNonHumanIdentityKey(ctx, externalID, service.NonHumanIdentityKeyUnenrolled, 2000, 2000)
		}()
		wg.Wait()
		require.NoError(t, revokeErr)
		stored, err := repo.GetNonHumanIdentityKey(ctx, key.ID)
		require.NoError(t, err)
		if stored == nil {
			require.ErrorIs(t, registerErr, service.ErrNonHumanIdentityKeyExternalIDRevoked, externalID)
			continue
		}
		require.NoError(t, registerErr)
		require.Equal(t, int64(2000), stored.RevokedAtMs, "%s has a key the revocation missed", externalID)
	}
	recorded := revokedNonHumanIdentityKeyExternalIDs(ctx, t, repo)
	for _, externalID := range recorded {
		var keys int
		require.NoError(t, repo.pool.QueryRow(ctx, `SELECT count(*) FROM non_human_identity_keys WHERE project_id=$1 AND external_id=$2`, repo.projectID, externalID).Scan(&keys))
		require.Zero(t, keys, "%s is recorded as revoked without a key, and has one", externalID)
	}
}

func TestNonHumanIdentityKeysListByIdentity(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	for i, externalID := range []string{"external-a", "external-b", "external-c"} {
		_, err := registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, externalID, byte(i)))
		require.NoError(t, err)
	}
	elsewhere := nonHumanIdentityKeyApproval("approval-external-d")
	elsewhere.NonHumanIdentityID = "non-human-identity-2"
	require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, elsewhere))
	others := nonHumanIdentityKey(repo, "external-d", 9)
	others.NonHumanIdentityID = "non-human-identity-2"
	_, err := repo.RegisterNonHumanIdentityKey(ctx, others)
	require.NoError(t, err)
	_, err = repo.RevokeNonHumanIdentityKey(ctx, "external-b", service.NonHumanIdentityKeyUnenrolled, 3000, 3000)
	require.NoError(t, err)

	ids := func(keys []*service.NonHumanIdentityKey) []string {
		out := make([]string, 0, len(keys))
		for _, key := range keys {
			out = append(out, key.ID)
		}
		return out
	}
	page, err := repo.ListNonHumanIdentityKeys(ctx, "non-human-identity-1", "", 2)
	require.NoError(t, err)
	require.Equal(t, []string{"key-external-a", "key-external-b"}, ids(page))
	revoked := storedNonHumanIdentityKey(repo, "external-b", 1)
	revoked.RevokedAtMs, revoked.RevocationReason = 3000, service.NonHumanIdentityKeyUnenrolled
	require.Equal(t, revoked, page[1], "a revoked key is listed, with when and why")
	page, err = repo.ListNonHumanIdentityKeys(ctx, "non-human-identity-1", "key-external-b", 2)
	require.NoError(t, err)
	require.Equal(t, []string{"key-external-c"}, ids(page))
	page, err = repo.ListNonHumanIdentityKeys(ctx, "non-human-identity-1", "key-external-c", 2)
	require.NoError(t, err)
	require.Empty(t, page)
	page, err = repo.ListNonHumanIdentityKeys(ctx, "non-human-identity-2", "", service.MaxNonHumanIdentityKeyListLimit)
	require.NoError(t, err)
	require.Equal(t, []string{"key-external-d"}, ids(page))

	for name, list := range map[string]func() ([]*service.NonHumanIdentityKey, error){
		"no non-human identity": func() ([]*service.NonHumanIdentityKey, error) { return repo.ListNonHumanIdentityKeys(ctx, "", "", 10) },
		"no limit": func() ([]*service.NonHumanIdentityKey, error) {
			return repo.ListNonHumanIdentityKeys(ctx, "non-human-identity-1", "", 0)
		},
		"over the cap": func() ([]*service.NonHumanIdentityKey, error) {
			return repo.ListNonHumanIdentityKeys(ctx, "non-human-identity-1", "", service.MaxNonHumanIdentityKeyListLimit+1)
		},
	} {
		_, err := list()
		require.ErrorIs(t, err, service.ErrInvalidArgument, name)
	}
	other, ok := repo.WithProject("another-project").(*pgRepository)
	require.True(t, ok)
	hidden, err := other.ListNonHumanIdentityKeys(ctx, "non-human-identity-1", "", 10)
	require.NoError(t, err)
	require.Empty(t, hidden)
}
