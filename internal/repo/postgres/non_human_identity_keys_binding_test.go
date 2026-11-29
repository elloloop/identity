package postgres

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// revokedNonHumanIdentityKeyEnrollments are the enrollments of repo's project
// recorded as revoked before they had a key, in order.
func revokedNonHumanIdentityKeyEnrollments(ctx context.Context, t *testing.T, repo *pgRepository) []string {
	t.Helper()
	rows, err := repo.pool.Query(ctx, `SELECT enrollment_id FROM non_human_identity_key_revoked_enrollments WHERE project_id=$1 ORDER BY enrollment_id`, repo.projectID)
	require.NoError(t, err)
	defer rows.Close()
	var claims []string
	for rows.Next() {
		var enrollment string
		require.NoError(t, rows.Scan(&enrollment))
		claims = append(claims, enrollment)
	}
	require.NoError(t, rows.Err())
	return claims
}

// A key works only while the credential that registered it is active:
// revoking the credential stops its keys at their next challenge or
// exchange, and no other credential's.
func TestNonHumanIdentityKeyStopsWithItsRegistrar(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	second := "second-" + nonHumanIdentityKeyRegistrar(repo)
	seedNonHumanIdentityKeyRegistrar(ctx, t, repo, second)
	_, err := registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "enrollment-a", 1))
	require.NoError(t, err)
	bySecond := nonHumanIdentityKey(repo, "enrollment-b", 2)
	bySecond.RegistrarCredentialID = second
	_, err = registerApproved(ctx, t, repo, bySecond)
	require.NoError(t, err)
	byNobody := nonHumanIdentityKey(repo, "enrollment-c", 3)
	byNobody.RegistrarCredentialID = "no-such-credential"
	_, err = registerApproved(ctx, t, repo, byNobody)
	require.NoError(t, err)
	challenge := func(id, keyID string) *service.NonHumanIdentityKeyChallenge {
		return &service.NonHumanIdentityKeyChallenge{ID: id, KeyID: keyID, Message: "m", CreatedAtMs: 2000, ExpiresAtMs: 62000}
	}
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, challenge("pending-a", "key-enrollment-a")))
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, challenge("pending-b", "key-enrollment-b")))
	require.ErrorIs(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, challenge("pending-c", "key-enrollment-c")), service.ErrUnauthenticated, "a key no credential of the project registered")

	require.NoError(t, NewProjectStore(repo, true, nil).RevokeProjectCredential(ctx, repo.projectID, nonHumanIdentityKeyRegistrar(repo), 2500))

	consumed, _, err := repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "pending-a", "key-enrollment-a", 3000)
	require.NoError(t, err)
	require.False(t, consumed, "a challenge made before the credential was revoked")
	require.ErrorIs(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, challenge("late-a", "key-enrollment-a")), service.ErrUnauthenticated)
	key, err := repo.GetNonHumanIdentityKey(ctx, "key-enrollment-a")
	require.NoError(t, err)
	require.Zero(t, key.RevokedAtMs, "the key is not rewritten: its registrar decides")

	consumed, _, err = repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "pending-b", "key-enrollment-b", 3000)
	require.NoError(t, err)
	require.True(t, consumed, "another credential's key keeps working")
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, challenge("late-b", "key-enrollment-b")))
}

// An approval registers a key only for the agent's owner it was made under.
func TestNonHumanIdentityKeyApprovalIsForTheOwnerItWasMadeUnder(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, nonHumanIdentityKeyApproval("approval-enrollment-a")))
	transferred := nonHumanIdentityKey(repo, "enrollment-a", 1)
	transferred.AgentOwnerUserID = "owner-2"
	_, err := repo.RegisterNonHumanIdentityKey(ctx, transferred)
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyApprovalRefused, "the agent has another owner now")
	stored, err := repo.RegisterNonHumanIdentityKey(ctx, nonHumanIdentityKey(repo, "enrollment-a", 1))
	require.NoError(t, err, "the refusal left the approval unused")
	require.Equal(t, storedNonHumanIdentityKey(repo, "enrollment-a", 1), stored)

	unrecorded := nonHumanIdentityKeyApproval("approval-enrollment-b")
	unrecorded.AgentOwnerUserID = ""
	require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, unrecorded))
	ownerless := nonHumanIdentityKey(repo, "enrollment-b", 2)
	ownerless.AgentOwnerUserID = ""
	_, err = repo.RegisterNonHumanIdentityKey(ctx, ownerless)
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyApprovalRefused, "an approval that names no owner registers nothing")
}

// Revoking an enrollment that has no key ends the enrollment: a registration
// that arrives afterwards is refused, and leaves its approval unused.
func TestNonHumanIdentityKeyEnrollmentRevokedBeforeItsKeyNeverGetsOne(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	revocation, err := repo.RevokeNonHumanIdentityKey(ctx, "enrollment-early", service.NonHumanIdentityKeyDeviceRetired, 9000, 3000)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityKeyRevocation{Changed: true}, revocation, "no key stops, and the enrollment is recorded")
	revocation, err = repo.RevokeNonHumanIdentityKey(ctx, "enrollment-early", service.NonHumanIdentityKeyCompromised, 4000, 4000)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityKeyRevocation{}, revocation, "a repeat records nothing")
	var revokedAt int64
	var reason string
	require.NoError(t, repo.pool.QueryRow(ctx, `SELECT revoked_at_ms,revocation_reason FROM non_human_identity_key_revoked_enrollments WHERE project_id=$1 AND enrollment_id='enrollment-early'`, repo.projectID).Scan(&revokedAt, &reason))
	require.Equal(t, int64(3000), revokedAt, "it ended when it was revoked, whatever the deadline")
	require.Equal(t, service.NonHumanIdentityKeyDeviceRetired, reason)

	_, err = registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "enrollment-early", 1))
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyEnrollmentRevoked)
	missing, err := repo.GetNonHumanIdentityKey(ctx, "key-enrollment-early")
	require.NoError(t, err)
	require.Nil(t, missing)
	next := nonHumanIdentityKey(repo, "enrollment-next", 1)
	next.ApprovalID = "approval-enrollment-early"
	_, err = repo.RegisterNonHumanIdentityKey(ctx, next)
	require.NoError(t, err, "the refused registration left its approval and its key unused")

	other, ok := repo.WithProject("another-project").(*pgRepository)
	require.True(t, ok)
	require.Empty(t, revokedNonHumanIdentityKeyEnrollments(ctx, t, other), "another project sees none of it")
}

// Registering and revoking one enrollment at the same moment end one of two
// ways: the key is stored and revoked, or the enrollment is recorded as revoked
// and has no key. A working key for a revoked enrollment never results.
func TestNonHumanIdentityKeyEnrollmentRegistrationAndRevocationNeverInterleave(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	const rounds = 24
	for i := range rounds {
		enrollment := fmt.Sprintf("enrollment-race-%d", i)
		key := nonHumanIdentityKey(repo, enrollment, byte(i))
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
			_, revokeErr = repo.RevokeNonHumanIdentityKey(ctx, enrollment, service.NonHumanIdentityKeyUnenrolled, 2000, 2000)
		}()
		wg.Wait()
		require.NoError(t, revokeErr)
		stored, err := repo.GetNonHumanIdentityKey(ctx, key.ID)
		require.NoError(t, err)
		if stored == nil {
			require.ErrorIs(t, registerErr, service.ErrNonHumanIdentityKeyEnrollmentRevoked, enrollment)
			continue
		}
		require.NoError(t, registerErr)
		require.Equal(t, int64(2000), stored.RevokedAtMs, "%s has a key the revocation missed", enrollment)
	}
	recorded := revokedNonHumanIdentityKeyEnrollments(ctx, t, repo)
	for _, enrollment := range recorded {
		var keys int
		require.NoError(t, repo.pool.QueryRow(ctx, `SELECT count(*) FROM non_human_identity_keys WHERE project_id=$1 AND enrollment_id=$2`, repo.projectID, enrollment).Scan(&keys))
		require.Zero(t, keys, "%s is recorded as revoked without a key, and has one", enrollment)
	}
}

func TestNonHumanIdentityKeysListByAgent(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	for i, enrollment := range []string{"enrollment-a", "enrollment-b", "enrollment-c"} {
		_, err := registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, enrollment, byte(i)))
		require.NoError(t, err)
	}
	elsewhere := nonHumanIdentityKeyApproval("approval-enrollment-d")
	elsewhere.AgentUserID = "agent-2"
	require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, elsewhere))
	others := nonHumanIdentityKey(repo, "enrollment-d", 9)
	others.AgentUserID = "agent-2"
	_, err := repo.RegisterNonHumanIdentityKey(ctx, others)
	require.NoError(t, err)
	_, err = repo.RevokeNonHumanIdentityKey(ctx, "enrollment-b", service.NonHumanIdentityKeyUnenrolled, 3000, 3000)
	require.NoError(t, err)

	ids := func(keys []*service.NonHumanIdentityKey) []string {
		out := make([]string, 0, len(keys))
		for _, key := range keys {
			out = append(out, key.ID)
		}
		return out
	}
	page, err := repo.ListNonHumanIdentityKeys(ctx, "agent-1", "", 2)
	require.NoError(t, err)
	require.Equal(t, []string{"key-enrollment-a", "key-enrollment-b"}, ids(page))
	revoked := storedNonHumanIdentityKey(repo, "enrollment-b", 1)
	revoked.RevokedAtMs, revoked.RevocationReason = 3000, service.NonHumanIdentityKeyUnenrolled
	require.Equal(t, revoked, page[1], "a revoked key is listed, with when and why")
	page, err = repo.ListNonHumanIdentityKeys(ctx, "agent-1", "key-enrollment-b", 2)
	require.NoError(t, err)
	require.Equal(t, []string{"key-enrollment-c"}, ids(page))
	page, err = repo.ListNonHumanIdentityKeys(ctx, "agent-1", "key-enrollment-c", 2)
	require.NoError(t, err)
	require.Empty(t, page)
	page, err = repo.ListNonHumanIdentityKeys(ctx, "agent-2", "", service.MaxNonHumanIdentityKeyListLimit)
	require.NoError(t, err)
	require.Equal(t, []string{"key-enrollment-d"}, ids(page))

	for name, list := range map[string]func() ([]*service.NonHumanIdentityKey, error){
		"no agent": func() ([]*service.NonHumanIdentityKey, error) { return repo.ListNonHumanIdentityKeys(ctx, "", "", 10) },
		"no limit": func() ([]*service.NonHumanIdentityKey, error) {
			return repo.ListNonHumanIdentityKeys(ctx, "agent-1", "", 0)
		},
		"over the cap": func() ([]*service.NonHumanIdentityKey, error) {
			return repo.ListNonHumanIdentityKeys(ctx, "agent-1", "", service.MaxNonHumanIdentityKeyListLimit+1)
		},
	} {
		_, err := list()
		require.ErrorIs(t, err, service.ErrInvalidArgument, name)
	}
	other, ok := repo.WithProject("another-project").(*pgRepository)
	require.True(t, ok)
	hidden, err := other.ListNonHumanIdentityKeys(ctx, "agent-1", "", 10)
	require.NoError(t, err)
	require.Empty(t, hidden)
}
