package postgres

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// nonHumanIdentityKeyRepo is a repository of a new project that has one
// active non_human_identity_key_registrar credential, the one
// nonHumanIdentityKey's keys are registered by.
func nonHumanIdentityKeyRepo(t *testing.T) (*pgRepository, string) {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset")
	}
	ctx := context.Background()
	project := fmt.Sprintf("non-human-identity-keys-%d", time.Now().UnixNano())
	repo, err := New(ctx, Config{DSN: dsn, ProjectID: project, AutoMigrate: true})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	seedProject(ctx, t, repo, project)
	seedNonHumanIdentityKeyRegistrar(ctx, t, repo, nonHumanIdentityKeyRegistrar(repo))
	return repo, project
}

// nonHumanIdentityKeyRegistrar is the id of the credential
// nonHumanIdentityKey's keys are registered by. Credential ids are unique
// across projects, so it carries the project's.
func nonHumanIdentityKeyRegistrar(repo *pgRepository) string { return "registrar-" + repo.projectID }

func seedNonHumanIdentityKeyRegistrar(ctx context.Context, t *testing.T, repo *pgRepository, id string) {
	t.Helper()
	_, err := NewProjectStore(repo, true, nil).createProjectCredential(ctx, &ProjectCredential{ID: id, ProjectID: repo.projectID, Kind: service.CredentialKindNonHumanIdentityKeyRegistrar, PublicID: "rk_" + id, SecretHash: "hash"})
	require.NoError(t, err)
}

const agentOwner = "owner-1"

func nonHumanIdentityKey(repo *pgRepository, enrollment string, publicKey byte) *service.NonHumanIdentityKey {
	return &service.NonHumanIdentityKey{ID: "key-" + enrollment, EnrollmentID: enrollment, AgentUserID: "agent-1", Reference: "reference-1", DeviceID: "device-1", PublicKey: []byte{0x30, publicKey}, Algorithm: service.NonHumanIdentityKeyECDSAP256, ApprovalID: "approval-" + enrollment, AgentOwnerUserID: agentOwner, RegistrarCredentialID: nonHumanIdentityKeyRegistrar(repo), CreatedAtMs: 1000}
}

func storedNonHumanIdentityKey(repo *pgRepository, enrollment string, publicKey byte) *service.NonHumanIdentityKey {
	key := nonHumanIdentityKey(repo, enrollment, publicKey)
	key.ApprovedByUserID = agentOwner
	return key
}

func nonHumanIdentityKeyApproval(id string) *service.NonHumanIdentityKeyApproval {
	return &service.NonHumanIdentityKeyApproval{ID: id, ApprovedByUserID: agentOwner, AgentOwnerUserID: agentOwner, AgentUserID: "agent-1", Reference: "reference-1", CreatedAtMs: 500, ExpiresAtMs: 10000}
}

func registerApproved(ctx context.Context, t *testing.T, repo *pgRepository, key *service.NonHumanIdentityKey) (*service.NonHumanIdentityKey, error) {
	t.Helper()
	require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, nonHumanIdentityKeyApproval(key.ApprovalID)))
	return repo.RegisterNonHumanIdentityKey(ctx, key)
}

func TestNonHumanIdentityKeyRegistrationIsOnePerEnrollmentAndKey(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	stored, err := registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "enrollment-a", 1))
	require.NoError(t, err)
	require.Equal(t, storedNonHumanIdentityKey(repo, "enrollment-a", 1), stored)

	retry := nonHumanIdentityKey(repo, "enrollment-a", 2)
	retry.ID = "key-other"
	retry.ApprovalID = "approval-retry"
	stored, err = registerApproved(ctx, t, repo, retry)
	require.NoError(t, err)
	require.Equal(t, "key-enrollment-a", stored.ID)
	require.Equal(t, []byte{0x30, 1}, stored.PublicKey)
	unused := nonHumanIdentityKey(repo, "enrollment-z", 3)
	unused.ApprovalID = "approval-retry"
	_, err = repo.RegisterNonHumanIdentityKey(ctx, unused)
	require.NoError(t, err, "an enrollment that already had a key leaves the approval unused")

	_, err = registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "enrollment-b", 1))
	require.ErrorIs(t, err, service.ErrAlreadyExists)
	missing, err := repo.GetNonHumanIdentityKey(ctx, "key-enrollment-b")
	require.NoError(t, err)
	require.Nil(t, missing)

	got, err := repo.GetNonHumanIdentityKey(ctx, "key-enrollment-a")
	require.NoError(t, err)
	require.Equal(t, storedNonHumanIdentityKey(repo, "enrollment-a", 1), got)
	other, ok := repo.WithProject("another-project").(*pgRepository)
	require.True(t, ok)
	hidden, err := other.GetNonHumanIdentityKey(ctx, "key-enrollment-a")
	require.NoError(t, err)
	require.Nil(t, hidden)
}

func TestNonHumanIdentityKeyRegistrationConsumesOnlyAMatchingApproval(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	for name, approval := range map[string]*service.NonHumanIdentityKeyApproval{
		"another agent":     {AgentUserID: "agent-2"},
		"another reference": {Reference: "reference-2"},
		"expired":           {ExpiresAtMs: 1000},
	} {
		full := nonHumanIdentityKeyApproval("approval-" + strings.ReplaceAll(name, " ", "-"))
		if approval.AgentUserID != "" {
			full.AgentUserID = approval.AgentUserID
		}
		if approval.Reference != "" {
			full.Reference = approval.Reference
		}
		if approval.ExpiresAtMs != 0 {
			full.ExpiresAtMs = approval.ExpiresAtMs
		}
		require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, full))
		key := nonHumanIdentityKey(repo, "enrollment-"+strings.ReplaceAll(name, " ", "-"), 9)
		key.ApprovalID = full.ID
		_, err := repo.RegisterNonHumanIdentityKey(ctx, key)
		require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyApprovalRefused, name)
	}
	unknown := nonHumanIdentityKey(repo, "enrollment-unknown", 8)
	unknown.ApprovalID = "approval-unknown"
	_, err := repo.RegisterNonHumanIdentityKey(ctx, unknown)
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyApprovalRefused)
	blank := nonHumanIdentityKeyApproval("approval-no-reference")
	blank.Reference = ""
	require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, blank))
	unreferenced := nonHumanIdentityKey(repo, "enrollment-no-reference", 7)
	unreferenced.ApprovalID, unreferenced.Reference = blank.ID, ""
	_, err = repo.RegisterNonHumanIdentityKey(ctx, unreferenced)
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyApprovalRefused, "an approval that names no reference registers nothing")

	_, err = registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "enrollment-a", 1))
	require.NoError(t, err)
	again, err := repo.RegisterNonHumanIdentityKey(ctx, nonHumanIdentityKey(repo, "enrollment-a", 1))
	require.NoError(t, err, "a retry of the enrollment that used the approval")
	require.Equal(t, "key-enrollment-a", again.ID)
	reused := nonHumanIdentityKey(repo, "enrollment-b", 2)
	reused.ApprovalID = "approval-enrollment-a"
	_, err = repo.RegisterNonHumanIdentityKey(ctx, reused)
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyApprovalRefused, "an approval used by another enrollment")
	other, ok := repo.WithProject("another-project").(*pgRepository)
	require.True(t, ok)
	require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, nonHumanIdentityKeyApproval("approval-enrollment-c")))
	_, err = other.RegisterNonHumanIdentityKey(ctx, nonHumanIdentityKey(repo, "enrollment-c", 3))
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyApprovalRefused, "an approval of another project")
}

func TestNonHumanIdentityKeyRevocationEndsChallenges(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	_, err := registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "enrollment-a", 1))
	require.NoError(t, err)
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "challenge-1", KeyID: "key-enrollment-a", Message: "m", CreatedAtMs: 2000, ExpiresAtMs: 62000}))

	revocation, err := repo.RevokeNonHumanIdentityKey(ctx, "enrollment-a", service.NonHumanIdentityKeyUnenrolled, 3000, 3000)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityKeyRevocation{KeyID: "key-enrollment-a", StopsAtMs: 3000, Changed: true}, revocation)
	revocation, err = repo.RevokeNonHumanIdentityKey(ctx, "enrollment-a", service.NonHumanIdentityKeyRemoved, 4000, 4000)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityKeyRevocation{KeyID: "key-enrollment-a", StopsAtMs: 3000}, revocation, "a key that already stopped keeps its time")

	key, err := repo.GetNonHumanIdentityKey(ctx, "key-enrollment-a")
	require.NoError(t, err)
	require.Equal(t, int64(3000), key.RevokedAtMs)
	require.Equal(t, service.NonHumanIdentityKeyUnenrolled, key.RevocationReason)
	challenge, err := repo.GetNonHumanIdentityKeyChallenge(ctx, "challenge-1")
	require.NoError(t, err)
	require.Nil(t, challenge)
	err = repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "challenge-2", KeyID: "key-enrollment-a", Message: "m", CreatedAtMs: 5000, ExpiresAtMs: 65000})
	require.ErrorIs(t, err, service.ErrUnauthenticated)
	err = repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "challenge-3", KeyID: "key-unknown", Message: "m", CreatedAtMs: 5000, ExpiresAtMs: 65000})
	require.ErrorIs(t, err, service.ErrUnauthenticated)

	stored, err := repo.RegisterNonHumanIdentityKey(ctx, nonHumanIdentityKey(repo, "enrollment-a", 1))
	require.NoError(t, err)
	require.Equal(t, int64(3000), stored.RevokedAtMs)
}

func TestNonHumanIdentityKeyRevocationDeadlineEndsTheKeyWithNoFurtherCall(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	_, err := registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "enrollment-a", 1))
	require.NoError(t, err)
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "pending", KeyID: "key-enrollment-a", Message: "m", CreatedAtMs: 2000, ExpiresAtMs: 62000}))

	revocation, err := repo.RevokeNonHumanIdentityKey(ctx, "enrollment-a", service.NonHumanIdentityKeyUnenrolled, 50000, 3000)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityKeyRevocation{KeyID: "key-enrollment-a", StopsAtMs: 50000, Changed: true}, revocation)
	revocation, err = repo.RevokeNonHumanIdentityKey(ctx, "enrollment-a", service.NonHumanIdentityKeyUnenrolled, 90000, 4000)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityKeyRevocation{KeyID: "key-enrollment-a", StopsAtMs: 50000}, revocation, "a later deadline never moves it back")

	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "draining", KeyID: "key-enrollment-a", Message: "m", CreatedAtMs: 49000, ExpiresAtMs: 109000}))
	consumed, stopsAt, err := repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "pending", "key-enrollment-a", 49999)
	require.NoError(t, err)
	require.True(t, consumed, "the key works until its deadline")
	require.Equal(t, int64(50000), stopsAt, "the consumption reports the deadline it ran under")
	consumed, _, err = repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "draining", "key-enrollment-a", 50000)
	require.NoError(t, err)
	require.False(t, consumed, "no exchange from the deadline")
	err = repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "late", KeyID: "key-enrollment-a", Message: "m", CreatedAtMs: 50000, ExpiresAtMs: 110000})
	require.ErrorIs(t, err, service.ErrUnauthenticated)

	revocation, err = repo.RevokeNonHumanIdentityKey(ctx, "enrollment-a", service.NonHumanIdentityKeyCompromised, 20000, 20000)
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityKeyRevocation{KeyID: "key-enrollment-a", StopsAtMs: 20000, Changed: true}, revocation, "an earlier time brings it forward")
	key, err := repo.GetNonHumanIdentityKey(ctx, "key-enrollment-a")
	require.NoError(t, err)
	require.Equal(t, service.NonHumanIdentityKeyCompromised, key.RevocationReason)
	draining, err := repo.GetNonHumanIdentityKeyChallenge(ctx, "draining")
	require.NoError(t, err)
	require.Nil(t, draining)
}

func TestNonHumanIdentityKeyChallengeIsSingleUseAndBounded(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	_, err := registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "enrollment-a", 1))
	require.NoError(t, err)
	_, err = registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "enrollment-b", 2))
	require.NoError(t, err)
	for i := range service.MaxNonHumanIdentityKeyChallenges {
		require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: fmt.Sprintf("challenge-%d", i), KeyID: "key-enrollment-a", Message: "m", CreatedAtMs: 1000, ExpiresAtMs: 61000}))
	}
	err = repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "challenge-over", KeyID: "key-enrollment-a", Message: "m", CreatedAtMs: 1000, ExpiresAtMs: 61000})
	require.ErrorIs(t, err, service.ErrNonHumanIdentityKeyChallengeLimit)
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "challenge-after-expiry", KeyID: "key-enrollment-a", Message: "m", CreatedAtMs: 61000, ExpiresAtMs: 121000}))
	expired, err := repo.GetNonHumanIdentityKeyChallenge(ctx, "challenge-0")
	require.NoError(t, err)
	require.Nil(t, expired)

	got, err := repo.GetNonHumanIdentityKeyChallenge(ctx, "challenge-after-expiry")
	require.NoError(t, err)
	require.Equal(t, &service.NonHumanIdentityKeyChallenge{ID: "challenge-after-expiry", KeyID: "key-enrollment-a", Message: "m", CreatedAtMs: 61000, ExpiresAtMs: 121000}, got)
	consumed, _, err := repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "challenge-after-expiry", "key-enrollment-b", 62000)
	require.NoError(t, err)
	require.False(t, consumed)
	consumed, _, err = repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "challenge-after-expiry", "key-enrollment-a", 121000)
	require.NoError(t, err)
	require.False(t, consumed)
	consumed, _, err = repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "challenge-after-expiry", "key-enrollment-a", 62000)
	require.NoError(t, err)
	require.True(t, consumed)
	consumed, _, err = repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "challenge-after-expiry", "key-enrollment-a", 62000)
	require.NoError(t, err)
	require.False(t, consumed)
}

func TestNonHumanIdentityKeyConsumeRefusesARevokedKey(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	_, err := registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, "enrollment-a", 1))
	require.NoError(t, err)
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "challenge-1", KeyID: "key-enrollment-a", Message: "m", CreatedAtMs: 1000, ExpiresAtMs: 61000}))
	_, err = repo.pool.Exec(ctx, `UPDATE non_human_identity_keys SET revoked_at_ms=2000,revocation_reason='key_compromised' WHERE project_id=$1 AND id='key-enrollment-a'`, repo.projectID)
	require.NoError(t, err)
	consumed, _, err := repo.ConsumeNonHumanIdentityKeyChallenge(ctx, "challenge-1", "key-enrollment-a", 3000)
	require.NoError(t, err)
	require.False(t, consumed)
}

func TestNonHumanIdentityKeySweeps(t *testing.T) {
	repo, _ := nonHumanIdentityKeyRepo(t)
	ctx := context.Background()
	for i, enrollment := range []string{"enrollment-a", "enrollment-b", "enrollment-c"} {
		_, err := registerApproved(ctx, t, repo, nonHumanIdentityKey(repo, enrollment, byte(i)))
		require.NoError(t, err)
	}
	late := nonHumanIdentityKeyApproval("approval-late")
	late.ExpiresAtMs = 20000
	require.NoError(t, repo.CreateNonHumanIdentityKeyApproval(ctx, late))
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "old", KeyID: "key-enrollment-c", Message: "m", CreatedAtMs: 1000, ExpiresAtMs: 61000}))
	require.NoError(t, repo.CreateNonHumanIdentityKeyChallenge(ctx, &service.NonHumanIdentityKeyChallenge{ID: "new", KeyID: "key-enrollment-c", Message: "m", CreatedAtMs: 60000, ExpiresAtMs: 120000}))
	_, err := repo.RevokeNonHumanIdentityKey(ctx, "enrollment-a", service.NonHumanIdentityKeyDeviceRetired, 1000, 1000)
	require.NoError(t, err)
	_, err = repo.RevokeNonHumanIdentityKey(ctx, "enrollment-b", service.NonHumanIdentityKeyDeviceRetired, 5000, 5000)
	require.NoError(t, err)
	for enrollment, at := range map[string]int64{"enrollment-never-old": 1000, "enrollment-never-new": 5000} {
		_, err = repo.RevokeNonHumanIdentityKey(ctx, enrollment, service.NonHumanIdentityKeyDeviceRetired, at, at)
		require.NoError(t, err)
	}

	for _, limit := range []int{0, 10001} {
		require.ErrorIs(t, repo.DeleteExpiredNonHumanIdentityKeyChallenges(ctx, 61000, limit), service.ErrInvalidArgument)
		require.ErrorIs(t, repo.DeleteNonHumanIdentityKeysRevokedBefore(ctx, 5000, limit), service.ErrInvalidArgument)
		require.ErrorIs(t, repo.DeleteNonHumanIdentityKeyApprovalsExpiredBefore(ctx, 10000, limit), service.ErrInvalidArgument)
	}
	require.NoError(t, repo.DeleteExpiredNonHumanIdentityKeyChallenges(ctx, 61000, 100))
	old, err := repo.GetNonHumanIdentityKeyChallenge(ctx, "old")
	require.NoError(t, err)
	require.Nil(t, old)
	kept, err := repo.GetNonHumanIdentityKeyChallenge(ctx, "new")
	require.NoError(t, err)
	require.NotNil(t, kept)

	require.NoError(t, repo.DeleteNonHumanIdentityKeysRevokedBefore(ctx, 5000, 100))
	for id, present := range map[string]bool{"key-enrollment-a": false, "key-enrollment-b": true, "key-enrollment-c": true} {
		key, err := repo.GetNonHumanIdentityKey(ctx, id)
		require.NoError(t, err)
		require.Equal(t, present, key != nil, id)
	}
	require.Equal(t, []string{"enrollment-never-new"}, revokedNonHumanIdentityKeyEnrollments(ctx, t, repo), "an enrollment revoked without a key is remembered as long as a revoked key")

	require.NoError(t, repo.DeleteNonHumanIdentityKeyApprovalsExpiredBefore(ctx, 10000, 100))
	var approvals []string
	rows, err := repo.pool.Query(ctx, `SELECT id FROM non_human_identity_key_approvals WHERE project_id=$1 ORDER BY id`, repo.projectID)
	require.NoError(t, err)
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		approvals = append(approvals, id)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{"approval-late"}, approvals)
	again, err := repo.RegisterNonHumanIdentityKey(ctx, nonHumanIdentityKey(repo, "enrollment-c", 2))
	require.NoError(t, err, "a retry needs no live approval once its enrollment has the key")
	require.Equal(t, "key-enrollment-c", again.ID)
}
