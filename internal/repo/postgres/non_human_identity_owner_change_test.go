package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// ownerChangeLockWait is how long a call that must wait on a row lock is
// given to prove it does not return while the lock is held.
const ownerChangeLockWait = 300 * time.Millisecond

// ownerChangeIdentityCap is the per-owner cap the merge in these tests runs under.
const ownerChangeIdentityCap = 5

// ownerChangeFixture is one project with two humans and a non-human identity
// the first of them owns.
type ownerChangeFixture struct {
	ctx           context.Context
	repo          *pgRepository
	project       string
	owner, buyer  string
	identity      string
	enrolledCount int
}

func newOwnerChangeFixture(t *testing.T) *ownerChangeFixture {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping the owner change locks")
	}
	ctx := context.Background()
	f := &ownerChangeFixture{ctx: ctx, project: fmt.Sprintf("owner-change-%d", time.Now().UnixNano())}
	repo, err := New(ctx, Config{DSN: dsn, MaxConns: 8, ConnTimeout: 5 * time.Second, AutoMigrate: true, ProjectID: f.project})
	require.NoError(t, err)
	t.Cleanup(repo.Close)
	seedProject(ctx, t, repo, f.project)
	f.repo = repo

	now := time.Now()
	human := func(email string) string {
		id, err := repo.CreateUser(ctx, &service.User{Email: email, Name: email, Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindHuman, CreatedAt: now, UpdatedAt: now})
		require.NoError(t, err)
		return id
	}
	f.owner, f.buyer = human("owner@example.test"), human("buyer@example.test")
	f.identity, err = repo.CreateUser(ctx, &service.User{Name: "Runner", Role: service.RoleMember, Status: service.StatusActive, Kind: service.UserKindNonHuman, OwnerUserID: f.owner, CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	return f
}

// key is a key of a fresh public key, as underOwner enrolls it.
func (f *ownerChangeFixture) key(t *testing.T) *service.NonHumanIdentityKey {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	f.enrolledCount++
	return &service.NonHumanIdentityKey{
		ID: fmt.Sprintf("key-%d", f.enrolledCount), IdentityID: f.identity, Name: "k",
		Algorithm: service.NonHumanIdentityKeyEdDSA, PublicKey: der, CreatedBy: service.OperatorActorID,
	}
}

// working reports whether the key still works.
func (f *ownerChangeFixture) working(t *testing.T, id string) bool {
	t.Helper()
	key, err := f.repo.GetNonHumanIdentityKey(f.ctx, id)
	require.NoError(t, err)
	return key.RevokedAtMs == 0
}

// An enrollment waits for a transaction that holds the identity's account
// row, and refuses once that transaction has changed the owner: the check is
// made under the row lock, not before it.
func TestNonHumanIdentityOwnerChange_EnrollmentWaitsForTheAccountRow(t *testing.T) {
	f := newOwnerChangeFixture(t)
	tx, err := f.repo.pool.Begin(f.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	_, err = tx.Exec(f.ctx, `UPDATE users SET owner_user_id=$3 WHERE project_id=$1 AND id=$2`, f.project, f.identity, f.buyer)
	require.NoError(t, err)

	result := make(chan error, 1)
	go func() {
		_, err := f.repo.AddNonHumanIdentityKey(f.ctx, f.key(t), f.owner, time.Hour)
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatalf("enrollment returned while the owner change was uncommitted: %v", err)
	case <-time.After(ownerChangeLockWait):
	}
	require.NoError(t, tx.Commit(f.ctx))

	err = <-result
	require.ErrorIs(t, err, service.ErrNonHumanIdentityOwnerChanged)
	keys, err := f.repo.ListNonHumanIdentityKeys(f.ctx, f.identity)
	require.NoError(t, err)
	assert.Empty(t, keys, "no key of the owner that left was stored")
}

// An owner change waits for an enrollment under the previous owner, then
// revokes the key it stored: the key never works under the new owner.
func TestNonHumanIdentityOwnerChange_TransferWaitsForAnInFlightEnrollment(t *testing.T) {
	f := newOwnerChangeFixture(t)
	tx, err := f.repo.pool.Begin(f.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	// The enrollment's own lock, taken by hand: the shared lock it holds on
	// the account row while it stores its key.
	var owner string
	require.NoError(t, tx.QueryRow(f.ctx, `SELECT owner_user_id FROM users WHERE project_id=$1 AND id=$2 FOR SHARE`, f.project, f.identity).Scan(&owner))

	result := make(chan error, 1)
	go func() {
		written, _, err := f.repo.SetNonHumanIdentityOwnership(f.ctx, f.identity, f.owner, f.buyer, "", time.Now().UnixMilli())
		if err == nil && !written {
			err = errors.New("the transfer was not written")
		}
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatalf("the transfer returned while an enrollment held the account row: %v", err)
	case <-time.After(ownerChangeLockWait):
	}
	key := f.key(t)
	_, err = tx.Exec(f.ctx, `INSERT INTO non_human_identity_keys (project_id, id, identity_id, name, algorithm, public_key, created_by, created_at_ms, expires_at_ms)
 VALUES ($1, $2, $3, 'k', $4, $5, $6, 1, 9223372036854775807)`, f.project, key.ID, f.identity, key.Algorithm, key.PublicKey, key.CreatedBy)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(f.ctx))

	require.NoError(t, <-result)
	assert.False(t, f.working(t, key.ID), "the key stored just before the transfer stops with it")
}

// Enrollments racing a merge that moves the identity to another owner: each
// either lands before the merge, and is revoked by it, or is refused. None
// is left working under the owner that left.
func TestNonHumanIdentityOwnerChange_MergeAndEnrollmentsNeverLeaveAWorkingKey(t *testing.T) {
	const enrollers = 6
	f := newOwnerChangeFixture(t)
	keys := make([]*service.NonHumanIdentityKey, enrollers)
	for i := range keys {
		keys[i] = f.key(t)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, enrollers)
	for i, key := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = f.repo.AddNonHumanIdentityKey(f.ctx, key, f.owner, time.Hour)
		}()
	}
	var mergeErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		mergeErr = f.repo.ApplyAccountMerge(f.ctx, service.AccountMerge{SurvivorID: f.buyer, OtherID: f.owner, NonHumanIdentitiesMax: ownerChangeIdentityCap, AtMs: time.Now().UnixMilli()})
	}()
	close(start)
	wg.Wait()

	require.NoError(t, mergeErr)
	for i, key := range keys {
		switch {
		case errs[i] == nil:
			assert.False(t, f.working(t, key.ID), "key %d landed before the merge, and the merge revoked it", i)
		case errors.Is(errs[i], service.ErrNonHumanIdentityOwnerChanged), errors.Is(errs[i], service.ErrNonHumanIdentityKeyLimit):
			// Refused: the merge got there first, or two keys already work.
		default:
			t.Errorf("key %d: unexpected error %v", i, errs[i])
		}
	}
	stored, err := f.repo.GetUser(f.ctx, f.identity)
	require.NoError(t, err)
	assert.Equal(t, f.buyer, stored.OwnerUserID)
	all, err := f.repo.ListNonHumanIdentityKeys(f.ctx, f.identity)
	require.NoError(t, err)
	for _, key := range all {
		assert.NotZero(t, key.RevokedAtMs, "no key of the previous owner works")
		assert.Equal(t, service.NonHumanIdentityKeyOwnerChanged, key.RevocationReason)
	}
}
