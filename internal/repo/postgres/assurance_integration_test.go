package postgres

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// assuranceRepos are the repositories of two projects, acme and staff.
func assuranceRepos(t *testing.T) (context.Context, *platformAdminFixture) {
	t.Helper()
	dsn := platformAdminDSN(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return ctx, newPlatformAdminFixture(ctx, t, dsn)
}

// atOnce runs do n times at the same moment.
func atOnce(n int, do func(i int)) {
	var wg sync.WaitGroup
	begin := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-begin
			do(i)
		}()
	}
	close(begin)
	wg.Wait()
}

func TestAttestedDevices(t *testing.T) {
	ctx, f := assuranceRepos(t)
	device := func() *service.AttestedDeviceRecord {
		return &service.AttestedDeviceRecord{
			Platform: "ios", KeyID: "key-1", PublicKeySPKI: "spki", SignCount: 3,
			Environment: "production", CreatedAt: 100, LastUsedAt: 100,
		}
	}
	made := device()
	id, err := f.other.CreateAttestedDevice(ctx, made)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	assert.Equal(t, id, made.NodeID)

	read, err := f.other.GetAttestedDeviceByKeyID(ctx, "key-1")
	require.NoError(t, err)
	assert.Equal(t, made, read)

	_, err = f.other.CreateAttestedDevice(ctx, device())
	require.ErrorIs(t, err, service.ErrAlreadyExists, "one hardware key, one record")
	_, err = f.other.CreateAttestedDevice(ctx, nil)
	require.Error(t, err)

	for name, repo := range map[string]*pgRepository{"another project": f.staff, "no key": f.other} {
		key := "key-1"
		if name == "no key" {
			key = ""
		}
		none, err := repo.GetAttestedDeviceByKeyID(ctx, key)
		require.NoError(t, err, name)
		assert.Nil(t, none, name)
	}

	require.ErrorIs(t, f.staff.UpdateAttestedDeviceCounter(ctx, id, 3, 4, 200), service.ErrNotFound)
	require.ErrorIs(t, f.other.UpdateAttestedDeviceCounter(ctx, "", 3, 4, 200), service.ErrNotFound)
	require.ErrorIs(t, f.other.UpdateAttestedDeviceCounter(ctx, "gone", 3, 4, 200), service.ErrNotFound)
	require.ErrorIs(t, f.other.UpdateAttestedDeviceCounter(ctx, id, 2, 4, 200), service.ErrCounterStale)

	var mu sync.Mutex
	var errs []error
	atOnce(8, func(i int) {
		err := f.other.UpdateAttestedDeviceCounter(ctx, id, 3, int64(4+i), 200)
		mu.Lock()
		defer mu.Unlock()
		errs = append(errs, err)
	})
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
			continue
		}
		assert.ErrorIs(t, err, service.ErrCounterStale)
	}
	assert.Equal(t, 1, won, "one assertion advances the counter from a value")

	read, err = f.other.GetAttestedDeviceByKeyID(ctx, "key-1")
	require.NoError(t, err)
	assert.Greater(t, read.SignCount, made.SignCount)
	assert.Equal(t, int64(200), read.LastUsedAt)
}

func TestAssuranceChallengeIsTakenOnce(t *testing.T) {
	ctx, f := assuranceRepos(t)
	made := &service.AssuranceChallengeRecord{Challenge: "nonce", Platform: "ios", ExpiresAt: 500, CreatedAt: 100}
	id, err := f.other.CreateAssuranceChallenge(ctx, made)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	_, err = f.other.CreateAssuranceChallenge(ctx, nil)
	require.Error(t, err)

	for name, take := range map[string]func() (*service.AssuranceChallengeRecord, error){
		"by another project": func() (*service.AssuranceChallengeRecord, error) {
			return f.staff.ConsumeAssuranceChallenge(ctx, id)
		},
		"by no id": func() (*service.AssuranceChallengeRecord, error) { return f.other.ConsumeAssuranceChallenge(ctx, "") },
	} {
		got, err := take()
		require.NoError(t, err, name)
		assert.Nil(t, got, name)
	}

	var mu sync.Mutex
	var taken []*service.AssuranceChallengeRecord
	atOnce(8, func(int) {
		got, err := f.other.ConsumeAssuranceChallenge(ctx, id)
		assert.NoError(t, err)
		if got != nil {
			mu.Lock()
			defer mu.Unlock()
			taken = append(taken, got)
		}
	})
	require.Len(t, taken, 1)
	assert.Equal(t, made, taken[0])

	again, err := f.other.ConsumeAssuranceChallenge(ctx, id)
	require.NoError(t, err)
	assert.Nil(t, again)
}
