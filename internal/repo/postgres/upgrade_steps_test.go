package postgres

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestUpgradeSteps: a step is not recorded until it is marked, then it reads
// back with the time it was marked at, and marking it again, from the same
// replica or from several at once, keeps the first time and is no error.
func TestUpgradeSteps(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset — skipping upgrade steps store test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	projects, _, _ := newTenantDomainStores(ctx, t, dsn)

	const (
		step  = "store_test_step"
		first = int64(1_800_000_000_000)
	)
	_, done, err := projects.UpgradeStepDoneAt(ctx, step)
	require.NoError(t, err)
	require.False(t, done, "an unmarked step is not done")

	require.NoError(t, projects.MarkUpgradeStepDone(ctx, step, first))
	at, done, err := projects.UpgradeStepDoneAt(ctx, step)
	require.NoError(t, err)
	require.True(t, done)
	require.Equal(t, first, at)

	require.NoError(t, projects.MarkUpgradeStepDone(ctx, step, first+1), "marking it twice is no error")
	at, done, err = projects.UpgradeStepDoneAt(ctx, step)
	require.NoError(t, err)
	require.True(t, done)
	require.Equal(t, first, at, "the first time stays")

	_, done, err = projects.UpgradeStepDoneAt(ctx, step+"_other")
	require.NoError(t, err)
	require.False(t, done, "a step is its own name's")

	const racing = "store_test_racing_step"
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.NoError(t, projects.MarkUpgradeStepDone(ctx, racing, first+int64(i)))
		}()
	}
	wg.Wait()
	_, done, err = projects.UpgradeStepDoneAt(ctx, racing)
	require.NoError(t, err)
	require.True(t, done, "replicas marking a step together record it once")
}
