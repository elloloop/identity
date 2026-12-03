package postgres

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

// TestNativeProductClaims_Smoke runs the claims against a live Postgres
// pointed to by GATEWAY_TEST_POSTGRES_DSN, and skips when it is unset.
func TestNativeProductClaims_Smoke(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset - skipping native product claims smoke test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	store := newProjectStore(ctx, t, dsn)

	projA, err := store.createProject(ctx, &Project{StorageScopeID: "scope-np-a", Name: "A"})
	require.NoError(t, err)
	projB, err := store.createProject(ctx, &Project{StorageScopeID: "scope-np-b", Name: "B"})
	require.NoError(t, err)
	const product = "acme-kids"

	// A claim resolves to its holder, and an unclaimed selector to none.
	_, held, err := store.ProjectIDForNativeProduct(ctx, product)
	require.NoError(t, err)
	assert.False(t, held)
	inserted, err := store.ClaimNativeProduct(ctx, projA, product, 1)
	require.NoError(t, err)
	assert.True(t, inserted)
	holder, held, err := store.ProjectIDForNativeProduct(ctx, product)
	require.NoError(t, err)
	require.True(t, held)
	assert.Equal(t, projA, holder)

	// The holder claiming again changes nothing; another project is refused
	// and cannot release the holder's claim.
	inserted, err = store.ClaimNativeProduct(ctx, projA, product, 2)
	require.NoError(t, err)
	assert.False(t, inserted, "a claim the holder already has inserts nothing")
	_, err = store.ClaimNativeProduct(ctx, projB, product, 3)
	require.ErrorIs(t, err, service.ErrAlreadyExists)
	require.ErrorIs(t, store.ReleaseNativeProduct(ctx, projB, product), service.ErrNotFound)
	holder, _, err = store.ProjectIDForNativeProduct(ctx, product)
	require.NoError(t, err)
	assert.Equal(t, projA, holder, "another project's claim and release leave the holder's claim")

	// A project that does not exist cannot claim, and that is reported before
	// a holder is: the selector here is held by projA.
	_, err = store.ClaimNativeProduct(ctx, "no-such-project", product, 4)
	require.ErrorIs(t, err, service.ErrNotFound)
	require.NotErrorIs(t, err, service.ErrAlreadyExists)

	// A selector is stored lower-cased, so an upper-case one is not a claim.
	_, err = store.ClaimNativeProduct(ctx, projA, "Upper", 5)
	require.Error(t, err)

	// A selector that is another project's id, in any case, is refused; the
	// project's own id is not.
	_, err = store.ClaimNativeProduct(ctx, projA, projB, 5)
	require.ErrorIs(t, err, service.ErrNativeProductIsProjectID)
	require.ErrorIs(t, err, service.ErrInvalidArgument)
	assert.Contains(t, err.Error(), projB, "the refusal names the project whose id it is")
	const mixedCaseID = "Acme-MixedCase"
	projC, err := store.createProject(ctx, &Project{ID: mixedCaseID, StorageScopeID: "scope-np-c", Name: "C"})
	require.NoError(t, err)
	_, err = store.ClaimNativeProduct(ctx, projA, strings.ToLower(mixedCaseID), 5)
	require.ErrorIs(t, err, service.ErrNativeProductIsProjectID, "selectors are lower-cased, a project id may not be")
	inserted, err = store.ClaimNativeProduct(ctx, projC, strings.ToLower(mixedCaseID), 5)
	require.NoError(t, err, "a project may claim its own id in another case")
	assert.True(t, inserted)
	inserted, err = store.ClaimNativeProduct(ctx, projA, projA, 5)
	require.NoError(t, err)
	assert.True(t, inserted)
	require.NoError(t, store.ReleaseNativeProduct(ctx, projA, projA))

	_, err = store.ClaimNativeProduct(ctx, projA, "acme-adults", 6)
	require.NoError(t, err)
	listed, err := store.ListNativeProducts(ctx, projA)
	require.NoError(t, err)
	assert.Equal(t, []string{"acme-adults", product}, listed)
	listed, err = store.ListNativeProducts(ctx, projB)
	require.NoError(t, err)
	assert.Empty(t, listed)

	require.NoError(t, store.ReleaseNativeProduct(ctx, projA, product))
	require.ErrorIs(t, store.ReleaseNativeProduct(ctx, projA, product), service.ErrNotFound)

	// Deleting the project drops its claims.
	_, err = store.pool.Exec(ctx, `DELETE FROM projects WHERE id = $1`, projA)
	require.NoError(t, err)
	_, held, err = store.ProjectIDForNativeProduct(ctx, "acme-adults")
	require.NoError(t, err)
	assert.False(t, held)
}

// Replicas claiming one selector together leave it with exactly one project.
func TestNativeProductClaims_ConcurrentClaimsHaveOneWinner(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_POSTGRES_DSN unset - skipping native product claims race test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	require.NoError(t, truncateAll(ctx, dsn))
	store := newProjectStore(ctx, t, dsn)

	const contenders = 6
	projects := make([]string, contenders)
	for i := range projects {
		id, err := store.createProject(ctx, &Project{StorageScopeID: "scope-race-" + string(rune('a'+i)), Name: "P"})
		require.NoError(t, err)
		projects[i] = id
	}

	var wg sync.WaitGroup
	errs := make([]error, contenders)
	for i, id := range projects {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = store.ClaimNativeProduct(ctx, id, "contended", int64(i))
		}()
	}
	wg.Wait()

	winners := 0
	for _, err := range errs {
		if err == nil {
			winners++
			continue
		}
		require.ErrorIs(t, err, service.ErrAlreadyExists)
	}
	assert.Equal(t, 1, winners)
}
