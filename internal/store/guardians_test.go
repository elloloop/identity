package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// guardiansNow is the time the tests of guardians and of parental consents take it to be.
const guardiansNow = int64(1_800_000_000_000)

// guardiansAdd makes one account the guardian of another, which it was not before.
func guardiansAdd(ctx context.Context, t *testing.T, db *store.DB, guardianID, childID string) {
	t.Helper()
	added, err := store.NewGuardians(db).Add(ctx, guardianID, childID, guardiansNow)
	require.NoError(t, err)
	require.True(t, added)
}

// guardiansSince returns when the tie between two accounts was made, for each row there is of it.
func guardiansSince(ctx context.Context, t *testing.T, db *store.DB, guardianID, childID string) []int64 {
	t.Helper()
	since, err := store.All[int64](ctx, db, `
		SELECT created_at_ms FROM guardian_edges WHERE project_id = $1 AND guardian_user_id = $2 AND child_user_id = $3`,
		identity.ProjectOf(ctx).ID, guardianID, childID)
	require.NoError(t, err)
	return since
}

// guardiansFamily adds five accounts. The first two are guardians of the third, and the first is one of the fourth as
// well. The fifth has none. Another project says that the second is the guardian of the fifth.
func guardiansFamily(t *testing.T) (db *store.DB, ctx, elsewhere context.Context, ids []string) {
	t.Helper()
	db, ctx = storetest.New(t)
	elsewhere = storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 5)
	for n := range 5 {
		ids = append(ids, storetest.AccountID(ctx, n+1))
	}
	guardiansAdd(ctx, t, db, ids[0], ids[2])
	guardiansAdd(ctx, t, db, ids[1], ids[2])
	guardiansAdd(ctx, t, db, ids[0], ids[3])
	guardiansAdd(elsewhere, t, db, ids[1], ids[4])
	return db, ctx, elsewhere, ids
}

func TestGuardiansIs(t *testing.T) {
	t.Parallel()
	db, ctx, elsewhere, ids := guardiansFamily(t)
	guardians := store.NewGuardians(db)
	for name, tc := range map[string]struct {
		ctx             context.Context
		guardian, child string
		want            bool
	}{
		"they are":                              {ctx, ids[0], ids[2], true},
		"another guardian of the child":         {ctx, ids[1], ids[2], true},
		"the two the other way round":           {ctx, ids[2], ids[0], false},
		"of another child":                      {ctx, ids[1], ids[3], false},
		"neither is there":                      {ctx, "nobody", "no child", false},
		"only in another project":               {ctx, ids[1], ids[4], false},
		"the other project, about one of its":   {elsewhere, ids[1], ids[4], true},
		"the other project, about one of these": {elsewhere, ids[0], ids[2], false},
	} {
		t.Run(name, func(t *testing.T) {
			is, err := guardians.Is(tc.ctx, tc.guardian, tc.child)
			require.NoError(t, err)
			assert.Equal(t, tc.want, is)
		})
	}
}

func TestGuardiansHold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	guardians := store.NewGuardians(db)
	alice, bob := heldAccounts(ctx, t, db)
	guardiansAdd(ctx, t, db, alice.id, bob.id)

	_, err := guardians.Hold(ctx, alice.id, bob.id)
	require.ErrorIs(t, err, store.ErrNoTransaction)

	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		held, err := guardians.Hold(ctx, alice.id, bob.id)
		require.NoError(t, err)
		assert.True(t, held)
		held, err = guardians.Hold(ctx, bob.id, alice.id)
		require.NoError(t, err)
		assert.False(t, held)
		return nil
	}))

	sessionTurns(ctx, t, db, func(ctx context.Context) error {
		held, err := guardians.Hold(ctx, alice.id, bob.id)
		assert.True(t, held)
		return err
	}, func(ctx context.Context) error {
		gone, err := guardians.Remove(ctx, alice.id, bob.id)
		assert.True(t, gone, "it waited, and removed what was held")
		return err
	})

	guardiansAdd(ctx, t, db, alice.id, bob.id)
	sessionTurns(ctx, t, db, func(ctx context.Context) error {
		_, err := guardians.Remove(ctx, alice.id, bob.id)
		return err
	}, func(ctx context.Context) error {
		held, err := guardians.Hold(ctx, alice.id, bob.id)
		assert.False(t, held, "it waited, and sees that they are none any more")
		return err
	})
}

func TestGuardiansAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	guardians := store.NewGuardians(db)
	storetest.Accounts(ctx, t, db, 3)
	pat, sam, child := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3)

	added, err := guardians.Add(ctx, pat, child, guardiansNow)
	require.NoError(t, err)
	assert.True(t, added)
	assert.Equal(t, []int64{guardiansNow}, guardiansSince(ctx, t, db, pat, child))

	added, err = guardians.Add(ctx, pat, child, guardiansNow+1)
	require.NoError(t, err)
	assert.False(t, added)
	assert.Equal(t, []int64{guardiansNow}, guardiansSince(ctx, t, db, pat, child), "the time of the first stays")

	t.Run("a second guardian, by two calls at once", func(t *testing.T) {
		var news [2]bool
		add := func(n int) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				news[n], err = guardians.Add(ctx, sam, child, guardiansNow)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, add(0), add(1))
		assert.NotEqual(t, news[0], news[1], "one of the two made them a guardian")
		assert.Len(t, guardiansSince(ctx, t, db, sam, child), 1)
		assert.Len(t, guardiansSince(ctx, t, db, pat, child), 1)
	})

	t.Run("an account that is not there", func(t *testing.T) {
		_, err := guardians.Add(ctx, "nobody", child, guardiansNow)
		require.Error(t, err)
		_, err = guardians.Add(ctx, pat, "nobody", guardiansNow)
		require.Error(t, err)
	})
}

func TestGuardiansRemove(t *testing.T) {
	t.Parallel()
	db, ctx, elsewhere, ids := guardiansFamily(t)
	guardians := store.NewGuardians(db)
	guardiansAdd(elsewhere, t, db, ids[0], ids[2])

	removed, err := guardians.Remove(ctx, ids[0], ids[2])
	require.NoError(t, err)
	assert.True(t, removed)
	assert.Empty(t, guardiansSince(ctx, t, db, ids[0], ids[2]))
	assert.Len(t, guardiansSince(ctx, t, db, ids[1], ids[2]), 1, "the child's other guardian stays")
	assert.Len(t, guardiansSince(ctx, t, db, ids[0], ids[3]), 1, "and so does the guardian's other child")
	assert.Len(t, guardiansSince(elsewhere, t, db, ids[0], ids[2]), 1, "and what another project says of the same two")

	removed, err = guardians.Remove(ctx, ids[0], ids[2])
	require.NoError(t, err)
	assert.False(t, removed)
}

func TestGuardiansChildren(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	guardians := store.NewGuardians(db)
	storetest.Accounts(ctx, t, db, 8)
	id := func(n int) string { return storetest.AccountID(ctx, n) }
	for _, child := range []int{7, 3, 5} {
		guardiansAdd(ctx, t, db, id(1), id(child))
	}
	guardiansAdd(ctx, t, db, id(2), id(4))
	guardiansAdd(elsewhere, t, db, id(1), id(6))

	for name, tc := range map[string]struct {
		guardian, after string
		limit           int
		want            []string
	}{
		"none":                 {id(8), "", 10, []string{}},
		"from the start":       {id(1), "", 10, []string{id(3), id(5), id(7)}},
		"from the middle":      {id(1), id(3), 10, []string{id(5), id(7)}},
		"after one not theirs": {id(1), id(4), 10, []string{id(5), id(7)}},
		"the limit":            {id(1), "", 2, []string{id(3), id(5)}},
		"after the last":       {id(1), id(7), 10, []string{}},
		"another guardian's":   {id(2), "", 10, []string{id(4)}},
		"somebody's child":     {id(3), "", 10, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := guardians.Children(ctx, tc.guardian, tc.after, tc.limit)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("one added before the place read so far", func(t *testing.T) {
		first, err := guardians.Children(ctx, id(1), "", 2)
		require.NoError(t, err)
		require.Equal(t, []string{id(3), id(5)}, first)
		guardiansAdd(ctx, t, db, id(1), id(2))
		next, err := guardians.Children(ctx, id(1), first[1], 2)
		require.NoError(t, err)
		assert.Equal(t, []string{id(7)}, next, "nobody is seen twice")
	})

	t.Run("another project's", func(t *testing.T) {
		got, err := guardians.Children(elsewhere, id(1), "", 10)
		require.NoError(t, err)
		assert.Equal(t, []string{id(6)}, got)
	})
}

func TestGuardiansOf(t *testing.T) {
	t.Parallel()
	db, ctx, elsewhere, ids := guardiansFamily(t)
	guardians := store.NewGuardians(db)
	for name, tc := range map[string]struct {
		ctx          context.Context
		child, after string
		limit        int
		want         []string
	}{
		"none":                  {ctx, ids[4], "", 10, []string{}},
		"two":                   {ctx, ids[2], "", 10, []string{ids[0], ids[1]}},
		"one":                   {ctx, ids[3], "", 10, []string{ids[0]}},
		"from the middle":       {ctx, ids[2], ids[0], 10, []string{ids[1]}},
		"the limit":             {ctx, ids[2], "", 1, []string{ids[0]}},
		"nobody's child":        {ctx, "nobody", "", 10, []string{}},
		"in the other project":  {elsewhere, ids[4], "", 10, []string{ids[1]}},
		"unknown to that other": {elsewhere, ids[2], "", 10, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := guardians.Of(tc.ctx, tc.child, tc.after, tc.limit)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestGuardiansAmong(t *testing.T) {
	t.Parallel()
	db, ctx, elsewhere, ids := guardiansFamily(t)
	guardians := store.NewGuardians(db)

	got, err := guardians.Among(ctx, ids...)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{ids[2], ids[3]}, got, "the one with two guardians is there once")

	got, err = guardians.Among(ctx, ids[2], ids[2])
	require.NoError(t, err)
	assert.Equal(t, []string{ids[2]}, got)

	got, err = guardians.Among(elsewhere, ids...)
	require.NoError(t, err)
	assert.Equal(t, []string{ids[4]}, got)

	over, cancel := context.WithCancel(ctx)
	cancel()
	got, err = guardians.Among(over)
	require.NoError(t, err, "nobody asked for is no statement")
	assert.Empty(t, got)
}

func TestGuardiansAddDeletion(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	guardians := store.NewGuardians(db)
	alice, bob := heldAccounts(ctx, t, db)
	kept := func() []int64 {
		t.Helper()
		at, err := store.All[int64](ctx, db, `
			SELECT completed_at_ms FROM guardian_deletion_receipts
			WHERE project_id = $1 AND guardian_user_id = $2 AND child_user_id = $3`, identity.ProjectOf(ctx).ID, alice.id, bob.id)
		require.NoError(t, err)
		return at
	}

	undone := errors.New("undone")
	require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
		if err := guardians.AddDeletion(ctx, alice.id, bob.id, guardiansNow); err != nil {
			return err
		}
		return undone
	}), undone)
	assert.Empty(t, kept(), "a deletion that was undone leaves none")

	require.NoError(t, guardians.AddDeletion(ctx, alice.id, bob.id, guardiansNow))
	assert.Equal(t, []int64{guardiansNow}, kept())
	require.Error(t, guardians.AddDeletion(ctx, alice.id, bob.id, guardiansNow+1))

	_, err := db.Exec(ctx, `DELETE FROM users WHERE project_id = $1 AND id = ANY($2)`, identity.ProjectOf(ctx).ID, []string{alice.id, bob.id})
	require.NoError(t, err)
	assert.Equal(t, []int64{guardiansNow}, kept(), "it outlives both accounts")
}

func TestGuardiansDeleted(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	guardians := store.NewGuardians(db)
	require.NoError(t, guardians.AddDeletion(ctx, "pat", "robin", guardiansNow))
	for name, tc := range map[string]struct {
		ctx             context.Context
		guardian, child string
		want            bool
	}{
		"they did":             {ctx, "pat", "robin", true},
		"another guardian did": {ctx, "sam", "robin", false},
		"nobody did":           {ctx, "pat", "kim", false},
		"in another project":   {elsewhere, "pat", "robin", false},
	} {
		t.Run(name, func(t *testing.T) {
			deleted, err := guardians.Deleted(tc.ctx, tc.guardian, tc.child)
			require.NoError(t, err)
			assert.Equal(t, tc.want, deleted)
		})
	}
}
