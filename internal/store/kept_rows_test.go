package store_test

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// keptTable is one of the tables KeptRows sweeps.
type keptTable struct {
	drop func(k *store.KeptRows) func(ctx context.Context, beforeMs int64, limit int) (int, error)
	// add writes a row that is over at a time.
	add string
	ids string
}

// keptTables are all of them. $1 is the project, $2 the row and $3 its time.
var keptTables = map[string]keptTable{
	"redemptions": {
		drop: func(k *store.KeptRows) func(context.Context, int64, int) (int, error) { return k.DropRedemptions },
		add: `INSERT INTO native_token_redemptions (id, project_id, replay_key, expires_at_ms, created_at_ms)
			VALUES ($1::text || '/' || $2::text, $1, $2, $3, 1)`,
		ids: `SELECT replay_key FROM native_token_redemptions WHERE project_id = $1 ORDER BY 1`,
	},
	"challenges": {
		drop: func(k *store.KeptRows) func(context.Context, int64, int) (int, error) { return k.DropChallenges },
		add: `INSERT INTO assurance_challenges (id, project_id, challenge, expires_at_ms, created_at_ms)
			VALUES ($1::text || '/' || $2::text, $1, $2, $3, 1)`,
		ids: `SELECT challenge FROM assurance_challenges WHERE project_id = $1 ORDER BY 1`,
	},
	"devices": {
		drop: func(k *store.KeptRows) func(context.Context, int64, int) (int, error) { return k.DropDevices },
		add: `INSERT INTO attested_devices (id, project_id, platform, key_id, public_key_spki, created_at_ms, last_used_at_ms)
			VALUES ($1::text || '/' || $2::text, $1, 'ios', $2, 'spki', 1, $3)`,
		ids: `SELECT key_id FROM attested_devices WHERE project_id = $1 ORDER BY 1`,
	},
}

// keptAdd writes rows of a table, each by its name with its time.
func keptAdd(ctx context.Context, t *testing.T, db *store.DB, table keptTable, rows map[string]int64) {
	t.Helper()
	for id, atMs := range rows {
		adminExec(ctx, t, db, table.add, id, atMs)
	}
}

func keptLeft(ctx context.Context, t *testing.T, db *store.DB, table keptTable) []string {
	t.Helper()
	left, err := store.All[string](ctx, db, table.ids, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return left
}

func TestKeptRows(t *testing.T) {
	t.Parallel()
	for name, table := range keptTables {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			drop, other := table.drop(store.NewKeptRows(db)), storetest.Project(t, db)
			keptAdd(ctx, t, db, table, map[string]int64{"a": 100, "b": 200, "c": 300, "d": 400, "e": 500})
			keptAdd(other, t, db, table, map[string]int64{"a": 100})

			gone, err := drop(ctx, 400, 2)
			require.NoError(t, err)
			assert.Equal(t, 2, gone)
			assert.Equal(t, []string{"c", "d", "e"}, keptLeft(ctx, t, db, table), "the oldest first, and no more than asked")

			gone, err = drop(ctx, 400, 2)
			require.NoError(t, err)
			assert.Equal(t, 1, gone)
			assert.Equal(t, []string{"d", "e"}, keptLeft(ctx, t, db, table), "one that is over at that very time stays")

			gone, err = drop(ctx, 400, 2)
			require.NoError(t, err)
			assert.Zero(t, gone)
			assert.Equal(t, []string{"a"}, keptLeft(other, t, db, table), "another project's rows are not touched")
		})
	}
}

func TestKeptRowsTwoSweepsAtOnce(t *testing.T) {
	t.Parallel()
	for name, table := range keptTables {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			drop := table.drop(store.NewKeptRows(db))
			keptAdd(ctx, t, db, table, map[string]int64{"a": 1, "b": 2, "c": 3, "d": 4, "e": 5, "f": 6})

			var both sync.WaitGroup
			barrier := make(chan struct{})
			gone, failed := make([]int, 2), make([]error, 2)
			for i := range gone {
				both.Go(func() {
					<-barrier
					gone[i], failed[i] = drop(ctx, 100, 3)
				})
			}
			close(barrier)
			both.Wait()
			require.NoError(t, failed[0])
			require.NoError(t, failed[1])

			// One that comes while the other holds its rows takes the next ones, and neither counts a row of the other.
			assert.Equal(t, 6-gone[0]-gone[1], len(keptLeft(ctx, t, db, table)))
		})
	}
}

func TestKeptRowsSaysWhatFailed(t *testing.T) {
	t.Parallel()
	for name, table := range keptTables {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			over, end := context.WithCancel(ctx)
			end()
			gone, err := table.drop(store.NewKeptRows(db))(over, 100, 3)
			require.ErrorIs(t, err, context.Canceled)
			assert.Zero(t, gone)
		})
	}
}
