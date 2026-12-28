package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// waitingDelivery writes one event for a listener of the project of ctx, and returns the event's id.
func waitingDelivery(ctx context.Context, t *testing.T, db *store.DB, listener string, nextTryAtMs, deliveredAtMs int64) string {
	t.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `
		INSERT INTO event_deliveries (event_id, subscription_id, project_id, payload, created_at_ms, next_try_at_ms, tries, delivered_at_ms)
		VALUES ($1, $2, $3, '{}', 1000, $4, 1, $5)`,
		id, listener, identity.ProjectOf(ctx).ID, nextTryAtMs, deliveredAtMs)
	require.NoError(t, err)
	return id
}

func TestEventDeliveriesWaiting(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	deliveries := store.NewEventDeliveries(db)

	n, err := deliveries.Waiting(ctx)
	require.NoError(t, err)
	assert.Zero(t, n, "none")

	waitingDelivery(ctx, t, db, "one", 1000, 0)
	waitingDelivery(ctx, t, db, "two", 9_000_000_000_000, 0)
	waitingDelivery(ctx, t, db, "one", 1000, 2000)
	waitingDelivery(storetest.Project(t, db), t, db, "one", 1000, 0)
	n, err = deliveries.Waiting(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, n, "the one due and the one that is tried later, not the one taken nor the other project's")

	_, err = deliveries.Waiting(t.Context())
	require.ErrorIs(t, err, store.ErrNoProject)
}

func TestEventDeliveriesPutOff(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	deliveries := store.NewEventDeliveries(db)
	rows := []struct {
		name    string
		id      string
		wantsAt int64
	}{
		{"due before", waitingDelivery(ctx, t, db, "one", 1000, 0), 9000},
		{"due just now", waitingDelivery(ctx, t, db, "one", 5000, 0), 9000},
		{"being sent, or tried later", waitingDelivery(ctx, t, db, "one", 5001, 0), 5001},
		{"taken", waitingDelivery(ctx, t, db, "one", 1000, 2000), 1000},
		{"another listener's", waitingDelivery(ctx, t, db, "two", 1000, 0), 1000},
		{"another project's", waitingDelivery(other, t, db, "one", 1000, 0), 1000},
	}

	require.NoError(t, deliveries.PutOff(ctx, "one", 5000, 9000))

	at := map[string]int64{}
	for _, project := range []context.Context{ctx, other} {
		got, err := db.Query(project, `SELECT event_id, next_try_at_ms FROM event_deliveries WHERE project_id = $1`, identity.ProjectOf(project).ID)
		require.NoError(t, err)
		var id string
		var next int64
		_, err = pgx.ForEachRow(got, []any{&id, &next}, func() error {
			at[id] = next
			return nil
		})
		require.NoError(t, err)
	}
	for _, row := range rows {
		assert.Equal(t, row.wantsAt, at[row.id], row.name)
	}

	require.ErrorIs(t, deliveries.PutOff(t.Context(), "one", 5000, 9000), store.ErrNoProject)
}
