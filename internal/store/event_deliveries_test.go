package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// newsID is the id of an event of the project of ctx. An id is taken by one event in the whole database.
func newsID(ctx context.Context, name string) string { return identity.ProjectOf(ctx).ID + "/" + name }

// newsListener adds a listener to the project of ctx that wants the given types, and every type where there are none.
func newsListener(ctx context.Context, t *testing.T, db *store.DB, id string, types ...string) {
	t.Helper()
	_, err := db.Exec(ctx, `
		INSERT INTO project_webhook_subscriptions (project_id, id, url, event_types, secret_enc, created_at_ms, secret_set_at_ms)
		VALUES ($1, $2, 'https://example.com/listener', $3, 'sealed', 1, 1)`,
		identity.ProjectOf(ctx).ID, id, append([]string{}, types...))
	require.NoError(t, err)
}

// newsRow is a row of event_deliveries.
type newsRow struct {
	EventID        string          `db:"event_id"`
	SubscriptionID string          `db:"subscription_id"`
	ProjectID      string          `db:"project_id"`
	Payload        json.RawMessage `db:"payload"`
	CreatedAtMs    int64           `db:"created_at_ms"`
	NextTryAtMs    int64           `db:"next_try_at_ms"`
	Tries          int32           `db:"tries"`
	DeliveredAtMs  int64           `db:"delivered_at_ms"`
}

// newsWaits is an event of the project of ctx that waits for a listener since atMs.
func newsWaits(ctx context.Context, name, listener string, atMs int64) newsRow {
	return newsRow{
		EventID: newsID(ctx, name), SubscriptionID: listener, ProjectID: identity.ProjectOf(ctx).ID,
		Payload: json.RawMessage(`{}`), CreatedAtMs: atMs, NextTryAtMs: atMs,
	}
}

// newsTaken is one that its listener took at atMs.
func newsTaken(ctx context.Context, name, listener string, atMs int64) newsRow {
	row := newsWaits(ctx, name, listener, 1)
	row.Tries, row.DeliveredAtMs = 1, atMs
	return row
}

func newsAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...newsRow) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "event_deliveries", rows...))
}

// newsRows returns what the project of ctx has in the table, by event and listener.
func newsRows(ctx context.Context, t *testing.T, db *store.DB) []newsRow {
	t.Helper()
	rows, err := store.All[newsRow](ctx, db, `
		SELECT `+store.Columns[newsRow]()+`
		FROM event_deliveries
		WHERE project_id = $1
		ORDER BY event_id, subscription_id`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

// newsLeft returns the events of newsRows.
func newsLeft(ctx context.Context, t *testing.T, db *store.DB) []string {
	t.Helper()
	ids := []string{}
	for _, row := range newsRows(ctx, t, db) {
		ids = append(ids, row.EventID)
	}
	return ids
}

func newsClaimed(list []store.DueDelivery) []string {
	ids := make([]string, len(list))
	for i, d := range list {
		ids[i] = d.EventID
	}
	return ids
}

func TestEventDeliveriesKeep(t *testing.T) {
	t.Parallel()
	joined := func(ctx context.Context) store.NewEvent {
		return store.NewEvent{ID: newsID(ctx, "joined"), Type: "member.joined", Payload: []byte(`{"type":"member.joined","count":2}`), AtMs: 1000}
	}
	merged := func(ctx context.Context) store.NewEvent {
		return store.NewEvent{ID: newsID(ctx, "merged"), Type: "user.merged", Payload: []byte(`{"type":"user.merged"}`), AtMs: 2000}
	}

	t.Run("each listener gets the types it wants", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		newsListener(ctx, t, db, "domains", "domain.verified")
		newsListener(ctx, t, db, "people", "member.removed", "member.joined")
		newsListener(storetest.Project(t, db), t, db, "elsewhere")

		n, err := store.NewEventDeliveries(db).Keep(ctx, []store.NewEvent{joined(ctx), merged(ctx)})
		require.NoError(t, err)
		assert.Equal(t, 3, n)

		rows := newsRows(ctx, t, db)
		require.Len(t, rows, 3)
		assert.JSONEq(t, `{"type":"member.joined","count":2}`, string(rows[0].Payload))
		assert.JSONEq(t, `{"type":"user.merged"}`, string(rows[2].Payload))
		for i := range rows {
			rows[i].Payload = json.RawMessage(`{}`)
		}
		assert.Equal(t, []newsRow{
			newsWaits(ctx, "joined", "all", 1000), newsWaits(ctx, "joined", "people", 1000), newsWaits(ctx, "merged", "all", 2000),
		}, rows)
	})

	t.Run("nobody listens", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(storetest.Project(t, db), t, db, "elsewhere")
		n, err := store.NewEventDeliveries(db).Keep(ctx, []store.NewEvent{joined(ctx)})
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.Empty(t, newsRows(ctx, t, db))
	})

	t.Run("no events", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		n, err := store.NewEventDeliveries(db).Keep(ctx, nil)
		require.NoError(t, err)
		assert.Zero(t, n)
	})

	t.Run("one id twice is one row for a listener", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		deliveries := store.NewEventDeliveries(db)
		newsListener(ctx, t, db, "all")
		n, err := deliveries.Keep(ctx, []store.NewEvent{joined(ctx), joined(ctx)})
		require.NoError(t, err)
		assert.Equal(t, 1, n, "in one call")

		again := joined(ctx)
		again.AtMs = 9000
		n, err = deliveries.Keep(ctx, []store.NewEvent{again, merged(ctx)})
		require.NoError(t, err)
		assert.Equal(t, 1, n, "in a second one, where only the other event is new")
		rows := newsRows(ctx, t, db)
		require.Len(t, rows, 2)
		assert.Equal(t, int64(1000), rows[0].NextTryAtMs, "the first one stays as it was")
	})

	t.Run("undone with its transaction", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		newsListener(ctx, t, db, "all")
		require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
			n, err := store.NewEventDeliveries(db).Keep(ctx, []store.NewEvent{joined(ctx)})
			require.NoError(t, err)
			assert.Equal(t, 1, n)
			return errMine
		}), errMine)
		assert.Empty(t, newsRows(ctx, t, db))
	})
}

func TestEventDeliveriesClaim(t *testing.T) {
	t.Parallel()

	t.Run("what is due, the oldest first", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		other := storetest.Project(t, db)
		deliveries := store.NewEventDeliveries(db)
		first := newsWaits(ctx, "b", "one", 500)
		first.Payload = json.RawMessage(`{"type":"member.joined"}`)
		newsAdd(ctx, t, db, first, newsWaits(ctx, "a", "one", 1000), newsWaits(ctx, "a", "two", 1000),
			newsWaits(ctx, "later", "one", 1001), newsTaken(ctx, "taken", "one", 400))
		newsAdd(other, t, db, newsWaits(other, "a", "one", 500))

		got, err := deliveries.Claim(ctx, 1000, 6000, 10)
		require.NoError(t, err)
		require.Len(t, got, 3)
		assert.JSONEq(t, `{"type":"member.joined"}`, string(got[0].Payload))
		for i := range got {
			got[i].Payload = nil
		}
		assert.Equal(t, []store.DueDelivery{
			{EventID: newsID(ctx, "b"), SubscriptionID: "one", CreatedAtMs: 500, Tries: 1},
			{EventID: newsID(ctx, "a"), SubscriptionID: "one", CreatedAtMs: 1000, Tries: 1},
			{EventID: newsID(ctx, "a"), SubscriptionID: "two", CreatedAtMs: 1000, Tries: 1},
		}, got)

		got, err = deliveries.Claim(ctx, 1000, 6000, 10)
		require.NoError(t, err)
		assert.Empty(t, got, "they are taken until 6000")

		got, err = deliveries.Claim(ctx, 6000, 9000, 10)
		require.NoError(t, err)
		assert.Equal(t, []string{newsID(ctx, "later"), newsID(ctx, "a"), newsID(ctx, "a"), newsID(ctx, "b")}, newsClaimed(got),
			"whoever took them did not answer, so they are due again")
		assert.Equal(t, int32(2), got[1].Tries)

		assert.Equal(t, int64(500), newsRows(other, t, db)[0].NextTryAtMs, "another project's is left alone")
	})

	t.Run("no more than the limit", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		deliveries := store.NewEventDeliveries(db)
		newsAdd(ctx, t, db, newsWaits(ctx, "c", "one", 3), newsWaits(ctx, "a", "one", 1), newsWaits(ctx, "b", "one", 2))
		got, err := deliveries.Claim(ctx, 10, 20, 2)
		require.NoError(t, err)
		assert.Equal(t, []string{newsID(ctx, "a"), newsID(ctx, "b")}, newsClaimed(got))
		got, err = deliveries.Claim(ctx, 10, 20, 2)
		require.NoError(t, err)
		assert.Equal(t, []string{newsID(ctx, "c")}, newsClaimed(got))
	})

	t.Run("two servers share what is due", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 2 })
		deliveries := store.NewEventDeliveries(db)
		newsAdd(ctx, t, db, newsWaits(ctx, "a", "one", 1), newsWaits(ctx, "b", "one", 2), newsWaits(ctx, "c", "one", 3))
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		require.NoError(t, db.InTx(ctx, func(first context.Context) error {
			mine, err := deliveries.Claim(first, 10, 20, 2)
			require.NoError(t, err)
			assert.Equal(t, []string{newsID(ctx, "a"), newsID(ctx, "b")}, newsClaimed(mine))
			return db.InTx(ctx, func(second context.Context) error {
				theirs, err := deliveries.Claim(second, 10, 20, 2)
				require.NoError(t, err, "it does not wait for the first")
				assert.Equal(t, []string{newsID(ctx, "c")}, newsClaimed(theirs))
				return nil
			})
		}))
	})
}

func TestEventDeliveriesTaken(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	deliveries := store.NewEventDeliveries(db)
	newsAdd(ctx, t, db, newsWaits(ctx, "a", "one", 1), newsWaits(ctx, "a", "two", 1))

	require.NoError(t, deliveries.Taken(ctx, newsID(ctx, "a"), "one", 50))
	require.NoError(t, deliveries.Taken(ctx, newsID(ctx, "a"), "one", 90))
	rows := newsRows(ctx, t, db)
	assert.Equal(t, int64(50), rows[0].DeliveredAtMs, "the first time stays")
	assert.Zero(t, rows[1].DeliveredAtMs, "the other listener has not taken it")

	require.NoError(t, deliveries.Taken(ctx, newsID(ctx, "gone"), "one", 50))
	require.NoError(t, deliveries.Taken(storetest.Project(t, db), newsID(ctx, "a"), "two", 50))
	assert.Zero(t, newsRows(ctx, t, db)[1].DeliveredAtMs, "another project marks nothing here")
}

func TestEventDeliveriesAgain(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		row  func(row *newsRow)
		want int64
	}{
		{"it is tried later", func(*newsRow) {}, 900},
		{"it was taken meanwhile", func(row *newsRow) { row.DeliveredAtMs = 80 }, 100},
		{"another server has tried it meanwhile", func(row *newsRow) { row.Tries = 3 }, 100},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			row := newsWaits(ctx, "a", "one", 100)
			row.Tries = 2
			c.row(&row)
			newsAdd(ctx, t, db, row, newsWaits(ctx, "a", "two", 100))
			claimed := store.DueDelivery{EventID: row.EventID, SubscriptionID: "one", Tries: 2}
			require.NoError(t, store.NewEventDeliveries(db).Again(ctx, claimed, 900))
			rows := newsRows(ctx, t, db)
			assert.Equal(t, c.want, rows[0].NextTryAtMs)
			assert.Equal(t, int64(100), rows[1].NextTryAtMs, "another listener's stays")
		})
	}
}

func TestEventDeliveriesDrop(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	deliveries := store.NewEventDeliveries(db)
	newsAdd(ctx, t, db, newsWaits(ctx, "a", "one", 1), newsWaits(ctx, "b", "one", 9000), newsTaken(ctx, "c", "one", 5),
		newsWaits(ctx, "d", "two", 1))
	newsAdd(other, t, db, newsWaits(other, "a", "one", 1))

	n, err := deliveries.Drop(ctx, "one")
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, []string{newsID(ctx, "c"), newsID(ctx, "d")}, newsLeft(ctx, t, db), "what it took stays, and what is another's")
	assert.Len(t, newsRows(other, t, db), 1)

	n, err = deliveries.Drop(ctx, "one")
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestEventDeliveriesOldest(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	deliveries := store.NewEventDeliveries(db)
	oldest := func() int64 {
		at, err := deliveries.Oldest(ctx)
		require.NoError(t, err)
		return at
	}
	newsAdd(other, t, db, newsWaits(other, "a", "one", 10))
	assert.Zero(t, oldest(), "nothing waits")

	newsAdd(ctx, t, db, newsTaken(ctx, "taken", "one", 5))
	assert.Zero(t, oldest(), "all is taken")

	waits := newsWaits(ctx, "b", "one", 200)
	waits.NextTryAtMs = 90_000
	newsAdd(ctx, t, db, newsWaits(ctx, "a", "one", 300), waits)
	assert.Equal(t, int64(200), oldest(), "the older one, though it is tried last")
}

func TestEventDeliveriesDeleteTaken(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	deliveries := store.NewEventDeliveries(db)
	newsAdd(ctx, t, db, newsTaken(ctx, "a", "one", 10), newsTaken(ctx, "b", "one", 20), newsTaken(ctx, "c", "one", 30),
		newsTaken(ctx, "d", "one", 40), newsWaits(ctx, "e", "one", 1))
	newsAdd(other, t, db, newsTaken(other, "a", "one", 10))

	n, err := deliveries.DeleteTaken(ctx, 40, 2)
	require.NoError(t, err)
	assert.Equal(t, 2, n, "no more than the limit")
	n, err = deliveries.DeleteTaken(ctx, 40, 2)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	n, err = deliveries.DeleteTaken(ctx, 40, 2)
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Equal(t, []string{newsID(ctx, "d"), newsID(ctx, "e")}, newsLeft(ctx, t, db),
		"one taken at that very moment stays, and one that waits, however old")
	assert.Len(t, newsRows(other, t, db), 1)
}

func TestEventDeliveriesUsers(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	deliveries := store.NewEventDeliveries(db)
	storetest.Accounts(ctx, t, db, 5)
	storetest.Accounts(other, t, db, 1)
	id := func(n int) string { return storetest.AccountID(ctx, n) }
	asMain := func(row *identity.Identifier) { row.IsMain = true }
	unproved := func(row *identity.Identifier) { row.State, row.ProvedAtMs = identity.IdentifierUnproved, 0 }

	namesAdd(ctx, t, db,
		namesRow(ctx, 1, identity.KindEmail, "alice@home.example", asMain),
		namesRow(ctx, 1, identity.KindEmail, "alice@acme.example"),
		namesRow(ctx, 2, identity.KindEmail, "alice@old.example", namesTakenBack("", 5)),
		namesRow(ctx, 3, identity.KindEmail, "carol@home.example", asMain, unproved),
		namesRow(ctx, 4, identity.KindPhone, "+15550100", asMain),
		namesRow(ctx, 4, identity.KindEmail, "dave@acme.example"),
	)
	project := identity.ProjectOf(ctx).ID
	_, err := db.Exec(ctx, `UPDATE users SET merged_into_user_id = $3 WHERE project_id = $1 AND id = $2`, project, id(2), id(1))
	require.NoError(t, err)
	robot := newsID(ctx, "robot")
	_, err = db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, identity_kind, owner_user_id, pending_owner_user_id, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Build robot', 'non_human', $3, $4, 1, 1)`, robot, project, id(1), id(3))
	require.NoError(t, err)

	users, err := deliveries.Users(ctx, []string{id(1), id(2), id(3), id(4), id(5), robot, storetest.AccountID(other, 1), "nobody", id(1)})
	require.NoError(t, err)
	assert.Equal(t, map[string]store.EventUser{
		id(1): {ID: id(1), Email: "alice@home.example", EmailVerified: true, Name: "Person 1", Status: "active"},
		id(2): {ID: id(2), Name: "Person 2", Status: "active", MergedIntoUserID: id(1)},
		id(3): {ID: id(3), Email: "carol@home.example", Name: "Person 3", Status: "active"},
		id(4): {ID: id(4), Name: "Person 4", Status: "active"},
		id(5): {ID: id(5), Name: "Person 5", Status: "active"},
		robot: {ID: robot, Name: "Build robot", Status: "active", Kind: "non_human", OwnerUserID: id(1), PendingOwnerUserID: id(3)},
	}, users)

	users, err = deliveries.Users(ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, users)

	require.ErrorIs(t, db.InTx(ctx, func(ctx context.Context) error {
		_, err := db.Exec(ctx, `UPDATE users SET name = 'Alice' WHERE project_id = $1 AND id = $2`, project, id(1))
		require.NoError(t, err)
		users, err := deliveries.Users(ctx, []string{id(1)})
		require.NoError(t, err)
		assert.Equal(t, "Alice", users[id(1)].Name, "a change of the same transaction is seen")
		return errMine
	}), errMine)
}
