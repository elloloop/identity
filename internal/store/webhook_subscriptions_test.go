package store_test

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// listenerMost is how many listeners a project may have in these tests.
const listenerMost = 16

// listenerConns is for a test in which one transaction waits for another: it needs a connection for each and one to look,
// whatever other tests hold.
func listenerConns(c *pgxpool.Config) { c.MaxConns = 3 }

func listenerRow(id string, atMs int64) store.WebhookSubscription {
	return store.WebhookSubscription{
		ID: id, URL: "https://acme.example/" + id, EventTypes: []string{"member.joined", "user.created"}, SecretEnc: "sealed",
		CreatedAtMs: atMs, SecretSetAtMs: atMs,
	}
}

func listenerAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...store.WebhookSubscription) {
	t.Helper()
	for _, row := range rows {
		added, err := store.NewWebhookSubscriptions(db).Insert(ctx, row, listenerMost)
		require.NoError(t, err)
		require.True(t, added)
	}
}

// listenerRows are the listeners of the project of ctx, by their ids.
func listenerRows(ctx context.Context, t *testing.T, db *store.DB) []store.WebhookSubscription {
	t.Helper()
	rows, err := store.All[store.WebhookSubscription](ctx, db, `SELECT `+store.Columns[store.WebhookSubscription]()+`
		FROM project_webhook_subscriptions WHERE project_id = $1 ORDER BY id`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

func TestWebhookSubscriptionsInsert(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	listeners := store.NewWebhookSubscriptions(db)

	t.Run("the first, as it was given", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		row := listenerRow("one", 1000)
		row.SecretSetAtMs = 2000
		listenerAdd(ctx, t, db, row)
		assert.Equal(t, []store.WebhookSubscription{row}, listenerRows(ctx, t, db))
	})

	t.Run("one for every type", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		row := listenerRow("one", 1000)
		row.EventTypes = nil
		listenerAdd(ctx, t, db, row)
		rows := listenerRows(ctx, t, db)
		require.Len(t, rows, 1)
		assert.Empty(t, rows[0].EventTypes)
	})

	t.Run("an id that is there", func(t *testing.T) {
		t.Parallel()
		ctx, elsewhere := storetest.Project(t, db), storetest.Project(t, db)
		first, again := listenerRow("one", 1000), listenerRow("one", 2000)
		again.URL, again.SecretEnc = "https://beta.example/one", "another"
		listenerAdd(ctx, t, db, first)
		added, err := listeners.Insert(ctx, again, listenerMost)
		require.NoError(t, err)
		assert.False(t, added)
		assert.Equal(t, []store.WebhookSubscription{first}, listenerRows(ctx, t, db), "the first one stays as it was")

		listenerAdd(elsewhere, t, db, again)
		assert.Equal(t, []store.WebhookSubscription{again}, listenerRows(elsewhere, t, db), "another project may have the id")
	})

	t.Run("the 16th and the 17th", func(t *testing.T) {
		t.Parallel()
		ctx, elsewhere := storetest.Project(t, db), storetest.Project(t, db)
		for i := range listenerMost {
			listenerAdd(ctx, t, db, listenerRow(strconv.Itoa(i+1), 1000))
		}
		added, err := listeners.Insert(ctx, listenerRow("17", 1000), listenerMost)
		require.NoError(t, err)
		assert.False(t, added)
		assert.Len(t, listenerRows(ctx, t, db), listenerMost)

		listenerAdd(elsewhere, t, db, listenerRow("17", 1000)) // Each project has places of its own.

		gone, err := listeners.Delete(ctx, "1")
		require.NoError(t, err)
		require.True(t, gone)
		listenerAdd(ctx, t, db, listenerRow("17", 1000))
	})

	errUndone := errors.New("the call failed")
	for name, test := range map[string]struct {
		first error // how the first transaction ends
		want  bool  // whether the second gets the place
	}{
		"two at once for the last place":                          {want: false},
		"two at once for the last place, and the first is undone": {first: errUndone, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t, listenerConns)
			listeners := store.NewWebhookSubscriptions(db)
			for i := range listenerMost - 1 {
				listenerAdd(ctx, t, db, listenerRow(strconv.Itoa(i+1), 1000))
			}
			type answer struct {
				added bool
				err   error
			}
			second := make(chan answer, 1)
			err := db.InTx(ctx, func(inside context.Context) error {
				added, err := listeners.Insert(inside, listenerRow("first", 1000), listenerMost)
				if err != nil {
					return err
				}
				assert.True(t, added)
				go func() {
					added, err := listeners.Insert(ctx, listenerRow("second", 1000), listenerMost)
					second <- answer{added, err}
				}()
				for !waiting(ctx, t, db, "listeners|"+identity.ProjectOf(ctx).ID) {
					if t.Failed() || len(second) > 0 {
						return errors.New("the second does not wait for the first")
					}
				}
				return test.first
			})
			require.ErrorIs(t, err, test.first)
			got := <-second
			require.NoError(t, got.err)
			assert.Equal(t, test.want, got.added)
			assert.Len(t, listenerRows(ctx, t, db), listenerMost)
		})
	}
}

func TestWebhookSubscriptionsOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	listeners := store.NewWebhookSubscriptions(db)

	none, err := listeners.Of(ctx)
	require.NoError(t, err)
	assert.Empty(t, none)

	newest, second, first := listenerRow("a", 3000), listenerRow("c", 1000), listenerRow("b", 1000)
	listenerAdd(ctx, t, db, newest, second, first)
	listenerAdd(storetest.Project(t, db), t, db, listenerRow("d", 1000))

	got, err := listeners.Of(ctx)
	require.NoError(t, err)
	assert.Equal(t, []store.WebhookSubscription{first, second, newest}, got, "by their age, and by the id at one moment")
}

func TestWebhookSubscriptionsSome(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	listeners := store.NewWebhookSubscriptions(db)
	one, two, three := listenerRow("one", 1000), listenerRow("two", 1000), listenerRow("three", 1000)
	listenerAdd(ctx, t, db, one, two, three)
	elsewhere := storetest.Project(t, db)

	for name, test := range map[string]struct {
		ctx  context.Context
		ids  []string
		want map[string]store.WebhookSubscription
	}{
		"two of three": {ctx, []string{"one", "three"}, map[string]store.WebhookSubscription{"one": one, "three": three}},
		"one that is gone": {
			ctx, []string{"two", "gone"}, map[string]store.WebhookSubscription{"two": two},
		},
		"none asked":        {ctx, nil, map[string]store.WebhookSubscription{}},
		"another project's": {elsewhere, []string{"one", "two", "three"}, map[string]store.WebhookSubscription{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := listeners.Some(test.ctx, test.ids)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestWebhookSubscriptionsSetSecret(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	listeners := store.NewWebhookSubscriptions(db)
	one, two := listenerRow("one", 1000), listenerRow("two", 1000)
	listenerAdd(ctx, t, db, one, two)

	for name, test := range map[string]struct {
		ctx context.Context
		id  string
	}{
		"none":              {ctx, "gone"},
		"another project's": {storetest.Project(t, db), "one"},
	} {
		t.Run(name, func(t *testing.T) {
			row, err := listeners.SetSecret(test.ctx, test.id, "another", 2000)
			require.NoError(t, err)
			assert.Nil(t, row)
			assert.Equal(t, []store.WebhookSubscription{one, two}, listenerRows(ctx, t, db))
		})
	}

	t.Run("replaced", func(t *testing.T) {
		want := one
		want.SecretEnc, want.SecretSetAtMs = "another", 2000
		row, err := listeners.SetSecret(ctx, "one", "another", 2000)
		require.NoError(t, err)
		assert.Equal(t, &want, row)
		assert.Equal(t, []store.WebhookSubscription{want, two}, listenerRows(ctx, t, db))
	})
}

func TestWebhookSubscriptionsDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	listeners := store.NewWebhookSubscriptions(db)
	one, two := listenerRow("one", 1000), listenerRow("two", 1000)
	listenerAdd(ctx, t, db, one, two)

	for _, test := range []struct {
		name string
		ctx  context.Context
		want bool
		left []store.WebhookSubscription
	}{
		{"another project's", storetest.Project(t, db), false, []store.WebhookSubscription{one, two}},
		{"there", ctx, true, []store.WebhookSubscription{two}},
		{"twice", ctx, false, []store.WebhookSubscription{two}},
	} {
		t.Run(test.name, func(t *testing.T) {
			there, err := listeners.Delete(test.ctx, "one")
			require.NoError(t, err)
			assert.Equal(t, test.want, there)
			assert.Equal(t, test.left, listenerRows(ctx, t, db))
		})
	}
}
