package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// onceRow is what Alice's call to make a tenant writes first, with the id "one".
func onceRow(ctx context.Context) store.ClientRequest {
	return store.ClientRequest{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: "alice", Procedure: "CreateTenant", ClientRequestID: "one",
		RequestDigest: "digest", CreatedAtMs: 1000,
	}
}

func onceBegun(ctx context.Context, t *testing.T, requests *store.ClientRequests, rows ...store.ClientRequest) {
	t.Helper()
	for _, row := range rows {
		first, err := requests.Begin(ctx, row)
		require.NoError(t, err)
		require.True(t, first)
	}
}

// onceIDs are the ids of the requests of the project of ctx that are kept, the oldest first.
func onceIDs(ctx context.Context, t *testing.T, db *store.DB) []string {
	t.Helper()
	ids, err := store.All[string](ctx, db, `
		SELECT client_request_id FROM client_requests WHERE project_id = $1 ORDER BY created_at_ms, client_request_id`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return ids
}

// onceWaits says whether anybody waits for the transaction holder is inside of.
func onceWaits(holder, ctx context.Context, db *store.DB) (waits bool, err error) {
	var pid int32
	if err := db.QueryRow(holder, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		return false, err
	}
	err = db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
	return waits, err
}

func TestClientRequestsBegin(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	requests := store.NewClientRequests(db)
	onceBegun(ctx, t, requests, onceRow(ctx))

	t.Run("it has no result yet", func(t *testing.T) {
		kept, err := requests.Get(ctx, "alice", "CreateTenant", "one")
		require.NoError(t, err)
		require.NotNil(t, kept)
		assert.Empty(t, kept.ResultID)
		assert.JSONEq(t, `{}`, string(kept.Result))
	})

	t.Run("again", func(t *testing.T) {
		again := onceRow(ctx)
		again.RequestDigest, again.CreatedAtMs = "another", 2000
		first, err := requests.Begin(ctx, again)
		require.NoError(t, err)
		assert.False(t, first)
		kept, err := requests.Get(ctx, "alice", "CreateTenant", "one")
		require.NoError(t, err)
		assert.Equal(t, "digest", kept.RequestDigest, "the first one stays as it was")
		assert.EqualValues(t, 1000, kept.CreatedAtMs)
	})

	elsewhere := storetest.Project(t, db)
	for name, test := range map[string]struct {
		ctx    context.Context
		change func(row *store.ClientRequest)
	}{
		"another caller with the same id":  {ctx, func(row *store.ClientRequest) { row.UserID = "bob" }},
		"another call with the same id":    {ctx, func(row *store.ClientRequest) { row.Procedure = "TakeBackAddress" }},
		"another project with the same id": {elsewhere, func(*store.ClientRequest) {}},
		"an id that differs in its case":   {ctx, func(row *store.ClientRequest) { row.ClientRequestID = "One" }},
	} {
		t.Run(name, func(t *testing.T) {
			row := onceRow(test.ctx)
			test.change(&row)
			first, err := requests.Begin(test.ctx, row)
			require.NoError(t, err)
			assert.True(t, first)
		})
	}
}

func TestClientRequestsBeginWaitsForTheFirst(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, func(c *pgxpool.Config) { c.MaxConns = 3 }) // One for each transaction and one to look.
	requests := store.NewClientRequests(db)

	errUndone := errors.New("the call failed")
	for _, test := range []struct {
		name  string
		first error // how the first transaction ends
		want  bool
	}{
		{name: "the first commits", want: false},
		{name: "the first is undone", first: errUndone, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			type answer struct {
				first bool
				err   error
			}
			row := onceRow(ctx)
			row.ClientRequestID = test.name
			second := make(chan answer, 1)
			err := db.InTx(ctx, func(inside context.Context) error {
				first, err := requests.Begin(inside, row)
				if err != nil {
					return err
				}
				assert.True(t, first)
				go func() {
					first, err := requests.Begin(ctx, row)
					second <- answer{first, err}
				}()
				for waits := false; !waits && len(second) == 0; {
					if waits, err = onceWaits(inside, ctx, db); err != nil {
						return err
					}
				}
				assert.Empty(t, second, "it waits for the first")
				return test.first
			})
			require.ErrorIs(t, err, test.first)
			got := <-second
			require.NoError(t, got.err)
			assert.Equal(t, test.want, got.first)
		})
	}
}

func TestClientRequestsFinish(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	requests := store.NewClientRequests(db)
	beside := onceRow(ctx)
	beside.UserID = "bob"
	onceBegun(ctx, t, requests, beside)

	for name, test := range map[string]struct {
		resultID   string
		result     json.RawMessage
		wantResult string
	}{
		"an id":    {resultID: "acme", wantResult: `{}`},
		"a result": {result: json.RawMessage(`{"sessions_ended": 2}`), wantResult: `{"sessions_ended": 2}`},
	} {
		t.Run(name, func(t *testing.T) {
			row := onceRow(ctx)
			row.ClientRequestID = name
			onceBegun(ctx, t, requests, row)
			row.ResultID, row.Result = test.resultID, test.result
			require.NoError(t, requests.Finish(ctx, row))

			kept, err := requests.Get(ctx, row.UserID, row.Procedure, name)
			require.NoError(t, err)
			require.NotNil(t, kept)
			assert.Equal(t, test.resultID, kept.ResultID)
			assert.JSONEq(t, test.wantResult, string(kept.Result))
			assert.Equal(t, "digest", kept.RequestDigest)
		})
	}

	t.Run("no such row", func(t *testing.T) {
		row := onceRow(ctx)
		row.ClientRequestID = "never begun"
		require.Error(t, requests.Finish(ctx, row))
		assert.NotContains(t, onceIDs(ctx, t, db), "never begun")
	})

	kept, err := requests.Get(ctx, "bob", "CreateTenant", "one")
	require.NoError(t, err)
	require.NotNil(t, kept)
	assert.Empty(t, kept.ResultID, "nobody else's row changed")
}

func TestClientRequestsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	requests := store.NewClientRequests(db)
	row := onceRow(ctx)
	onceBegun(ctx, t, requests, row)
	elsewhere := storetest.Project(t, db)

	t.Run("there", func(t *testing.T) {
		kept, err := requests.Get(ctx, "alice", "CreateTenant", "one")
		require.NoError(t, err)
		row.Result = json.RawMessage(`{}`)
		assert.Equal(t, &row, kept)
	})
	for name, test := range map[string]struct {
		ctx                      context.Context
		user, procedure, request string
	}{
		"none":              {ctx, "alice", "CreateTenant", "two"},
		"another caller's":  {ctx, "bob", "CreateTenant", "one"},
		"another call's":    {ctx, "alice", "TakeBackAddress", "one"},
		"another project's": {elsewhere, "alice", "CreateTenant", "one"},
	} {
		t.Run(name, func(t *testing.T) {
			kept, err := requests.Get(test.ctx, test.user, test.procedure, test.request)
			require.NoError(t, err)
			assert.Nil(t, kept)
		})
	}
}

func TestClientRequestsDeleteBefore(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	requests := store.NewClientRequests(db)
	elsewhere := storetest.Project(t, db)
	old := onceRow(elsewhere)
	old.CreatedAtMs = 1
	onceBegun(elsewhere, t, requests, old)
	for id, atMs := range map[string]int64{"a": 1000, "b": 1001, "c": 1999, "d": 2000, "e": 2001} {
		row := onceRow(ctx)
		row.ClientRequestID, row.CreatedAtMs = id, atMs
		onceBegun(ctx, t, requests, row)
	}

	for _, step := range []struct {
		name    string
		limit   int
		deleted int
		left    []string
	}{
		{"the oldest first, no more than the limit", 2, 2, []string{"c", "d", "e"}},
		{"those before the time and no other", 2, 1, []string{"d", "e"}},
		{"none is left", 2, 0, []string{"d", "e"}},
	} {
		deleted, err := requests.DeleteBefore(ctx, 2000, step.limit)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.deleted, deleted, step.name)
		assert.Equal(t, step.left, onceIDs(ctx, t, db), step.name)
	}
	assert.Equal(t, []string{"one"}, onceIDs(elsewhere, t, db), "another project's stays")
}
