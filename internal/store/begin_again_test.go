package store_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

// Two transactions each wait for what the other holds. The database ends one of them, and both do what they were to do,
// once.
func TestInTxBeginsAgain(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	ids := []string{identity.NewID(), identity.NewID()}
	for _, id := range ids {
		_, err := db.Exec(ctx, `INSERT INTO users (id, project_id, name, created_at_ms, updated_at_ms) VALUES ($1, $2, '', 1, 1)`,
			id, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
	}
	var begun atomic.Int32
	var both sync.WaitGroup
	both.Add(2)
	name := func(with string, first, second string) error {
		var holdsOne sync.Once
		return db.InTx(ctx, func(ctx context.Context) error {
			begun.Add(1)
			for i, id := range []string{first, second} {
				if _, err := db.Exec(ctx, `UPDATE users SET name = name || $2 WHERE id = $1`, id, with); err != nil {
					return fmt.Errorf("naming an account: %w", err)
				}
				if i == 0 {
					holdsOne.Do(both.Done)
					both.Wait()
				}
			}
			return nil
		})
	}
	said := make(chan error, 2)
	go func() { said <- name("a", ids[0], ids[1]) }()
	go func() { said <- name("b", ids[1], ids[0]) }()
	require.NoError(t, <-said)
	require.NoError(t, <-said)
	assert.Equal(t, int32(3), begun.Load())
	for _, id := range ids {
		var is string
		require.NoError(t, db.QueryRow(ctx, `SELECT name FROM users WHERE id = $1`, id).Scan(&is))
		assert.Len(t, is, 2)
		assert.Contains(t, is, "a")
		assert.Contains(t, is, "b")
	}
}

func TestInTxBeginsAgainNoMoreThanItMay(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	met := fmt.Errorf("locking an account: %w", &pgconn.PgError{Code: "40P01"})
	fault := errors.New("it cannot be read")
	for name, tt := range map[string]struct {
		each  []error // what the times come to, one after the other. What is not said comes to nothing.
		times int
		want  error
	}{
		"it meets nobody":               {times: 1},
		"it meets another one":          {each: []error{met}, times: 2},
		"it meets another one twice":    {each: []error{met, met}, times: 3},
		"it goes on meeting others":     {each: []error{met, met, met, met}, times: 3, want: met},
		"something else is wrong":       {each: []error{fault}, times: 1, want: fault},
		"something else is wrong later": {each: []error{met, fault}, times: 2, want: fault},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The one inside is not begun again by itself: what the outer one holds would still be held.
			for within, run := range map[string]func(do func(ctx context.Context) error) error{
				"alone": func(do func(ctx context.Context) error) error { return db.InTx(ctx, do) },
				"inside another": func(do func(ctx context.Context) error) error {
					return db.InTx(ctx, func(ctx context.Context) error { return db.InTx(ctx, do) })
				},
				"a change inside another": func(do func(ctx context.Context) error) error {
					return db.InTx(ctx, func(ctx context.Context) error { return db.Change(ctx, errors.New("it changes"), do) })
				},
			} {
				times := 0
				err := run(func(context.Context) error {
					times++
					if times <= len(tt.each) {
						return tt.each[times-1]
					}
					return nil
				})
				assert.Equal(t, tt.times, times, within)
				require.ErrorIs(t, err, tt.want, within)
			}
		})
	}
}
