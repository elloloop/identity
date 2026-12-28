package directory

import (
	"context"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// tokenTurns carries out a message of one directory, and while that is open one of another. It says whether the second
// waited for the first. Each did what it was to do.
func tokenTurns(ctx context.Context, t *testing.T, w tokenWorld, firstID, secondID string) bool {
	t.Helper()
	after := make(chan error, 1)
	waits, carriedOut := false, false
	require.NoError(t, w.write(ctx, firstID, func(inside context.Context) error {
		var pid int32
		if err := w.db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() {
			after <- w.write(ctx, secondID, func(context.Context) error {
				carriedOut = true
				return nil
			})
		}()
		for len(after) == 0 && !waits {
			err := w.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
			if err != nil {
				return err
			}
		}
		return nil
	}))
	require.NoError(t, <-after)
	assert.True(t, carriedOut)
	return waits
}

func TestWriteTakesTurns(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	acme, beta := w.company(ctx, t, "Acme"), w.company(ctx, t, "Beta")
	for _, tenantID := range []string{acme, beta} {
		require.NoError(t, w.tokens.Rotate(ctx, tenantID, digestOf("of "+tenantID), "alice", tokenNow, 0))
	}
	require.NoError(t, w.projectTokens.Set(ctx, digestOf("of "+w.project), tokenNow))

	for _, c := range []struct {
		name            string
		first, secondID string
		want            bool
	}{
		{"two of one company's directory", acme, acme, true},
		{"two companies", acme, beta, false},
		{"two of the project's own directory", "", "", true},
		{"a company's and the project's own", acme, "", false},
	} {
		assert.Equal(t, c.want, tokenTurns(ctx, t, w, c.first, c.secondID), c.name)
	}

	done := false
	require.NoError(t, w.write(ctx, w.company(ctx, t, "Gamma"), func(context.Context) error {
		done = true
		return nil
	}))
	assert.True(t, done, "a company without a token has no row to lock, and an admin decides all the same")
}

func TestWriteStartsAgain(t *testing.T) {
	t.Parallel()
	refused := identity.Refuse(connect.CodeNotFound, refusal.DirectoryNoToken, "There is none.")
	changed := fmt.Errorf("switching somebody off: %w", errChanged)
	for _, c := range []struct {
		name  string
		tries []error // what each try ends with
		hold  int32   // what is kept: each try writes its number, from 1
	}{
		{"done at once", []error{nil}, 1},
		{"changed once and then done", []error{changed, nil}, 2},
		{"done at the last try", []error{changed, changed, nil}, 3},
		{"a refusal is not tried again", []error{refused}, 0},
		{"a refusal after a change", []error{changed, refused}, 0},
		{"another error is not tried again", []error{errTokenTest}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newTokens(t)
			acme, tries := w.company(ctx, t, "Acme"), int32(0)
			err := w.write(ctx, acme, func(ctx context.Context) error {
				tries++
				require.NoError(t, w.tokens.SetHold(ctx, acme, tries, "alice", tokenNow))
				return c.tries[tries-1]
			})
			assert.Len(t, c.tries, int(tries))
			assert.Equal(t, c.tries[len(c.tries)-1], err)
			row := w.row(ctx, t, acme)
			if c.hold == 0 {
				assert.Nil(t, row, "nothing of a try that failed is left")
				return
			}
			require.NotNil(t, row)
			assert.Equal(t, c.hold, row.HoldAbove)
		})
	}

	w, ctx := newTokens(t)
	acme, tries := w.company(ctx, t, "Acme"), 0
	err := w.write(ctx, acme, func(ctx context.Context) error {
		tries++
		require.NoError(t, w.tokens.SetHold(ctx, acme, 5, "alice", tokenNow))
		return changed
	})
	assert.Equal(t, "This person was changed at the same time. Please send it again.",
		saidRefused(t, err, connect.CodeAborted, refusal.DirectoryHumanChangedSince))
	assert.Equal(t, 3, tries)
	assert.Nil(t, w.row(ctx, t, acme))
}
