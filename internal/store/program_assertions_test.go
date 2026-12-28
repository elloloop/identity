package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// programAssertion is a signed word of a program with an id of its own, which runs out at a time.
func programAssertion(ctx context.Context, clientID, id string, expiresAtMs int64) identity.ProgramAssertion {
	return identity.ProgramAssertion{
		ProjectID: identity.ProjectOf(ctx).ID, ClientID: clientID, JTISHA256: programDigest(ctx, id), ExpiresAtMs: expiresAtMs,
	}
}

func TestProgramAssertionsUse(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	assertions := store.NewProgramAssertions(db)

	for _, tc := range []struct {
		name  string
		row   identity.ProgramAssertion
		first bool
	}{
		{"once", programAssertion(ctx, "agent", "one", programNow), true},
		{"twice", programAssertion(ctx, "agent", "one", programNow), false},
		{"twice, with another end", programAssertion(ctx, "agent", "one", programNow+1), false},
		{"another id", programAssertion(ctx, "agent", "two", programNow), true},
		{"the same id of another program", programAssertion(ctx, "tool", "one", programNow), true},
	} {
		first, err := assertions.Use(ctx, tc.row)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.first, first, tc.name)
	}
	ends, err := store.All[int64](ctx, db, `SELECT expires_at_ms FROM program_assertions WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	assert.Equal(t, []int64{programNow, programNow, programNow}, ends)

	first := make([]bool, 2)
	use := func(i int) func(ctx context.Context) error {
		return func(ctx context.Context) (err error) {
			first[i], err = assertions.Use(ctx, programAssertion(ctx, "agent", "three", programNow))
			return err
		}
	}
	sessionAtOnce(ctx, t, db, use(0), use(1))
	assert.Equal(t, 1, programTrue(first), "of two at the same moment one is taken")
}

func TestProgramAssertionsDropOld(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	assertions := store.NewProgramAssertions(db)
	require.NoError(t, store.Insert(ctx, db, "program_assertions",
		programAssertion(ctx, "tool", "third", 99), programAssertion(ctx, "agent", "first", 10),
		programAssertion(ctx, "agent", "second", 20), programAssertion(ctx, "agent", "at the time", 100),
		programAssertion(ctx, "agent", "after it", 101)))
	require.NoError(t, store.Insert(other, db, "program_assertions", programAssertion(other, "agent", "theirs", 10)))

	for _, want := range []struct {
		gone int
		left []int64
	}{
		{2, []int64{99, 100, 101}}, {1, []int64{100, 101}}, {0, []int64{100, 101}},
	} {
		gone, err := assertions.DropOld(ctx, 100, 2)
		require.NoError(t, err)
		assert.Equal(t, want.gone, gone)
		left, err := store.All[int64](ctx, db,
			`SELECT expires_at_ms FROM program_assertions WHERE project_id = $1 ORDER BY expires_at_ms`, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		assert.Equal(t, want.left, left, "the oldest go first")
	}
	assert.Len(t, programRows(other, t, db, "program_assertions"), 1)
}
