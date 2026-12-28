package storetest_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// on gives fate to the statements that begin with sql.
func on(sql string, fate storetest.Fate) func(string) storetest.Fate {
	return func(got string) storetest.Fate {
		if strings.HasPrefix(got, sql) {
			return fate
		}
		return storetest.Answered
	}
}

func TestCut(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		choose func(string) storetest.Fate
		kept   int
		told   []string
	}{
		"nothing":                       {nil, 2, []string{"after", "end"}},
		"the project of the connection": {on("SELECT set_config", storetest.Lost), 0, nil},
		"begin":                         {on("begin", storetest.Lost), 0, nil},
		"a statement":                   {on("INSERT INTO groups", storetest.Lost), 0, []string{"end"}},
		"a savepoint":                   {on("savepoint", storetest.Lost), 0, []string{"end"}},
		"the end of a savepoint":        {on("release savepoint", storetest.Lost), 0, []string{"end"}},
		"commit":                        {on("commit", storetest.Lost), 0, []string{"end"}},
		"the answer to commit":          {on("commit", storetest.Unanswered), 2, []string{"end"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			db, ctx := storetest.New(t, cut.Into)
			var told []string
			cut.When(c.choose)
			err := db.InTx(ctx, func(ctx context.Context) error {
				store.OnEnd(ctx, func(context.Context) { told = append(told, "end") })
				store.After(ctx, func(context.Context) { told = append(told, "after") })
				if err := addGroup(ctx, db, "a"); err != nil {
					return err
				}
				return db.InTx(ctx, func(ctx context.Context) error { return addGroup(ctx, db, "b") })
			})
			assert.Equal(t, c.choose == nil, err == nil, "%v", err)
			assert.Equal(t, c.told, told)

			cut.When(nil)
			assert.Equal(t, c.kept, scan[int](ctx, t, db, countGroups), "and the pool goes on with another connection")
		})
	}
}

func TestCutSeesEveryStatement(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	db, ctx := storetest.New(t, cut.Into)
	var seen []string
	cut.When(func(sql string) storetest.Fate {
		seen = append(seen, strings.ToLower(strings.Fields(sql)[0]))
		return storetest.Answered
	})
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		return db.InTx(ctx, func(ctx context.Context) error { return addGroup(ctx, db, "a") })
	}))
	cut.When(nil)
	assert.Equal(t, []string{"select", "begin", "savepoint", "insert", "release", "commit"}, seen)
}
