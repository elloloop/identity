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

// programAsksLeft lists the questions of a project that wait for an answer, each as its company, its program and who
// asked.
func programAsksLeft(ctx context.Context, t *testing.T, db *store.DB) []string {
	t.Helper()
	rows, err := db.Query(ctx, `
		SELECT tenant_id || ' ' || client_id || ' ' || user_id FROM program_asks WHERE project_id = $1 ORDER BY 1`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	defer rows.Close()
	var left []string
	for rows.Next() {
		var row string
		require.NoError(t, rows.Scan(&row))
		left = append(left, row)
	}
	require.NoError(t, rows.Err())
	return left
}

func TestProgramAsksTakeBack(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	storetest.Accounts(ctx, t, db, 2)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	for _, asked := range [][3]string{
		{"acme", "agent", alice},
		{"acme", "tool", alice},
		{"acme", "agent", bob},
		{"beta", "agent", alice},
		{"gamma", "tool", alice},
	} {
		_, err := db.Exec(ctx, `
			INSERT INTO program_asks (project_id, tenant_id, client_id, user_id, asked_at_ms) VALUES ($1, $2, $3, $4, 1)`,
			identity.ProjectOf(ctx).ID, asked[0], asked[1], asked[2])
		require.NoError(t, err)
	}
	asks := store.NewProgramAsks(db)
	all := []string{
		"acme agent " + alice, "acme agent " + bob, "acme tool " + alice, "beta agent " + alice, "gamma tool " + alice,
	}

	require.Error(t, asks.TakeBack(ctx, "", "acme"), "somebody has to be named")
	require.NoError(t, asks.TakeBack(other, alice, ""), "another project has no questions of hers")
	require.NoError(t, asks.TakeBack(ctx, alice, "delta"), "a company she asked nothing")
	assert.ElementsMatch(t, all, programAsksLeft(ctx, t, db))

	for _, again := range []string{"once", "twice"} {
		require.NoError(t, asks.TakeBack(ctx, alice, "acme"), again)
		assert.ElementsMatch(t, []string{"acme agent " + bob, "beta agent " + alice, "gamma tool " + alice},
			programAsksLeft(ctx, t, db), again)
	}
	require.NoError(t, asks.TakeBack(ctx, alice, ""))
	assert.Equal(t, []string{"acme agent " + bob}, programAsksLeft(ctx, t, db), "without a company, all that she asked")
}
