package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// scimTokenHas asserts what the table has of the project of ctx. An empty name is no row, and any other the token of
// that name, set at a time.
func scimTokenHas(ctx context.Context, t *testing.T, db *store.DB, name string, atMs int64) {
	t.Helper()
	got, err := store.NewProjectSCIMTokens(db).ByProject(ctx)
	require.NoError(t, err)
	if name == "" {
		assert.Nil(t, got)
		return
	}
	assert.Equal(t, &store.ProjectSCIMToken{
		ProjectID: identity.ProjectOf(ctx).ID, TokenSHA256: directoryTokenDigest(ctx, name), SetAtMs: atMs,
	}, got)
}

func TestProjectSCIMTokensTurn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other, tokens := storetest.Project(t, db), store.NewProjectSCIMTokens(db)
	require.NoError(t, tokens.Set(ctx, directoryTokenDigest(ctx, "ours"), 1))
	require.NoError(t, tokens.Set(other, directoryTokenDigest(other, "theirs"), 1))

	sessionTurns(ctx, t, db, tokens.Turn, tokens.Turn)

	soon, cancel := context.WithTimeout(other, sessionPatience)
	defer cancel()
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := tokens.Turn(inside); err != nil {
			return err
		}
		return db.InTx(soon, tokens.Turn)
	}), "another project's directory does not wait")

	require.NoError(t, db.InTx(storetest.Project(t, db), tokens.Turn), "without a row there is nothing to wait for")
	require.ErrorIs(t, tokens.Turn(ctx), store.ErrNoTransaction, "outside a transaction nothing would be held")
}

func TestProjectSCIMTokensByProject(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	require.NoError(t, store.NewProjectSCIMTokens(db).Set(ctx, directoryTokenDigest(ctx, "ours"), 5))
	scimTokenHas(ctx, t, db, "ours", 5)
	scimTokenHas(other, t, db, "", 0)

	require.NoError(t, store.NewProjectSCIMTokens(db).Set(other, directoryTokenDigest(other, "theirs"), 6))
	scimTokenHas(ctx, t, db, "ours", 5)
	scimTokenHas(other, t, db, "theirs", 6)
}

func TestProjectSCIMTokensSet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	tokens := store.NewProjectSCIMTokens(db)
	set := func(name string, atMs int64) func(ctx context.Context) error {
		return func(ctx context.Context) error { return tokens.Set(ctx, directoryTokenDigest(ctx, name), atMs) }
	}

	require.NoError(t, set("first", 1)(ctx))
	scimTokenHas(ctx, t, db, "first", 1)
	require.NoError(t, set("second", 2)(ctx))
	scimTokenHas(ctx, t, db, "second", 2)

	short := tokens.Set(ctx, directoryTokenDigest(ctx, "third")[:31], 3)
	var refused *pgconn.PgError
	require.ErrorAs(t, short, &refused)
	assert.Equal(t, "project_scim_tokens_digest_check", refused.ConstraintName)
	scimTokenHas(ctx, t, db, "second", 2)

	for name, ctx := range map[string]context.Context{"beside one": ctx, "the first ones": storetest.Project(t, db)} {
		sessionAtOnce(ctx, t, db, set("one", 10), set("two", 20))
		row, err := tokens.ByProject(ctx)
		require.NoError(t, err, name)
		require.NotNil(t, row, name)
		kept := map[int64]string{10: "one", 20: "two"}[row.SetAtMs]
		require.NotEmpty(t, kept, name)
		assert.Equal(t, directoryTokenDigest(ctx, kept), row.TokenSHA256, "%s: the token and its time are of one call", name)
	}
}

func TestProjectSCIMTokensEnd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other, tokens := storetest.Project(t, db), store.NewProjectSCIMTokens(db)
	require.NoError(t, tokens.Set(other, directoryTokenDigest(other, "theirs"), 1))
	end := func(name string, want bool) {
		t.Helper()
		ended, err := tokens.End(ctx)
		require.NoError(t, err, name)
		assert.Equal(t, want, ended, name)
		scimTokenHas(ctx, t, db, "", 0)
	}

	end("none", false)
	require.NoError(t, tokens.Set(ctx, directoryTokenDigest(ctx, "ours"), 1))
	end("one", true)
	end("the second time", false)
	scimTokenHas(other, t, db, "theirs", 1)
}

func TestProjectSCIMTokensImport(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	tokens := store.NewProjectSCIMTokens(db)

	imported, err := tokens.Import(ctx, directoryTokenDigest(ctx, "from the settings"), 1)
	require.NoError(t, err)
	assert.True(t, imported)
	scimTokenHas(ctx, t, db, "from the settings", 1)
	imported, err = tokens.Import(ctx, directoryTokenDigest(ctx, "another"), 2)
	require.NoError(t, err)
	assert.False(t, imported)
	scimTokenHas(ctx, t, db, "from the settings", 1)

	twice := storetest.Project(t, db)
	did := make([]bool, 2)
	call := func(i int) func(ctx context.Context) error {
		return func(ctx context.Context) (err error) {
			did[i], err = tokens.Import(ctx, directoryTokenDigest(ctx, "from the settings"), int64(i+1))
			return err
		}
	}
	sessionAtOnce(twice, t, db, call(0), call(1))
	assert.ElementsMatch(t, []bool{true, false}, did, "of two at once one writes")
	first := int64(1)
	if did[1] {
		first = 2
	}
	scimTokenHas(twice, t, db, "from the settings", first)
}
