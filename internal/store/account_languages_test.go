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

// languageBench is the store in a project with three accounts.
type languageBench struct {
	*store.AccountLanguages
	project          string
	alice, bob, carl string
}

func newLanguageBench(t *testing.T) (*languageBench, *store.DB, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 3)
	return &languageBench{
		AccountLanguages: store.NewAccountLanguages(db), project: identity.ProjectOf(ctx).ID,
		alice: storetest.AccountID(ctx, 1), bob: storetest.AccountID(ctx, 2), carl: storetest.AccountID(ctx, 3),
	}, db, ctx
}

func (b *languageBench) row(userID, language string, chosen bool, atMs int64) *identity.AccountLanguage {
	return &identity.AccountLanguage{ProjectID: b.project, UserID: userID, Language: language, Chosen: chosen, UpdatedAtMs: atMs}
}

func (b *languageBench) read(ctx context.Context, t *testing.T, userID string) *identity.AccountLanguage {
	t.Helper()
	row, err := b.Of(ctx, b.project, userID)
	require.NoError(t, err)
	return row
}

func TestAccountLanguagesOf(t *testing.T) {
	t.Parallel()
	b, db, ctx := newLanguageBench(t)
	require.NoError(t, b.Heard(ctx, b.project, b.alice, "fr", 1000))
	require.NoError(t, b.Choose(ctx, b.project, b.bob, "pt-BR", 2000))

	assert.Equal(t, b.row(b.alice, "fr", false, 1000), b.read(ctx, t, b.alice), "one that was heard")
	assert.Equal(t, b.row(b.bob, "pt-BR", true, 2000), b.read(ctx, t, b.bob), "one that was chosen")
	assert.Nil(t, b.read(ctx, t, b.carl), "none")

	other := storetest.Project(t, db)
	theirs, err := b.Of(other, identity.ProjectOf(other).ID, b.alice)
	require.NoError(t, err)
	assert.Nil(t, theirs, "another project has no such account")
}

func TestAccountLanguagesHeard(t *testing.T) {
	t.Parallel()
	b, db, ctx := newLanguageBench(t)
	heard := func(userID, language string, atMs int64) func(ctx context.Context) error {
		return func(ctx context.Context) error { return b.Heard(ctx, b.project, userID, language, atMs) }
	}
	choose := func(userID, language string, atMs int64) func(ctx context.Context) error {
		return func(ctx context.Context) error { return b.Choose(ctx, b.project, userID, language, atMs) }
	}

	for _, step := range []struct {
		name string
		do   func(ctx context.Context) error
		want *identity.AccountLanguage
	}{
		{"the first", heard(b.alice, "fr", 1000), b.row(b.alice, "fr", false, 1000)},
		{"the same again leaves the time", heard(b.alice, "fr", 2000), b.row(b.alice, "fr", false, 1000)},
		{"another one", heard(b.alice, "de", 3000), b.row(b.alice, "de", false, 3000)},
		{"one the person chose", choose(b.alice, "pt-BR", 4000), b.row(b.alice, "pt-BR", true, 4000)},
		{"another one leaves what was chosen", heard(b.alice, "fr", 5000), b.row(b.alice, "pt-BR", true, 4000)},
	} {
		require.NoError(t, step.do(ctx), step.name)
		assert.Equal(t, step.want, b.read(ctx, t, b.alice), step.name)
	}
	assert.Nil(t, b.read(ctx, t, b.bob), "nobody else's changed")

	t.Run("heard while a choice is written", func(t *testing.T) {
		sessionTurns(ctx, t, db, choose(b.bob, "pt-BR", 1000), heard(b.bob, "fr", 2000))
		assert.Equal(t, b.row(b.bob, "pt-BR", true, 1000), b.read(ctx, t, b.bob))
	})
	t.Run("chosen while one is heard", func(t *testing.T) {
		sessionTurns(ctx, t, db, heard(b.carl, "fr", 1000), choose(b.carl, "pt-BR", 2000))
		assert.Equal(t, b.row(b.carl, "pt-BR", true, 2000), b.read(ctx, t, b.carl))
	})
}

func TestAccountLanguagesChoose(t *testing.T) {
	t.Parallel()
	b, _, ctx := newLanguageBench(t)

	require.NoError(t, b.Choose(ctx, b.project, b.alice, "pt-BR", 1000))
	assert.Equal(t, b.row(b.alice, "pt-BR", true, 1000), b.read(ctx, t, b.alice), "over none")

	require.NoError(t, b.Heard(ctx, b.project, b.bob, "fr", 1000))
	require.NoError(t, b.Choose(ctx, b.project, b.bob, "fr", 2000))
	assert.Equal(t, b.row(b.bob, "fr", true, 2000), b.read(ctx, t, b.bob), "over the same one that was heard")

	require.NoError(t, b.Choose(ctx, b.project, b.bob, "de", 3000))
	assert.Equal(t, b.row(b.bob, "de", true, 3000), b.read(ctx, t, b.bob), "over another choice")
	assert.Equal(t, b.row(b.alice, "pt-BR", true, 1000), b.read(ctx, t, b.alice), "nobody else's changed")
}

func TestAccountLanguagesForget(t *testing.T) {
	t.Parallel()
	b, db, ctx := newLanguageBench(t)
	require.NoError(t, b.Choose(ctx, b.project, b.alice, "pt-BR", 1000))
	require.NoError(t, b.Choose(ctx, b.project, b.bob, "de", 1000))

	other := storetest.Project(t, db)
	require.NoError(t, b.Forget(other, identity.ProjectOf(other).ID, b.alice))
	assert.NotNil(t, b.read(ctx, t, b.alice), "another project forgets nothing here")
	require.NoError(t, b.Forget(ctx, identity.ProjectOf(other).ID, b.alice))
	assert.NotNil(t, b.read(ctx, t, b.alice), "nor does a call for another project")

	require.NoError(t, b.Forget(ctx, b.project, b.alice))
	assert.Nil(t, b.read(ctx, t, b.alice))
	require.NoError(t, b.Forget(ctx, b.project, b.alice), "nothing there is no error")
	assert.Equal(t, b.row(b.bob, "de", true, 1000), b.read(ctx, t, b.bob), "another account's stays")
}
