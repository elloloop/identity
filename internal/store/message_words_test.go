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

const messageWordsNow = int64(1_800_000_000_000)

// messageWordsRow is the English words of a sign-in code as an admin saves them for the first time, changed by change.
func messageWordsRow(ctx context.Context, change ...func(*identity.Words)) identity.Words {
	row := identity.Words{
		ProjectID: identity.ProjectOf(ctx).ID, Kind: "sign_in_code", Language: "en", Subject: "Your code",
		Body: "Hello,\n\n{code}", Button: "Sign in", UpdatedBy: "dana", UpdatedAtMs: messageWordsNow,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

func messageWordsOf(kind, language string) func(*identity.Words) {
	return func(row *identity.Words) { row.Kind, row.Language = kind, language }
}

// messageWordsOver makes a save one over a version, with words of its own and at a time of its own.
func messageWordsOver(version int64, body string, atMs int64) func(*identity.Words) {
	return func(row *identity.Words) { row.Version, row.Body, row.UpdatedAtMs = version, body, atMs }
}

// messageWordsSave saves words that nothing keeps from being saved.
func messageWordsSave(ctx context.Context, t *testing.T, db *store.DB, row identity.Words) identity.Words {
	t.Helper()
	kept, err := store.NewMessageWords(db).Save(ctx, row)
	require.NoError(t, err)
	require.NotNil(t, kept)
	return *kept
}

// messageWordsKept are all the words the project of ctx has.
func messageWordsKept(ctx context.Context, t *testing.T, db *store.DB) []identity.Words {
	t.Helper()
	rows, err := store.NewMessageWords(db).All(ctx, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

// messageWordsNames says of each row which words it holds.
func messageWordsNames(rows []identity.Words) []string {
	names := make([]string, len(rows))
	for i, row := range rows {
		names[i] = row.Kind + " " + row.Language
	}
	return names
}

func TestMessageWordsOfKind(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	words := store.NewMessageWords(db)
	portuguese := messageWordsSave(ctx, t, db, messageWordsRow(ctx, messageWordsOf("sign_in_code", "pt-BR")))
	english := messageWordsSave(ctx, t, db, messageWordsRow(ctx))
	messageWordsSave(ctx, t, db, messageWordsRow(ctx, messageWordsOf("invitation", "en")))
	messageWordsSave(elsewhere, t, db, messageWordsRow(elsewhere, messageWordsOf("sign_in_code", "fr")))

	got, err := words.OfKind(ctx, identity.ProjectOf(ctx).ID, "sign_in_code")
	require.NoError(t, err)
	assert.Equal(t, []identity.Words{english, portuguese}, got)

	got, err = words.OfKind(ctx, identity.ProjectOf(ctx).ID, "merge_code")
	require.NoError(t, err)
	assert.Empty(t, got)

	got, err = words.OfKind(ctx, identity.ProjectOf(elsewhere).ID, "sign_in_code")
	require.NoError(t, err)
	assert.Empty(t, got, "a call for another project never gets the words of its own")
}

func TestMessageWordsAll(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere, empty := storetest.Project(t, db), storetest.Project(t, db)
	for _, change := range []func(*identity.Words){
		messageWordsOf("sign_in_code", "pt-BR"), messageWordsOf("sign_in_code", "en"), messageWordsOf("invitation", "fr"),
	} {
		messageWordsSave(ctx, t, db, messageWordsRow(ctx, change))
	}
	messageWordsSave(elsewhere, t, db, messageWordsRow(elsewhere, messageWordsOf("merge_code", "de")))

	assert.Equal(t, []string{"invitation fr", "sign_in_code en", "sign_in_code pt-BR"}, messageWordsNames(messageWordsKept(ctx, t, db)))
	assert.Equal(t, []string{"merge_code de"}, messageWordsNames(messageWordsKept(elsewhere, t, db)))
	assert.Empty(t, messageWordsKept(empty, t, db))
}

func TestMessageWordsLanguages(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	for _, change := range []func(*identity.Words){
		messageWordsOf("sign_in_code", "pt-BR"), messageWordsOf("sign_in_code", "en"),
		messageWordsOf("invitation", "en"), messageWordsOf("invitation", "fr"),
	} {
		messageWordsSave(ctx, t, db, messageWordsRow(ctx, change))
	}

	got, err := store.NewMessageWords(db).Languages(ctx, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"en", "fr", "pt-BR"}, got)

	got, err = store.NewMessageWords(db).Languages(elsewhere, identity.ProjectOf(elsewhere).ID)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestMessageWordsSave(t *testing.T) {
	t.Parallel()
	const now = messageWordsNow

	t.Run("the first has the time of the save as its version", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		want := messageWordsRow(ctx)
		want.Version = now
		assert.Equal(t, want, messageWordsSave(ctx, t, db, messageWordsRow(ctx)))
		assert.Equal(t, []identity.Words{want}, messageWordsKept(ctx, t, db))
	})

	t.Run("over its version every part of it changes", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		other := messageWordsSave(ctx, t, db, messageWordsRow(ctx, messageWordsOf("sign_in_code", "fr")))
		first := messageWordsSave(ctx, t, db, messageWordsRow(ctx))
		change := messageWordsRow(ctx, messageWordsOver(first.Version, "Use {code}", now+5_000), func(row *identity.Words) {
			row.Subject, row.Button, row.UpdatedBy = "A code for you", "Open", "erin"
		})
		want := change
		want.Version = now + 5_000
		assert.Equal(t, want, messageWordsSave(ctx, t, db, change))
		assert.Equal(t, []identity.Words{want, other}, messageWordsKept(ctx, t, db))
	})

	t.Run("two in one millisecond get two versions", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		first := messageWordsSave(ctx, t, db, messageWordsRow(ctx))
		second := messageWordsSave(ctx, t, db, messageWordsRow(ctx, messageWordsOver(first.Version, "Use {code}", now)))
		assert.Greater(t, second.Version, first.Version)
	})

	t.Run("by a clock that runs behind the version still rises", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		first := messageWordsSave(ctx, t, db, messageWordsRow(ctx))
		second := messageWordsSave(ctx, t, db, messageWordsRow(ctx, messageWordsOver(first.Version, "Use {code}", now-60_000)))
		assert.Greater(t, second.Version, first.Version)
	})

	t.Run("taken away and written again it has a higher version than before", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		first := messageWordsSave(ctx, t, db, messageWordsRow(ctx))
		second := messageWordsSave(ctx, t, db, messageWordsRow(ctx, messageWordsOver(first.Version, "Use {code}", now+1)))
		gone, err := store.NewMessageWords(db).Delete(ctx, second.ProjectID, second.Kind, second.Language, second.Version)
		require.NoError(t, err)
		require.True(t, gone)
		again := messageWordsSave(ctx, t, db, messageWordsRow(ctx, messageWordsOver(0, "Once more {code}", now+2)))
		assert.Greater(t, again.Version, second.Version)
	})

	t.Run("two at once over one version write one", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		var version int64
		for _, name := range []string{"the first", "a later one"} {
			saved := make([]*identity.Words, 2)
			save := func(i int, body string) func(context.Context) error {
				return func(ctx context.Context) (err error) {
					saved[i], err = store.NewMessageWords(db).Save(ctx, messageWordsRow(ctx, messageWordsOver(version, body, now)))
					return err
				}
			}
			sessionAtOnce(ctx, t, db, save(0, "One {code}"), save(1, "Two {code}"))
			require.True(t, (saved[0] == nil) != (saved[1] == nil), "%s: exactly one is written", name)
			written := saved[0]
			if written == nil {
				written = saved[1]
			}
			assert.Equal(t, []identity.Words{*written}, messageWordsKept(ctx, t, db), name)
			version = written.Version
		}
	})
}

func TestMessageWordsSaveOverAnotherVersion(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	kept := messageWordsSave(ctx, t, db, messageWordsRow(ctx))
	for name, row := range map[string]identity.Words{
		"an old one":                       messageWordsRow(ctx, messageWordsOver(kept.Version-1, "Use {code}", messageWordsNow+1)),
		"one that is not there yet":        messageWordsRow(ctx, messageWordsOver(kept.Version+1, "Use {code}", messageWordsNow+1)),
		"none, over a row that is there":   messageWordsRow(ctx, messageWordsOver(0, "Use {code}", messageWordsNow+1)),
		"a version of a row that is not":   messageWordsRow(ctx, messageWordsOf("sign_in_code", "fr"), messageWordsOver(kept.Version, "{code}", messageWordsNow+1)),
		"a version of another kind of row": messageWordsRow(ctx, messageWordsOf("merge_code", "en"), messageWordsOver(kept.Version, "{code}", messageWordsNow+1)),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewMessageWords(db).Save(ctx, row)
			require.NoError(t, err)
			assert.Nil(t, got)
			assert.Equal(t, []identity.Words{kept}, messageWordsKept(ctx, t, db))
		})
	}
}

func TestMessageWordsDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	english := messageWordsSave(ctx, t, db, messageWordsRow(ctx))
	french := messageWordsSave(ctx, t, db, messageWordsRow(ctx, messageWordsOf("sign_in_code", "fr")))
	theirs := messageWordsSave(elsewhere, t, db, messageWordsRow(elsewhere))

	for _, tc := range []struct {
		name, language string
		version        int64
		want           bool
		left           []identity.Words
	}{
		{"at an old version it stays", "en", english.Version - 1, false, []identity.Words{english, french}},
		{"none is there", "de", english.Version, false, []identity.Words{english, french}},
		{"at its version it goes, and the other language stays", "en", english.Version, true, []identity.Words{french}},
		{"it is gone already", "en", english.Version, false, []identity.Words{french}},
	} {
		got, err := store.NewMessageWords(db).Delete(ctx, identity.ProjectOf(ctx).ID, "sign_in_code", tc.language, tc.version)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, got, tc.name)
		assert.Equal(t, tc.left, messageWordsKept(ctx, t, db), tc.name)
	}
	assert.Equal(t, []identity.Words{theirs}, messageWordsKept(elsewhere, t, db))
}
