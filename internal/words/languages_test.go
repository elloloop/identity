package words

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// languageBench is a Service that knows languages, on the real database, in a project with two accounts.
type languageBench struct {
	*Service
	project    string
	alice, bob string
	nowMs      int64
	logs       *observer.ObservedLogs
}

// newLanguageBench makes one. change is what a test needs of the connections, as storetest.New takes it.
func newLanguageBench(t *testing.T, change ...func(*pgxpool.Config)) (*languageBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	storetest.Accounts(ctx, t, db, 2)
	core, logs := observer.New(zapcore.DebugLevel)
	b := &languageBench{
		Service: New(Deps{
			DB: db, Words: store.NewMessageWords(db), Languages: store.NewAccountLanguages(db), Log: zap.New(core),
			Library: languageLibrary(),
		}),
		project: identity.ProjectOf(ctx).ID, alice: storetest.AccountID(ctx, 1), bob: storetest.AccountID(ctx, 2),
		nowMs: 1000, logs: logs,
	}
	b.now = func() int64 { return b.nowMs }
	return b, ctx
}

// kept returns what is kept for an account, or nil.
func (b *languageBench) kept(ctx context.Context, t *testing.T, userID string) *identity.AccountLanguage {
	t.Helper()
	row, err := b.languages.Of(ctx, b.project, userID)
	require.NoError(t, err)
	return row
}

func (b *languageBench) row(userID, language string, chosen bool, atMs int64) *identity.AccountLanguage {
	return &identity.AccountLanguage{ProjectID: b.project, UserID: userID, Language: language, Chosen: chosen, UpdatedAtMs: atMs}
}

// languageWords are words for a sign-in code that say whose they are.
func languageWords(language, whose string) identity.Words {
	return identity.Words{
		Kind: "sign_in_code", Language: language, Subject: whose, Body: "Your code of " + whose + ":\n\n{code}",
	}
}

// languageLibrary ships a sign-in code in English and Portuguese, and the news of a passkey in English alone.
func languageLibrary() *Library {
	return &Library{
		kinds: map[string]map[string]identity.Words{
			"en": {"sign_in_code": languageWords("en", "built in"), "way_added": {Kind: "way_added", Language: "en"}},
			"pt": {"sign_in_code": languageWords("pt", "built in")},
		},
		phrases: map[string]map[string]string{"en": {}, "pt": {}},
	}
}

// languageRefused holds an error to be the refusal of what is no language.
func languageRefused(t *testing.T, err error) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
	assert.Equal(t, refusal.LanguageUnknown, refused.Reason)
}

func TestTagOf(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"en":                                  "en",
		"PT-br":                               "pt-BR",
		"pt_BR":                               "pt-BR",
		"zh-hant-tw":                          "zh-Hant-TW",
		"sr-Latn":                             "sr-Latn",
		"es-419":                              "es-419",
		"en-u-ca-buddhist":                    "en",
		"en-GB-x-acme":                        "en-GB",
		"en-x-abcdefgh-abcdefgh-abcdefgh-abc": "en", // 35 characters
	} {
		t.Run(text, func(t *testing.T) {
			t.Parallel()
			got, err := tagOf(text)
			require.NoError(t, err)
			assert.Equal(t, want, got)
			again, err := tagOf(got)
			require.NoError(t, err)
			assert.Equal(t, got, again, "the form that is kept is its own form")
		})
	}
	for name, text := range map[string]string{
		"nothing":               "",
		"one letter":            "x",
		"a private one":         "x-acme",
		"the undetermined one":  "und",
		"one with a place only": "und-BR",
		"a word":                "english",
		"signs":                 "klingon!!",
		"36 characters":         "en-x-abcdefgh-abcdefgh-abcdefgh-abcd",
		"very many characters":  "en" + strings.Repeat("-abcdefgh", 100_000),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := tagOf(text)
			languageRefused(t, err)
			assert.Empty(t, got)
			if text != "" {
				assert.NotContains(t, err.Error(), text, "what was sent is not said again")
			}
		})
	}
}

func TestBaseOf(t *testing.T) {
	t.Parallel()
	for tag, want := range map[string]string{
		"pt-BR":      "pt",
		"pt":         "pt",
		"zh-Hant-TW": "zh-Hant",
		"zh-TW":      "zh-Hant", // Its region says that it is not in the script of "zh".
		"zh-CN":      "zh",
		"es-419":     "es",
		"sr-Latn":    "sr-Latn",
		"sr-Latn-RS": "sr-Latn",
		"klingon!!":  "klingon!!",
	} {
		assert.Equal(t, want, baseOf(tag), tag)
	}
}

func TestRightToLeft(t *testing.T) {
	t.Parallel()
	for tag, want := range map[string]bool{
		"ar": true, "ar-EG": true, "he": true, "fa": true, "ur": true, "az-Arab": true,
		"en": false, "hi": false, "az": false, "ar-Latn": false, "": false,
	} {
		assert.Equal(t, want, rightToLeft(tag), tag)
	}
}

func TestLanguagesInOrder(t *testing.T) {
	t.Parallel()
	chosen := &identity.AccountLanguage{Language: "pt-BR", Chosen: true}
	heard := &identity.AccountLanguage{Language: "pt-BR"}
	for name, c := range map[string]struct {
		kept               *identity.AccountLanguage
		asked, tenant, def string
		want               []string
	}{
		"what the person chose goes before the app":     {chosen, "fr", "", "", []string{"pt-BR", "pt", "fr", "en"}},
		"the app goes before what an app was in before": {heard, "fr", "", "", []string{"fr", "pt-BR", "pt", "en"}},
		"no app asks":                       {heard, "", "de", "", []string{"pt-BR", "pt", "de", "en"}},
		"nothing kept":                      {nil, "fr", "", "", []string{"fr", "en"}},
		"a company and a default":           {nil, "", "de", "es", []string{"de", "es", "en"}},
		"everything":                        {chosen, "fr-CA", "de-AT", "es-MX", []string{"pt-BR", "pt", "fr-CA", "fr", "de-AT", "de", "es-MX", "es", "en"}},
		"nothing at all":                    {nil, "", "", "", []string{"en"}},
		"one language four times":           {&identity.AccountLanguage{Language: "de"}, "de", "de", "de", []string{"de", "en"}},
		"a region after its language":       {nil, "pt", "pt-BR", "", []string{"pt", "pt-BR", "en"}},
		"English with a region":             {nil, "en-GB", "de", "", []string{"en-GB", "en", "de"}},
		"an app that sends another form":    {nil, "PT_br", "", "", []string{"pt-BR", "pt", "en"}},
		"an app that sends no language":     {nil, "klingon!!", "de", "", []string{"de", "en"}},
		"scripts that are not each other's": {nil, "zh-TW", "", "", []string{"zh-TW", "zh-Hant", "en"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, inOrder(c.kept, c.asked, c.tenant, c.def))
		})
	}
}

func TestPickWords(t *testing.T) {
	t.Parallel()
	own := func(languages ...string) []identity.Words {
		var words []identity.Words
		for _, language := range languages {
			words = append(words, languageWords(language, "their own"))
		}
		return words
	}
	for name, c := range map[string]struct {
		kind  string
		order []string
		own   []identity.Words
		want  identity.Words
	}{
		"their own before the built-in":          {"sign_in_code", []string{"pt", "en"}, own("en", "pt"), languageWords("pt", "their own")},
		"the built-in where they wrote none":     {"sign_in_code", []string{"pt", "en"}, own("en"), languageWords("pt", "built in")},
		"a kind that is not in Portuguese":       {"way_added", []string{"pt", "en"}, nil, identity.Words{Kind: "way_added", Language: "en"}},
		"the project's default before English":   {"sign_in_code", []string{"fr", "es", "en"}, own("es"), languageWords("es", "their own")},
		"their own English before the built-in":  {"sign_in_code", []string{"fr", "en"}, own("en"), languageWords("en", "their own")},
		"a region has the words of its language": {"sign_in_code", []string{"pt-BR", "pt", "en"}, own("pt"), languageWords("pt", "their own")},
		"a region has words of its own":          {"sign_in_code", []string{"pt-BR", "pt", "en"}, own("pt", "pt-BR"), languageWords("pt-BR", "their own")},
		"another region's are passed over":       {"sign_in_code", []string{"pt-BR", "pt", "en"}, own("pt-PT"), languageWords("pt", "built in")},
		"nothing but the built-in English":       {"sign_in_code", []string{"fr", "en"}, nil, languageWords("en", "built in")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := pick(c.kind, c.order, c.own, languageLibrary())
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("a kind that is in none of them", func(t *testing.T) {
		t.Parallel()
		_, err := pick("way_added", []string{"fr", "pt"}, nil, languageLibrary())
		require.ErrorContains(t, err, "way_added")
	})
}

func TestHeardKeepsTheAppsLanguage(t *testing.T) {
	t.Parallel()
	b, ctx := newLanguageBench(t)
	hears := func(t *testing.T, language string, atMs int64, want *identity.AccountLanguage) {
		t.Helper()
		b.nowMs = atMs
		require.NoError(t, b.Heard(ctx, b.alice, language))
		assert.Equal(t, want, b.kept(ctx, t, b.alice))
	}

	hears(t, "", 1000, nil)
	hears(t, "klingon!!", 1000, nil)
	hears(t, "fr", 1000, b.row(b.alice, "fr", false, 1000))
	hears(t, "FR", 2000, b.row(b.alice, "fr", false, 1000)) // The same one writes nothing.
	hears(t, "pt_BR", 3000, b.row(b.alice, "pt-BR", false, 3000))
	hears(t, "", 4000, b.row(b.alice, "pt-BR", false, 3000))
	hears(t, "klingon!!", 4000, b.row(b.alice, "pt-BR", false, 3000))
	assert.Nil(t, b.kept(ctx, t, b.bob), "nobody else's changed")

	b.nowMs = 5000
	require.NoError(t, b.Choose(ctx, b.alice, "de"))
	hears(t, "fr", 6000, b.row(b.alice, "de", true, 5000))

	lines := b.logs.All()
	require.Len(t, lines, 2, "one for each time that no language was sent")
	for _, line := range lines {
		assert.Equal(t, zapcore.InfoLevel, line.Level)
		assert.Equal(t, "language_not_kept", line.Message)
		assert.Equal(t, b.alice, line.ContextMap()["user_id"])
		for _, value := range line.ContextMap() {
			assert.NotContains(t, value, "klingon", "the line does not hold what was sent")
		}
	}

	t.Run("the database fails", func(t *testing.T) {
		stopped, stop := context.WithCancel(ctx)
		stop()
		require.ErrorIs(t, b.Heard(stopped, b.alice, "fr"), context.Canceled)
	})
}

func TestChooseALanguage(t *testing.T) {
	t.Parallel()
	b, ctx := newLanguageBench(t)

	require.NoError(t, b.Choose(ctx, b.alice, ""), "to take back what was never chosen is no error")
	assert.Nil(t, b.kept(ctx, t, b.alice))

	require.NoError(t, b.Choose(ctx, b.alice, "pt-br"))
	chosen := b.row(b.alice, "pt-BR", true, 1000)
	assert.Equal(t, chosen, b.kept(ctx, t, b.alice))

	b.nowMs = 2000
	require.NoError(t, b.Heard(ctx, b.alice, "fr"))
	assert.Equal(t, chosen, b.kept(ctx, t, b.alice), "an app does not change it")

	languageRefused(t, b.Choose(ctx, b.alice, "klingon!!"))
	assert.Equal(t, chosen, b.kept(ctx, t, b.alice), "what was refused changes nothing")

	require.NoError(t, b.Choose(ctx, b.alice, ""))
	assert.Nil(t, b.kept(ctx, t, b.alice))
	require.NoError(t, b.Heard(ctx, b.alice, "fr"))
	assert.Equal(t, b.row(b.alice, "fr", false, 2000), b.kept(ctx, t, b.alice), "the next app is heard")

	t.Run("the database fails", func(t *testing.T) {
		stopped, stop := context.WithCancel(ctx)
		stop()
		require.ErrorIs(t, b.Choose(stopped, b.alice, "de"), context.Canceled)
		require.ErrorIs(t, b.Choose(stopped, b.alice, ""), context.Canceled)
	})
}

func TestLanguageOfAnAccount(t *testing.T) {
	t.Parallel()
	b, ctx := newLanguageBench(t)
	of := func(t *testing.T, userID, want string) {
		t.Helper()
		got, err := b.Of(ctx, userID)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}

	of(t, b.alice, "")
	require.NoError(t, b.Heard(ctx, b.alice, "fr"))
	of(t, b.alice, "fr")
	require.NoError(t, b.Choose(ctx, b.alice, "pt-BR"))
	of(t, b.alice, "pt-BR")
	of(t, b.bob, "")

	stopped, stop := context.WithCancel(ctx)
	stop()
	_, err := b.Of(stopped, b.alice)
	require.ErrorIs(t, err, context.Canceled)

	require.NoError(t, b.Forget(ctx, b.alice))
	of(t, b.alice, "")
	require.ErrorIs(t, b.Forget(stopped, b.alice), context.Canceled)
}

func TestWordsForAMessage(t *testing.T) {
	t.Parallel()
	b, ctx := newLanguageBench(t)
	save := func(t *testing.T, w identity.Words) identity.Words {
		t.Helper()
		w.ProjectID, w.UpdatedBy, w.UpdatedAtMs = b.project, "alice", b.nowMs
		saved, err := b.words.Save(ctx, w)
		require.NoError(t, err)
		require.NotNil(t, saved)
		return *saved
	}
	finds := func(t *testing.T, userID, asked, tenant string, want identity.Words) {
		t.Helper()
		got, err := b.wordsFor(ctx, "sign_in_code", userID, asked, tenant)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}

	finds(t, "", "", "", languageWords("en", "built in"))
	finds(t, "", "pt-BR", "", languageWords("pt", "built in"))
	finds(t, b.alice, "", "", languageWords("en", "built in"))

	own := save(t, languageWords("de", "their own"))
	finds(t, "", "de", "", own)
	finds(t, "", "", "de", own)
	require.NoError(t, b.Choose(ctx, b.alice, "de"))
	finds(t, b.alice, "pt", "", own)
	finds(t, b.bob, "pt", "", languageWords("pt", "built in"))

	inGerman := identity.WithProject(ctx, identity.Project{ID: b.project, Look: identity.ProjectLook{DefaultLanguage: "de"}})
	got, err := b.wordsFor(inGerman, "sign_in_code", "", "fr", "")
	require.NoError(t, err)
	assert.Equal(t, own, got, "the project's default before English")
	assert.Empty(t, b.logs.All())

	t.Run("words that leave out what their kind came to require", func(t *testing.T) {
		old := languageWords("pt", "their own")
		old.Body = "Welcome."
		save(t, old)
		finds(t, "", "pt", "", languageWords("pt", "built in"))
		lines := b.logs.All()
		require.Len(t, lines, 1)
		assert.Equal(t, zapcore.WarnLevel, lines[0].Level)
		assert.Equal(t, "own_words_passed_over", lines[0].Message)
		assert.Equal(t, map[string]any{"project_id": b.project, "kind": "sign_in_code", "language": "pt"}, lines[0].ContextMap())
	})
	t.Run("a kind that is not one", func(t *testing.T) {
		_, err := b.wordsFor(ctx, "smoke_signal", "", "", "")
		require.Error(t, err)
	})
	t.Run("the database fails", func(t *testing.T) {
		stopped, stop := context.WithCancel(ctx)
		stop()
		_, err := b.wordsFor(stopped, "sign_in_code", b.alice, "", "")
		require.ErrorIs(t, err, context.Canceled)
		_, err = b.wordsFor(stopped, "sign_in_code", "", "", "")
		require.ErrorIs(t, err, context.Canceled)
	})
}
