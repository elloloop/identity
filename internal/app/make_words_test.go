package app

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
)

func TestMakeWords(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "words", makeWords)
	})

	t.Run("every message is drawn in every language there is", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		h, _ := peopleHost(t, db)
		a := peopleAreas(t, h)
		ctx = peopleIn(ctx, identity.Project{Look: identity.ProjectLook{
			Name: "Acme", Support: "help@example.com", LinkBase: "https://app.example.com",
		}}, service.ProjectScope{})

		library, err := words.Load()
		require.NoError(t, err)
		languages := library.Languages()
		require.Contains(t, languages, words.English)
		for _, language := range languages {
			for _, kind := range slices.Sorted(maps.Keys(identity.Kinds)) {
				drawn, err := a.words.Preview(ctx, words.PreviewOf{Kind: kind, Language: language})
				if !assert.NoError(t, err, "%s in %s", kind, language) {
					continue
				}
				assert.NotEmpty(t, drawn.Text, "%s in %s", kind, language)
				assert.Equal(t, language, drawn.Language, kind)
				if identity.Kinds[kind].Channel == "mail" {
					assert.NotEmpty(t, drawn.Subject, "%s in %s", kind, language)
					assert.NotEmpty(t, drawn.HTML, "%s in %s", kind, language)
				}
			}
		}
	})

	t.Run("a file that does not hold stops the start", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil))
		a := peopleBefore(t, h, "words")
		broken := errors.New("en.json: sign_in_code has no subject")
		err := wordsOf(func() (*words.Library, error) { return nil, broken }, h, a)
		require.ErrorIs(t, err, broken)
		assert.EqualError(t, err, "reading the words of messages: "+broken.Error())
		assert.Nil(t, a.words.Service)
	})
}
