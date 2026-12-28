package words

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestEnglishWordsOfWays holds the news of the ways into an account to what it has to say whatever is missing. None of
// it leads anywhere, as a person who is told of something they did not do opens the product by themselves, but the news
// of a program: it names the page that ends it, without a token.
func TestEnglishWordsOfWays(t *testing.T) {
	t.Parallel()
	for _, kind := range englishKinds(t, "ways") {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			w := englishWords(t, kind)
			assert.Equal(t, slices.Contains(signedIn, kind), w.Button != "")
			fields, secret := exampleOf(kind, "Acme", englishNow)
			assert.Empty(t, secret)
			englishNews(t, testLibrary(t), w, fields)
		})
	}
}
