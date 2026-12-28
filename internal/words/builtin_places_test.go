package words

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestEnglishWordsOfPlaces holds the news of a place in a company to naming that company, also where nothing else is
// known.
func TestEnglishWordsOfPlaces(t *testing.T) {
	t.Parallel()
	for _, kind := range englishKinds(t, "places") {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			w := englishWords(t, kind)
			assert.Equal(t, 1, strings.Count(w.Subject, "{tenant}"))
			assert.GreaterOrEqual(t, strings.Count(w.Body, "{tenant}"), 1)
			fields, _ := exampleOf(kind, "Acme", englishNow)
			full, bare := englishNews(t, testLibrary(t), w, fields)
			for _, sh := range []sheet{full, bare} {
				assert.Equal(t, 1, strings.Count(sh.Subject, "Acme"), sh.Subject)
				assert.Contains(t, englishText(sh), "Acme")
				if kind == "place_ended" || kind == "place_ends_soon" {
					assert.Contains(t, englishText(sh), "Your account stays")
				}
			}
		})
	}
}
