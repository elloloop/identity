package docs_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// programProseRe takes the text of a page that is read as sentences: its paragraphs, list items and table cells.
var programProseRe = regexp.MustCompile(`(?s)<(?:p|li|td)(?:\s[^>]*)?>(.*?)</(?:p|li|td)>`)

// TestTheTwoPagesOfProgramsAreReached keeps the two pages about programs linked: to each other, and from the pages
// about the rule of a tenant, about non-human identities and about apps. That the menu has them and that no link
// leads nowhere, TestSiteBuildsWithItsPages reads of the built site.
func TestTheTwoPagesOfProgramsAreReached(t *testing.T) {
	t.Parallel()
	const to, maker = `href="/identity/docs/auth/programs"`, `href="/identity/docs/auth/writing-a-program"`
	assert.Contains(t, mustReadPage(t, programsPage).text, maker)
	assert.Contains(t, mustReadPage(t, programsMakerPage).text, to)
	for _, from := range []string{"tenants/rule", "users/non-human-identities", "auth/single-sign-on"} {
		assert.Contains(t, mustReadPage(t, "docs-site/src/pages/docs/"+from+".astro").text, to, from)
	}

	for _, path := range []string{programsPage, programsMakerPage} {
		page := mustReadPage(t, path)
		titles := programSections(page)
		slices.Sort(titles)
		assert.Equal(t, titles, slices.Compact(slices.Clone(titles)), "%s says a heading twice", path)

		for _, part := range programProseRe.FindAllStringSubmatch(page.text, -1) {
			for _, sentence := range strings.SplitAfter(plainText(part[1]), ". ") {
				assert.Less(t, len(strings.Fields(sentence)), 40, "%s: %s", path, sentence)
			}
		}
	}
}
