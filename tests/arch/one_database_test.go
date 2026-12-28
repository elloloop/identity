package arch_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// anotherDatabaseRe finds a database the server had beside Postgres, and the variable that chose between them.
var anotherDatabaseRe = regexp.MustCompile(`(?i)sqlite|\bmemory[ -]driver|GATEWAY_REPO_DRIVER`)

// mayNameAnotherDatabase are the files, and the folders where a name ends with a slash, that may name one, each for the
// reason beside it.
var mayNameAnotherDatabase = map[string]string{
	"tests/arch/one_database_test.go":           "this rule carries the names as data",
	"internal/config/config.go":                 "the table of the removed variables",
	"internal/config/removed_variables_test.go": "the test of that table",
	"tests/smoke/config_validation_test.go":     "starts a server with each of those variables",
	"tests/docs/pages_running_test.go":          "holds the pages to leaving them out",
	"docs/UPGRADE.md":                           "tells a server of before what to do about them",
	"docs/adr/":                                 "a decision record says what held when it was written",
	"internal/repo/postgres/migrations/":        "a migration that was applied is never edited",
}

// TestThereIsOneDatabase holds the server to Postgres: it has no package, no library and no setting for another
// database, and nothing it is built, run or explained with offers one.
func TestThereIsOneDatabase(t *testing.T) {
	root := repoRoot(t)

	entries, err := os.ReadDir(filepath.Join(root, "internal", "repo"))
	require.NoError(t, err)
	for _, entry := range entries {
		if entry.IsDir() {
			assert.Equal(t, "postgres", entry.Name(), "internal/repo has a folder for another database")
		}
	}

	modules, err := os.ReadFile(filepath.Join(root, "go.mod"))
	require.NoError(t, err)
	assert.NotRegexp(t, anotherDatabaseRe, string(modules), "go.mod")

	used := map[string]bool{}
	forEachAuthoredFile(t, root, func(rel, text string) {
		found := anotherDatabaseRe.FindStringIndex(text)
		if found == nil {
			return
		}
		for name := range mayNameAnotherDatabase {
			if rel == name || strings.HasSuffix(name, "/") && strings.HasPrefix(rel, name) {
				used[name] = true
				return
			}
		}
		assert.Failf(t, "another database than Postgres", "%s:%d says %q",
			rel, 1+strings.Count(text[:found[0]], "\n"), text[found[0]:found[1]])
	})
	for name, why := range mayNameAnotherDatabase {
		assert.True(t, used[name], "%s names no other database any more (%s): take it out of the list", name, why)
	}
}
