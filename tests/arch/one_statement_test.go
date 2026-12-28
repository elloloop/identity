// This test keeps one writer for the settings of a project, so that every change of them goes through the same check,
// raises their version and is seen by the writers that hold them.
package arch_test

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	// changesSettings matches a statement that changes the settings of a project that is there.
	changesSettings = regexp.MustCompile(
		`(?is)\bUPDATE\s+projects\s+SET\b[^;]*?\bconfig_json\s*=|\bINSERT\s+INTO\s+projects\b[^;]*\bDO\s+UPDATE\b[^;]*?` +
			`\bconfig_json\s*=`)
	// startsWithSettings matches a statement that makes a project with settings it is given.
	startsWithSettings = regexp.MustCompile(`(?is)\bINSERT\s+INTO\s+projects\s*\([^)]*\bconfig_json\b[^)]*\)\s*` +
		`VALUES\s*\([^;]*::jsonb`)
)

// makersWithSettings are the files that write the column as they make a project. The list only gets shorter.
var makersWithSettings = []string{
	"internal/repo/postgres/project_members.go",
	"internal/repo/postgres/project_store.go",
}

func TestASingleStatementWritesAConfiguration(t *testing.T) {
	var changes, makes []string
	programSources(t, func(s source) {
		if strings.Contains(s.path, "/migrations/") {
			return
		}
		for _, literal := range s.texts() {
			text, err := strconv.Unquote(literal.Value)
			require.NoError(t, err)
			if changesSettings.MatchString(text) {
				changes = append(changes, s.path)
			}
			// The statement that makes a project with no settings yet writes them out as an empty object.
			if startsWithSettings.MatchString(text) && !strings.Contains(text, "'{}'::jsonb") {
				makes = append(makes, s.path)
			}
		}
	})
	assert.Equal(t, []string{"internal/store/projects.go"}, changes, "one statement changes the settings of a project")
	slices.Sort(makes)
	assert.Equal(t, makersWithSettings, slices.Compact(makes), "who makes a project with settings")
}
