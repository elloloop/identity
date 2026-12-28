// This test enforces that the server has one clock:
//
//	Nothing under internal reads the machine's clock by itself. An area takes
//	the time from the clock in its Deps, a package that wants a time.Time is
//	handed one, and a statement of the database is given the time it compares
//	with.
//
// Why this matters: a host may give the server its clock. Whatever reads
// another one then disagrees about what has expired, and a rule about days
// and months cannot be tested by moving a clock.
//
// It is a plain `go test` (no build tag) so it runs in the default
// `go test ./...` set and in the dedicated arch CI job.
package arch_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clockHomes are the packages that may read the machine's clock.
var clockHomes = map[string]string{
	"internal/identity":        "NowMs, the server's own clock where a host gives none",
	"internal/observability":   "the stopwatch, and when what is watched is sent on",
	"internal/store/storetest": "helps tests and ships in nothing",
}

// clockReaders are the files that read the machine's clock beside those
// packages. The list only gets shorter: a file that is not on it takes its
// clock from its caller, and one that no longer reads the machine's leaves it.
var clockReaders = []string{
	// These measure how long something takes or count log lines by the
	// second, both in real time.
	"internal/middleware/logging.go",
	"internal/middleware/metrics.go",
	"internal/refusal/sampling.go",
	// The library that checks an id token reads the machine's clock, and is
	// told how far that is from the server's.
	"internal/apps/appgate/identity.go",
	// The older calls.
	"internal/repo/postgres/repo.go",
	"internal/service/admin_api.go",
	"internal/service/auth.go",
	"internal/service/expiring_cache.go",
	"internal/service/host_default_adoption.go",
	"internal/service/native_products.go",
	"internal/service/project_console.go",
	"internal/service/project_email_delivery.go",
	"internal/service/project_resolver_cache.go",
	"internal/service/project_secrets.go",
}

// clockFuncs are the functions of package time that read the machine's clock.
var clockFuncs = []string{"Now", "Since", "Until"}

// databaseClock matches a statement that asks the database for the time.
var databaseClock = regexp.MustCompile(
	`(?i)\b(?:now|clock_timestamp|statement_timestamp|transaction_timestamp|timeofday)\s*\(|` +
		`\b(?:current_timestamp|current_date|current_time|localtimestamp|localtime)\b`)

func TestNoAreaReadsAnotherClock(t *testing.T) {
	t.Parallel()

	t.Run("no file under internal reads the machine's clock", func(t *testing.T) {
		t.Parallel()
		readers := map[string][]string{}
		walkSources(t, "internal", func(file source) {
			if _, home := clockHomes[file.dir]; home {
				return
			}
			if at := file.clockReads(); len(at) > 0 {
				readers[file.path] = at
			}
		})
		for path, at := range readers {
			assert.Contains(t, clockReaders, path,
				"%s reads the machine's clock: take the time from the clock the package is handed", strings.Join(at, ", "))
		}
		for _, path := range clockReaders {
			assert.Contains(t, readers, path, "%s reads no clock: take it off the list", path)
		}
	})

	t.Run("no statement of internal/store asks the database for the time", func(t *testing.T) {
		t.Parallel()
		statements := 0
		walkSources(t, "internal/store", func(file source) {
			ast.Inspect(file.syntax, func(n ast.Node) bool {
				literal, ok := n.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				text, err := strconv.Unquote(literal.Value)
				require.NoError(t, err)
				statements++
				assert.NotRegexp(t, databaseClock, text, "%s: hand the statement the time as an argument", file.at(literal))
				return true
			})
		})
		require.NotZero(t, statements)
	})
}

// source is one Go file of the repository that is no test.
type source struct {
	path, dir string
	set       *token.FileSet
	syntax    *ast.File
}

// at is where n is, as path:line.
func (s source) at(n ast.Node) string {
	return s.path + ":" + strconv.Itoa(s.set.Position(n.Pos()).Line)
}

// clockReads is where the file names a function that reads the machine's
// clock, whether it calls it or hands it on.
func (s source) clockReads() []string {
	name := ""
	for _, spec := range s.syntax.Imports {
		if spec.Path.Value != `"time"` {
			continue
		}
		name = "time"
		if spec.Name != nil {
			name = spec.Name.Name
		}
	}
	if name == "" {
		return nil
	}
	var reads []string
	ast.Inspect(s.syntax, func(n ast.Node) bool {
		selector, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if from, ok := selector.X.(*ast.Ident); ok && from.Name == name && slices.Contains(clockFuncs, selector.Sel.Name) {
			reads = append(reads, s.at(selector))
		}
		return true
	})
	return reads
}

// walkSources calls visit with every Go file under dir that is no test.
func walkSources(t *testing.T, dir string, visit func(source)) {
	t.Helper()
	root := repoRoot(t)
	err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		set := token.NewFileSet()
		syntax, err := parser.ParseFile(set, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		visit(source{path: rel, dir: filepath.ToSlash(filepath.Dir(rel)), set: set, syntax: syntax})
		return nil
	})
	require.NoError(t, err)
}
