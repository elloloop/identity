// This test enforces that what is shipped is the server alone:
//
//	Neither program is built from anything that is made for tests, and
//	neither can be told by its environment what only a host in Go may give:
//	another clock, no timers, another world outside, another pool.
//
// Why this matters: each of these switches off something the server's safety
// rests on. A clock that somebody else moves brings an old token back, and a
// certificate that somebody else names lets a stranger answer for a provider.
//
// It is a plain `go test` (no build tag) so it runs in the default
// `go test ./...` set and in the dedicated arch CI job.
package arch_test

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shippedModule is how this module's own packages begin.
const shippedModule = "github.com/elloloop/identity/"

// shippedForHosts are the fields of identityserver.Options that only a host in Go sets.
var shippedForHosts = []string{"Clock", "ByHand", "Outside", "DatabasePool"}

// shippedForTests matches the packages that are made for tests, of this module, of Go and of others.
var shippedForTests = regexp.MustCompile(
	`^(?:testing(?:/.*)?|net/http/httptest|go\.uber\.org/zap/zaptest(?:/.*)?|github\.com/(?:stretchr|testcontainers)/.*|` +
		regexp.QuoteMeta(shippedModule) + `tests(?:/.*)?)$`)

// shippedVariable matches the name of a variable of the environment, and shippedForbidden one that sets such a field.
var (
	shippedVariable  = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)
	shippedForbidden = regexp.MustCompile(`_(?:CLOCK|NOW|BY_HAND|OUTSIDE|RESOLVER|ROOTS|DATABASE_POOL)(?:_|$)`)
)

func TestTheBinaryOffersNothingOfATest(t *testing.T) {
	t.Parallel()
	for _, program := range []string{"cmd/identity", "cmd/identity-gate"} {
		t.Run(program, func(t *testing.T) {
			t.Parallel()
			packages := shippedPackages(t, program)

			t.Run("is built from nothing that is made for tests", func(t *testing.T) {
				t.Parallel()
				for dir, built := range packages {
					for _, path := range built.Imports {
						assert.NotRegexp(t, shippedForTests, path, "%s imports it, and %s is built from that", dir, program)
					}
				}
			})

			t.Run("cannot be told what only a host gives", func(t *testing.T) {
				t.Parallel()
				variables := 0
				for dir, built := range packages {
					for _, name := range built.GoFiles {
						file := shippedSource(t, dir, name)
						// A clock is set in many places further in, from the one that is handed on here.
						if dir == program || dir == "identityserver" || dir == "internal/config" {
							assert.Empty(t, file.setsForHosts(), "only what a host in Go gave may be handed on")
						}
						for _, literal := range file.texts() {
							text, err := strconv.Unquote(literal.Value)
							require.NoError(t, err)
							if !shippedVariable.MatchString(text) {
								continue
							}
							variables++
							assert.NotRegexp(t, shippedForbidden, text, "%s names it", file.at(literal))
						}
					}
				}
				if program == "cmd/identity" {
					assert.NotZero(t, variables, "the server is set up by its environment")
				}
			})
		})
	}
}

// shippedPackages returns the packages of this module that program is built from, by their folder.
func shippedPackages(t *testing.T, program string) map[string]*build.Package {
	t.Helper()
	image := build.Default
	image.GOOS, image.GOARCH, image.CgoEnabled, image.BuildTags = "linux", "amd64", false, nil
	packages := map[string]*build.Package{}
	for next := []string{program}; len(next) > 0; next = next[1:] {
		dir := next[0]
		if _, known := packages[dir]; known {
			continue
		}
		built, err := image.ImportDir(filepath.Join(repoRoot(t), filepath.FromSlash(dir)), 0)
		require.NoError(t, err)
		packages[dir] = built
		for _, path := range built.Imports {
			if own, ok := strings.CutPrefix(path, shippedModule); ok {
				next = append(next, own)
			}
		}
	}
	require.Greater(t, len(packages), 1, "%s is built from packages of this module", program)
	return packages
}

func shippedSource(t *testing.T, dir, name string) source {
	t.Helper()
	set := token.NewFileSet()
	syntax, err := parser.ParseFile(
		set, filepath.Join(repoRoot(t), filepath.FromSlash(dir), name), nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	return source{path: dir + "/" + name, dir: dir, set: set, syntax: syntax}
}

// texts are the strings the file writes out, without the paths it imports.
func (s source) texts() []*ast.BasicLit {
	var texts []*ast.BasicLit
	ast.Inspect(s.syntax, func(n ast.Node) bool {
		if _, imports := n.(*ast.ImportSpec); imports {
			return false
		}
		if literal, ok := n.(*ast.BasicLit); ok && literal.Kind == token.STRING {
			texts = append(texts, literal)
		}
		return true
	})
	return texts
}

// setsForHosts is where the file sets a field that only a host sets, to anything but that field of what it was given.
func (s source) setsForHosts() []string {
	var sets []string
	check := func(at ast.Node, field string, value ast.Expr) {
		if slices.Contains(shippedForHosts, field) && !handsOn(value, field) {
			sets = append(sets, s.at(at)+" sets "+field)
		}
	}
	ast.Inspect(s.syntax, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.KeyValueExpr:
			if key, ok := n.Key.(*ast.Ident); ok {
				check(n, key.Name, n.Value)
			}
		case *ast.AssignStmt:
			for i, to := range n.Lhs {
				if field, ok := to.(*ast.SelectorExpr); ok {
					check(n, field.Sel.Name, n.Rhs[min(i, len(n.Rhs)-1)])
				}
			}
		}
		return true
	})
	return sets
}

// handsOn reports whether value is the field of that name of something else, as it is or converted.
func handsOn(value ast.Expr, field string) bool {
	if converted, ok := value.(*ast.CallExpr); ok && len(converted.Args) == 1 {
		value = converted.Args[0]
	}
	from, ok := value.(*ast.SelectorExpr)
	return ok && from.Sel.Name == field
}
