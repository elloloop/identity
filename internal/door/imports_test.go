package door

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stepsShapes is the one package that is not of the standard library and that a door may import.
const stepsShapes = "github.com/elloloop/identity/internal/identity"

// stepsOutside says whether an import lets a decision hang on more than its visitor, or keep something: a file, the
// network, a lock, chance, a log or the process.
func stepsOutside(path string) bool {
	if path == stepsShapes {
		return false
	}
	first, _, _ := strings.Cut(path, "/")
	return strings.Contains(first, ".") || slices.Contains([]string{
		"C", "context", "crypto/rand", "database/sql", "embed", "io/fs", "io/ioutil", "log", "log/slog", "math/rand",
		"math/rand/v2", "net", "net/http", "os", "os/exec", "os/signal", "os/user", "path/filepath", "runtime", "sync",
		"sync/atomic", "syscall", "unsafe",
	}, path)
}

// stepsVariables are the package variables some files declare.
func stepsVariables(files ...*ast.File) map[string]bool {
	variables := map[string]bool{}
	for _, file := range files {
		for _, declared := range file.Decls {
			group, ok := declared.(*ast.GenDecl)
			if !ok || group.Tok != token.VAR {
				continue
			}
			for _, spec := range group.Specs {
				if values, ok := spec.(*ast.ValueSpec); ok {
					for _, name := range values.Names {
						variables[name.Name] = true
					}
				}
			}
		}
	}
	delete(variables, "_")
	return variables
}

// stepsRoot is the name an expression begins with, such as list in list[0].field, or empty.
func stepsRoot(expression ast.Expr) string {
	for {
		switch e := expression.(type) {
		case *ast.Ident:
			return e.Name
		case *ast.IndexExpr:
			expression = e.X
		case *ast.ParenExpr:
			expression = e.X
		case *ast.SelectorExpr:
			expression = e.X
		case *ast.SliceExpr:
			expression = e.X
		case *ast.StarExpr:
			expression = e.X
		default:
			return ""
		}
	}
}

// stepsChanges says whether a call may write into the list or the map it is given first.
func stepsChanges(call *ast.CallExpr) bool {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return slices.Contains([]string{"append", "clear", "copy", "delete"}, f.Name)
	case *ast.SelectorExpr:
		of := stepsRoot(f.X)
		return (of == "slices" && slices.Contains([]string{
			"Compact", "CompactFunc", "Delete", "DeleteFunc", "Grow", "Insert", "Replace", "Reverse", "Sort", "SortFunc",
			"SortStableFunc",
		}, f.Sel.Name)) || (of == "maps" && slices.Contains([]string{"Copy", "DeleteFunc", "Insert"}, f.Sel.Name))
	default:
		return false
	}
}

// stepsFaults lists what in a file makes a decision more than a function of its visitor.
func stepsFaults(file *ast.File, variables map[string]bool) []string {
	var faults []string
	for _, imported := range file.Imports {
		if path := strings.Trim(imported.Path.Value, "\"`"); stepsOutside(path) {
			faults = append(faults, "imports "+path)
		}
	}
	writes := func(expression ast.Expr) {
		if name := stepsRoot(expression); variables[name] {
			faults = append(faults, "writes "+name)
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.SelectorExpr:
			clock := []string{"After", "AfterFunc", "NewTicker", "NewTimer", "Now", "Since", "Sleep", "Tick", "Until"}
			if stepsRoot(n.X) == "time" && slices.Contains(clock, n.Sel.Name) {
				faults = append(faults, "asks time."+n.Sel.Name)
			}
		case *ast.AssignStmt:
			if n.Tok != token.DEFINE {
				for _, left := range n.Lhs {
					writes(left)
				}
			}
		case *ast.IncDecStmt:
			writes(n.X)
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				writes(n.X)
			}
		case *ast.CallExpr:
			if len(n.Args) > 0 && stepsChanges(n) {
				writes(n.Args[0])
			}
		}
		return true
	})
	return faults
}

func TestDoorImportsOnlyIdentity(t *testing.T) {
	t.Parallel()

	t.Run("the package", func(t *testing.T) {
		t.Parallel()
		names, err := filepath.Glob("*.go")
		require.NoError(t, err)
		names = slices.DeleteFunc(names, func(name string) bool { return strings.HasSuffix(name, "_test.go") })
		require.Contains(t, names, "door.go")

		files := make([]*ast.File, 0, len(names))
		for _, name := range names {
			file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
			require.NoError(t, err)
			files = append(files, file)
		}
		variables := stepsVariables(files...)
		for n, file := range files {
			assert.Empty(t, stepsFaults(file, variables), names[n])
		}
	})

	// What it finds, so that finding nothing in the package says something.
	for _, c := range []struct {
		name, source string
		want         []string
	}{
		{"the shapes, and the standard library", `import ("slices"; "` + stepsShapes + `")`, nil},
		{"another package of this module", `import "github.com/elloloop/identity/internal/store"`, []string{
			"imports github.com/elloloop/identity/internal/store",
		}},
		{"a package of somebody else's", `import "example.com/clock"`, []string{"imports example.com/clock"}},
		{"a file and a lock", `import ("os"; "sync")`, []string{"imports os", "imports sync"}},
		{"the clock", `import "time"; func f() int64 { return time.Now().UnixMilli() }`, []string{"asks time.Now"}},
		{"a length of time", `import "time"; const day = 24 * time.Hour`, nil},
		{"a list that is only read", `var list = []string{"a"}; func f() string { return list[0] }`, nil},
		{"one that is replaced", `var list []string; func f() { list = nil }`, []string{"writes list"}},
		{"one that is written into", `var list []string; func f() { list[0] = "a" }`, []string{"writes list"}},
		{"one that is added to", `var list []string; func f() []string { return append(list, "a") }`, []string{"writes list"}},
		{
			"one that is sorted", `import "slices"; var list []string; func f() { slices.Sort(list) }`,
			[]string{"writes list"},
		},
		{"a count", `var count int; func f() { count++ }`, []string{"writes count"}},
		{"one that is handed out", `var count int; func f() *int { return &count }`, []string{"writes count"}},
		{"a list of its own", `var list []string; func f() { own := []string{"b"}; own[0] = "a"; _ = own }`, nil},
	} {
		t.Run("finds in a file: "+c.name, func(t *testing.T) {
			t.Parallel()
			file, err := parser.ParseFile(
				token.NewFileSet(), "made.go", "package made; "+c.source, parser.SkipObjectResolution)
			require.NoError(t, err)
			assert.Equal(t, c.want, stepsFaults(file, stepsVariables(file)))
		})
	}
}
