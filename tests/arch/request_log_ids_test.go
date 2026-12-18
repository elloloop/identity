// This test enforces that a line logged while serving a request carries the
// request's ids:
//
//	In shipped code, a zap level call (Debug, Info, Warn, Error) inside a
//	function that holds a request's context — a context.Context parameter,
//	or an *http.Request — logs through observability.LoggerFor.
//
// Why this matters: LoggerFor is what puts trace_id, span_id and request_id
// on a line and links the exported record to its span. A line logged on the
// bare logger cannot be found by the id a caller quotes, and the request it
// belonged to cannot be read end to end. The compiler cannot see the
// difference: both are *zap.Logger calls.
//
// A closure that declares its own context parameter is judged by that
// parameter. Code with no request context (boot, background loops started
// without one) is out of scope: there is no request to name.
package arch_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// requestLogRoots are the shipped roots whose request paths log. cmd only
// boots the server, and internal/observability is where LoggerFor lives.
var (
	requestLogRoots      = []string{"internal", "pkg", "identityserver"}
	requestLogExemptDirs = []string{"internal/observability"}
)

var (
	logLevels   = map[string]bool{"Debug": true, "Info": true, "Warn": true, "Error": true}
	loggerNamed = regexp.MustCompile(`(?i)(logger|^log|\.log)$`)
)

// minRequestLogCalls guards the walker: far fewer request-path log calls than
// the code holds means the scan found nothing to judge.
const minRequestLogCalls = 300

func TestRequestPathLogsCarryRequestIDs(t *testing.T) {
	root := repoRoot(t)

	var violations []string
	calls := 0
	for _, sr := range requestLogRoots {
		err := filepath.WalkDir(filepath.Join(root, sr), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel := filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
			if d.IsDir() {
				for _, exempt := range requestLogExemptDirs {
					if rel == exempt {
						return filepath.SkipDir
					}
				}
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			n, v := bareRequestLogCalls(t, path, rel)
			calls += n
			violations = append(violations, v...)
			return nil
		})
		if err != nil {
			t.Fatalf("walking %q: %v", sr, err)
		}
	}
	if calls < minRequestLogCalls {
		t.Fatalf("found %d request-path log calls, want at least %d; the walker is misconfigured", calls, minRequestLogCalls)
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Errorf("%d log call(s) inside a request path do not go through observability.LoggerFor, "+
			"so their lines carry no trace_id, span_id or request_id:\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}

// bareRequestLogCalls returns how many log calls in the file sit inside a
// request path, and those among them that bypass LoggerFor.
func bareRequestLogCalls(t *testing.T, path, rel string) (int, []string) {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", rel, err)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", rel, err)
	}
	text := func(n ast.Node) string {
		return string(src[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
	}

	calls := 0
	var violations []string
	var walk func(body ast.Node, inRequest bool)
	walk = func(body ast.Node, inRequest bool) {
		ast.Inspect(body, func(n ast.Node) bool {
			if n == body {
				return true
			}
			switch v := n.(type) {
			case *ast.FuncLit:
				inner := inRequest
				if has, declared := requestContextParam(v.Type); declared {
					inner = has
				}
				walk(v.Body, inner)
				return false
			case *ast.CallExpr:
				sel, ok := v.Fun.(*ast.SelectorExpr)
				if !ok || !inRequest || !logLevels[sel.Sel.Name] {
					return true
				}
				recv := text(sel.X)
				if !isLoggerReceiver(recv) {
					return true
				}
				calls++
				if !strings.HasPrefix(recv, "observability.LoggerFor(") {
					violations = append(violations, rel+":"+strconv.Itoa(fset.Position(v.Pos()).Line)+": "+recv+"."+sel.Sel.Name)
				}
			}
			return true
		})
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		has, _ := requestContextParam(fn.Type)
		walk(fn.Body, has)
	}
	return calls, violations
}

// requestContextParam reports whether ft's parameters hold a usable request
// context (a named context.Context, or a named *http.Request), and whether it
// declares a context.Context parameter at all, named or blank.
func requestContextParam(ft *ast.FuncType) (has, declared bool) {
	if ft.Params == nil {
		return false, false
	}
	for _, field := range ft.Params.List {
		named := len(field.Names) > 0 && field.Names[0].Name != "_"
		switch typ := field.Type.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := typ.X.(*ast.Ident); ok && pkg.Name == "context" && typ.Sel.Name == "Context" {
				declared = true
				has = has || named
			}
		case *ast.StarExpr:
			if se, ok := typ.X.(*ast.SelectorExpr); ok && se.Sel.Name == "Request" {
				if pkg, ok := se.X.(*ast.Ident); ok && pkg.Name == "http" {
					has = has || named
				}
			}
		}
	}
	return has, declared
}

// isLoggerReceiver reports whether recv, a level method's receiver as written,
// is a *zap.Logger by this codebase's naming: a logger variable or field, one
// derived from it with With, the global zap.L(), or LoggerFor itself.
func isLoggerReceiver(recv string) bool {
	if strings.HasPrefix(recv, "observability.LoggerFor(") || recv == "zap.L()" {
		return true
	}
	if i := strings.Index(recv, ".With("); i > 0 {
		recv = recv[:i]
	}
	return !strings.Contains(recv, "(") && loggerNamed.MatchString(recv)
}
