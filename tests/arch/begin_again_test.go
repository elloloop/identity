// This test enforces that a transaction can begin again:
//
//	What is done in a transaction keeps nothing from one time to the next.
//	Whatever it sets outside of itself it sets on every way to its end, or
//	puts back to where it began as its first step. And it adds to nothing it
//	did not put back.
//
// Why this matters: where two transactions each wait for what the other
// holds, the database ends one of them, and the store begins that one again.
// What stayed from the first time would be told to the caller as if it had
// been kept.
//
// It is a plain `go test` (no build tag) so it runs in the default
// `go test ./...` set and in the dedicated arch CI job.
package arch_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// transactions are the calls that are given what is done in a transaction.
var transactions = []string{"InTx", "Change", "Once"}

func TestATransactionCanBeginAgain(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	read := 0
	require.NoError(t, filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "testdata" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		kept, closures := keptInTransactions(t, source)
		read += closures
		for _, k := range kept {
			t.Errorf("%s:%s. The transaction may begin again: set it as the first step of what is done in it", rel, k)
		}
		return nil
	}))
	assert.Greater(t, read, 150, "the calls that begin a transaction are not found any more")
}

func TestWhatATransactionKeeps(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		do   string // what is done in the transaction
		want []string
	}{
		"it sets nothing outside":                   {do: "n := 1\nn++\nreturn use(ctx, n)"},
		"it sets it on every way":                   {do: "found, err = find(ctx)\nreturn err"},
		"it sets it where nothing failed":           {do: "if found, err = find(ctx); err != nil {\nreturn err\n}\nreturn nil"},
		"it sets it both ways":                      {do: "if ok {\nfound = a\n} else {\nfound = b\n}\nreturn nil"},
		"it is put back first":                      {do: "found = nil\nif ok {\nreturn nil\n}\nfound = a\nreturn nil"},
		"it adds to what it put back":               {do: "count, all = 0, nil\ncount++\nall = append(all, a)\nreturn nil"},
		"only an error leaves it as it was":         {do: "if err != nil {\nreturn err\n}\nif !ok {\nreturn refused()\n}\nfound = a\nreturn nil"},
		"it sets a part of it":                      {do: "made.Address, err = add(ctx)\nreturn err"},
		"the whole is put back, then a part is set": {do: "made = T{}\nif ok {\nreturn nil\n}\nmade.Address, err = add(ctx)\nreturn err"},
		"the whole one way, a part of it the other": {do: "if ok {\nmade = T{}\n} else {\nmade.Address = b\n}\nreturn nil", want: []string{"made"}},
		"a way out before a part is set":            {do: "if ok {\nreturn nil\n}\nmade.Address, err = add(ctx)\nreturn err", want: []string{"made.Address"}},
		"a way out before it is set":                {do: "if ok {\nreturn nil\n}\nfound = a\nreturn nil", want: []string{"found"}},
		"it is set on one way only":                 {do: "if ok {\nfound = a\n}\nreturn nil", want: []string{"found"}},
		"it is set in a loop":                       {do: "for _, x := range list {\nfound = x\n}\nreturn nil", want: []string{"found"}},
		"it is set in one case":                     {do: "switch {\ncase ok:\nfound = a\n}\nreturn nil", want: []string{"found"}},
		"it counts":                                 {do: "count++\nreturn nil", want: []string{"count"}},
		"it adds up":                                {do: "count += 2\nreturn nil", want: []string{"count"}},
		"it adds to a list":                         {do: "all = append(all, a)\nreturn nil", want: []string{"all"}},
		"it writes into a map":                      {do: "by[a] = b\nreturn nil", want: []string{"by"}},
		"another call may end it before it is set":  {do: "if ok {\nreturn save(ctx)\n}\nfound = a\nreturn nil", want: []string{"found"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			source := "package p\nfunc f(ctx C, db D) {\nvar (\nfound, a, b *T\nmade T\nall, list []*T\nby map[*T]*T\ncount int\nok bool\nerr error\n)\n" +
				"_ = db.InTx(ctx, func(ctx C) error {\n" + tt.do + "\n})\n}\n"
			kept, closures := keptInTransactions(t, []byte(source))
			assert.Equal(t, 1, closures)
			var names []string
			for _, k := range kept {
				_, name, _ := strings.Cut(k, " ")
				names = append(names, strings.TrimSuffix(name, " may stay from the time before"))
			}
			assert.Equal(t, tt.want, names)
		})
	}
}

// keptInTransactions reads a file and says what may stay from one time to the next in what it does in transactions, each
// with its line, and in how many places it does something in one.
func keptInTransactions(t *testing.T, source []byte) ([]string, int) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", source, 0)
	require.NoError(t, err)
	var kept []string
	closures := 0
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		to, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !slices.Contains(transactions, to.Sel.Name) {
			return true
		}
		for _, arg := range call.Args {
			do, ok := arg.(*ast.FuncLit)
			if !ok {
				continue
			}
			closures++
			a := attempt{do: do, stays: map[string]token.Pos{}}
			a.sets = a.setInside()
			a.follow(do.Body.List, map[string]bool{}, false)
			for _, name := range slices.Sorted(maps.Keys(a.stays)) {
				kept = append(kept, strconv.Itoa(fset.Position(a.stays[name]).Line)+" "+name+" may stay from the time before")
			}
		}
		return true
	})
	return kept, closures
}

// attempt is what is done in a transaction, one time.
type attempt struct {
	do    *ast.FuncLit
	sets  map[string]token.Pos // what it sets that is not its own, by its name as it is written
	stays map[string]token.Pos // what of that may still be there from the time before
}

// outside returns the name of what e sets where that is not the closure's own.
func (a *attempt) outside(e ast.Expr) (string, bool) {
	root := e
	for {
		if part, ok := root.(*ast.SelectorExpr); ok {
			root = part.X
			continue
		}
		break
	}
	id, ok := root.(*ast.Ident)
	if !ok || id.Name == "_" || id.Name == "err" || id.Obj == nil {
		return "", false
	}
	at := id.Obj.Pos()
	return types.ExprString(e), at < a.do.Pos() || at > a.do.End()
}

func (a *attempt) setInside() map[string]token.Pos {
	sets := map[string]token.Pos{}
	ast.Inspect(a.do.Body, func(n ast.Node) bool {
		if set, ok := n.(*ast.AssignStmt); ok && set.Tok == token.ASSIGN {
			for _, to := range set.Lhs {
				if name, not := a.outside(to); not {
					sets[name] = set.Pos()
				}
			}
		}
		return true
	})
	return sets
}

// follow walks steps and notes what is not set yet wherever they may end without an error. failed says that they are
// what is done about one.
func (a *attempt) follow(steps []ast.Stmt, set map[string]bool, failed bool) {
	set = maps.Clone(set)
	for _, step := range steps {
		a.adds(step, set)
		switch s := step.(type) {
		case *ast.ReturnStmt:
			if failed || isRefusal(s) {
				continue
			}
			for name, at := range a.sets {
				if !isSet(set, name) {
					a.stays[name] = at
				}
			}
		case *ast.IfStmt:
			if s.Init != nil {
				a.surely(s.Init, set)
			}
			a.follow(s.Body.List, set, failed || isFailure(s.Cond))
			if s.Else != nil {
				a.follow([]ast.Stmt{s.Else}, set, failed)
			}
			a.surely(s, set)
		case *ast.BlockStmt:
			a.follow(s.List, set, failed)
		case *ast.ForStmt:
			a.follow(s.Body.List, set, failed)
		case *ast.RangeStmt:
			a.follow(s.Body.List, set, failed)
		case *ast.SwitchStmt:
			for _, one := range s.Body.List {
				a.follow(one.(*ast.CaseClause).Body, set, failed) //nolint:forcetypeassert // A switch holds nothing else.
			}
		default:
			a.surely(step, set)
		}
	}
}

// isSet says whether a name is set, by itself or as a part of what is.
func isSet(set map[string]bool, name string) bool {
	for {
		if set[name] {
			return true
		}
		dot := strings.LastIndexByte(name, '.')
		if dot < 0 {
			return false
		}
		name = name[:dot]
	}
}

// surely adds to set what a step sets on every way through it.
func (a *attempt) surely(step ast.Stmt, set map[string]bool) {
	switch s := step.(type) {
	case *ast.AssignStmt:
		if s.Tok != token.ASSIGN {
			return
		}
		for _, to := range s.Lhs {
			if name, not := a.outside(to); not {
				set[name] = true
			}
		}
	case *ast.BlockStmt:
		for _, one := range s.List {
			a.surely(one, set)
		}
	case *ast.IfStmt:
		if s.Init != nil {
			a.surely(s.Init, set)
		}
		if s.Else == nil {
			return
		}
		here, there := map[string]bool{}, map[string]bool{}
		a.surely(s.Body, here)
		a.surely(s.Else, there)
		for name := range here {
			set[name] = set[name] || isSet(there, name)
		}
		for name := range there {
			set[name] = set[name] || isSet(here, name)
		}
	}
}

// adds notes what a step adds to that was not put back: a count, a sum, a list or a map.
func (a *attempt) adds(step ast.Stmt, set map[string]bool) {
	note := func(to ast.Expr) {
		if name, not := a.outside(to); not && !isSet(set, name) {
			a.stays[name] = step.Pos()
		}
	}
	switch s := step.(type) {
	case *ast.IncDecStmt:
		note(s.X)
	case *ast.AssignStmt:
		for i, to := range s.Lhs {
			if into, ok := to.(*ast.IndexExpr); ok {
				note(into.X)
			}
			if s.Tok != token.ASSIGN && s.Tok != token.DEFINE {
				note(to)
			}
			if i >= len(s.Rhs) {
				continue
			}
			if call, ok := s.Rhs[i].(*ast.CallExpr); ok && types.ExprString(call.Fun) == "append" &&
				types.ExprString(call.Args[0]) == types.ExprString(to) {
				note(to)
			}
		}
	}
}

// isFailure says whether a condition is that something failed.
func isFailure(cond ast.Expr) bool {
	return types.ExprString(cond) == "err != nil"
}

// isRefusal says whether a way out can only be an error: what it returns is made without the transaction.
func isRefusal(out *ast.ReturnStmt) bool {
	if len(out.Results) != 1 {
		return false
	}
	call, ok := out.Results[0].(*ast.CallExpr)
	return ok && !slices.ContainsFunc(call.Args, func(arg ast.Expr) bool { return types.ExprString(arg) == "ctx" })
}
