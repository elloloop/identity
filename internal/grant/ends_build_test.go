package grant

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two types of the package app that end everything by one call. The first has the apps and the programs in it, and
// the second the sessions and the programs.
const (
	endsOpenings = "openings"
	endsProofs   = "proofsGone"
)

// A program goes on without anybody looking on. So whatever takes from a person what their yes stood on has to end the
// grant in the same transaction, and it does so where it is handed all of what ends, and not the apps or the sessions
// alone.
func TestEveryEndingReachesPrograms(t *testing.T) {
	t.Parallel()
	source := endsReading(t, "..", "github.com/elloloop/identity/internal/")
	calls, given := source.calls(), source.given()
	assert.GreaterOrEqual(t, len(calls), 20, "the calls are not found as they should be")
	assert.GreaterOrEqual(t, len(given), 14, "the makers are not found as they should be")
	assert.Empty(t, endsLeft(calls, given), "a program would live on after what it stood on")
}

// What the test above finds in packages where it is known what is wrong.
func TestAMakerThatHandsOutAPartIsFound(t *testing.T) {
	t.Parallel()
	source := endsReading(t, "testdata/ends", "github.com/elloloop/identity/internal/grant/testdata/ends/")
	calls, given := source.calls(), source.given()
	assert.Len(t, calls, 5)
	assert.Len(t, given, 8)
	assert.Equal(t, []string{
		"app/app.go:50: groups.Deps.Ending is handed nothing, and not proofsGone",
		"app/app.go:55: places.Deps.Apps is handed a.apps of app/app.go:42, and not openings",
		"app/app.go:56: places.Deps.Proving is handed a.session of app/app.go:56, and not proofsGone",
		"app/app.go:62: places.Deps.Apps is handed openings{…} of app/app.go:62, and not openings",
		"visits/visits.go:18: visits.End calls End, and no maker hands visits what is openings",
		"visits/visits.go:25: visits.Close calls Recheck of something whose type nobody sees",
	}, endsLeft(calls, given))
}

// endsSource is the source of the packages in one folder, each by its path from there.
type endsSource struct {
	folder, imported string
	files            *token.FileSet
	packages         map[string][]*ast.File
}

// endsCall is one call of End, Recheck or Unproved of what somebody is handed. joined is the type that this has to be,
// and empty where the source does not say.
type endsCall struct{ at, pkg, in, called, joined string }

// endsGiven is one need of an area that a maker fills: the type that it has to be, and what it is.
type endsGiven struct{ at, pkg, need, joined, is string }

// endsLeft says what is wrong with some calls, and with what those who make the calls are given.
func endsLeft(calls []endsCall, given []endsGiven) []string {
	var left []string
	handed := map[string]bool{}
	for _, g := range given {
		handed[g.pkg+" "+g.joined] = true
		if g.is != g.joined {
			left = append(left, fmt.Sprintf("%s: %s.%s is handed %s, and not %s", g.at, path.Base(g.pkg), g.need, g.is, g.joined))
		}
	}
	for _, c := range calls {
		switch {
		case c.joined == "":
			left = append(left, fmt.Sprintf("%s: %s.%s calls %s of something whose type nobody sees", c.at, path.Base(c.pkg), c.in, c.called))
		case !handed[c.pkg+" "+c.joined]:
			left = append(left, fmt.Sprintf("%s: %s.%s calls %s, and no maker hands %s what is %s",
				c.at, path.Base(c.pkg), c.in, c.called, path.Base(c.pkg), c.joined))
		}
	}
	slices.Sort(left)
	return left
}

// endsReading reads every package in a folder and below it, whose paths begin with imported.
func endsReading(t *testing.T, folder, imported string) *endsSource {
	t.Helper()
	s := &endsSource{folder: folder, imported: imported, files: token.NewFileSet(), packages: map[string][]*ast.File{}}
	require.NoError(t, filepath.WalkDir(folder, func(at string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir() && entry.Name() == "testdata":
			return filepath.SkipDir
		case entry.IsDir() || !strings.HasSuffix(at, ".go") || strings.HasSuffix(at, "_test.go"):
			return nil
		}
		file, err := parser.ParseFile(s.files, at, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		pkg, err := filepath.Rel(folder, filepath.Dir(at))
		if err != nil {
			return err
		}
		s.packages[filepath.ToSlash(pkg)] = append(s.packages[filepath.ToSlash(pkg)], file)
		return nil
	}))
	return s
}

// at is a place in the source as somebody looks for it.
func (s *endsSource) at(pos token.Pos) string {
	place := s.files.Position(pos)
	inside := strings.TrimPrefix(filepath.ToSlash(place.Filename), filepath.ToSlash(s.folder)+"/")
	return inside + ":" + strconv.Itoa(place.Line)
}

// typesOf calls do for every type that a package declares.
func (s *endsSource) typesOf(pkg string, do func(name string, declared ast.Expr)) {
	for _, file := range s.packages[pkg] {
		for _, one := range file.Decls {
			group, is := one.(*ast.GenDecl)
			if !is || group.Tok != token.TYPE {
				continue
			}
			for _, spec := range group.Specs {
				declared := spec.(*ast.TypeSpec)
				do(declared.Name.Name, declared.Type)
			}
		}
	}
}

// joined says which of the two types a need has to be, or "" for one that ends nothing. An area may name its need by an
// interface of its own.
func (s *endsSource) joined(pkg string, need ast.Expr) string {
	switch need := need.(type) {
	case *ast.SelectorExpr:
		switch types.ExprString(need) {
		case "identity.Apps":
			return endsOpenings
		case "identity.Ending":
			return endsProofs
		}
	case *ast.Ident:
		found := ""
		s.typesOf(pkg, func(name string, declared ast.Expr) {
			own, is := declared.(*ast.InterfaceType)
			if !is || name != need.Name {
				return
			}
			for _, method := range own.Methods.List {
				switch {
				case len(method.Names) == 0:
					found = max(found, s.joined(pkg, method.Type))
				case method.Names[0].Name == "Unproved":
					found = endsProofs
				case method.Names[0].Name == "Recheck":
					found = endsOpenings
				}
			}
		})
		return found
	}
	return ""
}

// needs are the fields of each struct of a package that have to be one of the two types, and which.
func (s *endsSource) needs(pkg string) map[string]map[string]string {
	found := map[string]map[string]string{}
	s.typesOf(pkg, func(name string, declared ast.Expr) {
		if kept, is := declared.(*ast.StructType); is {
			found[name] = s.fields(pkg, kept.Fields)
		}
	})
	return found
}

// fields are those of a list, of a struct or of what a function takes, that have to be one of the two types.
func (s *endsSource) fields(pkg string, list *ast.FieldList) map[string]string {
	found := map[string]string{}
	for _, field := range list.List {
		joined := s.joined(pkg, field.Type)
		if joined == "" {
			continue
		}
		for _, name := range field.Names {
			found[name.Name] = joined
		}
		if len(field.Names) == 0 {
			found[endsLast(field.Type)] = joined
		}
	}
	return found
}

// calls are all calls of what ends something, but those of the apps, which end their own, and of the two types
// themselves.
func (s *endsSource) calls() []endsCall {
	var found []endsCall
	for _, pkg := range slices.Sorted(maps.Keys(s.packages)) {
		if pkg == "apps" {
			continue
		}
		known := map[string]string{}
		for _, fields := range s.needs(pkg) {
			maps.Copy(known, fields)
		}
		for _, file := range s.packages[pkg] {
			for _, one := range file.Decls {
				function, is := one.(*ast.FuncDecl)
				if !is || function.Body == nil || endsOfJoined(function) {
					continue
				}
				names := maps.Clone(known)
				maps.Copy(names, s.fields(pkg, function.Type.Params))
				found = append(found, s.callsIn(pkg, function, names)...)
			}
		}
	}
	return found
}

// callsIn are the calls of one function. Many things have an End, as a span has, so one of something whose type is not
// known is none of them.
func (s *endsSource) callsIn(pkg string, function *ast.FuncDecl, names map[string]string) []endsCall {
	var found []endsCall
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, is := node.(*ast.CallExpr)
		if !is {
			return true
		}
		method, is := call.Fun.(*ast.SelectorExpr)
		if !is || !slices.Contains([]string{"End", "Recheck", "Unproved"}, method.Sel.Name) {
			return true
		}
		joined := names[endsLast(method.X)]
		if joined == "" && method.Sel.Name == "End" {
			return true
		}
		found = append(found, endsCall{
			at: s.at(method.Sel.Pos()), pkg: pkg, in: function.Name.Name, called: method.Sel.Name, joined: joined,
		})
		return true
	})
	return found
}

// endsOfJoined says whether a function is a method of one of the two types.
func endsOfJoined(function *ast.FuncDecl) bool {
	if function.Recv == nil {
		return false
	}
	of := function.Recv.List[0].Type
	if pointer, is := of.(*ast.StarExpr); is {
		of = pointer.X
	}
	name := endsLast(of)
	return name == endsOpenings || name == endsProofs
}

// endsLast is the last name of an expression: Apps of s.d.Apps.
func endsLast(of ast.Expr) string {
	switch of := of.(type) {
	case *ast.Ident:
		return of.Name
	case *ast.SelectorExpr:
		return of.Sel.Name
	}
	return ""
}

// given are the needs that the package app fills, wherever it writes down a struct of another package that has one.
func (s *endsSource) given() []endsGiven {
	var found []endsGiven
	for _, file := range s.packages["app"] {
		packages := s.importsOf(file)
		ast.Inspect(file, func(node ast.Node) bool {
			made, is := node.(*ast.CompositeLit)
			if !is {
				return true
			}
			of, is := made.Type.(*ast.SelectorExpr)
			if !is {
				return true
			}
			pkg, ours := packages[endsLast(of.X)]
			if !ours {
				return true
			}
			needs := s.needs(pkg)[of.Sel.Name]
			for _, need := range slices.Sorted(maps.Keys(needs)) {
				place, gives := made.Pos(), "nothing"
				if handed := endsField(made, need); handed != nil {
					place, gives = handed.Pos(), s.is(handed)
				}
				found = append(found, endsGiven{
					at: s.at(place), pkg: pkg, need: of.Sel.Name + "." + need, joined: needs[need], is: gives,
				})
			}
			return true
		})
	}
	return found
}

// importsOf are the packages of the folder that a file imports, by the names it has for them.
func (s *endsSource) importsOf(file *ast.File) map[string]string {
	found := map[string]string{}
	for _, one := range file.Imports {
		pkg, ours := strings.CutPrefix(strings.Trim(one.Path.Value, `"`), s.imported)
		if !ours || len(s.packages[pkg]) == 0 {
			continue
		}
		name := s.packages[pkg][0].Name.Name
		if one.Name != nil {
			name = one.Name.Name
		}
		found[name] = pkg
	}
	return found
}

// endsField is what a struct is written down with for one of its fields, or nil.
func endsField(made *ast.CompositeLit, name string) ast.Expr {
	for _, element := range made.Elts {
		if pair, is := element.(*ast.KeyValueExpr); is && endsLast(pair.Key) == name {
			return pair.Value
		}
	}
	return nil
}

// is says which of the two types an expression of the package app gives. For anything else, and for one of them with a
// half left out, it says what that is and where it stands. A function is followed to what it returns.
func (s *endsSource) is(handed ast.Expr) string {
	switch handed := handed.(type) {
	case *ast.ParenExpr:
		return s.is(handed.X)
	case *ast.UnaryExpr:
		return s.is(handed.X)
	case *ast.CompositeLit:
		if name := endsLast(handed.Type); len(handed.Elts) == 2 && (name == endsOpenings || name == endsProofs) {
			return name
		}
	case *ast.CallExpr:
		if returned := s.returned(endsLast(handed.Fun)); returned != nil {
			return s.is(returned)
		}
	}
	return types.ExprString(handed) + " of " + s.at(handed.Pos())
}

// returned is what a function of the package app gives back, where it is written to give one thing and nothing else.
func (s *endsSource) returned(name string) ast.Expr {
	for _, file := range s.packages["app"] {
		for _, one := range file.Decls {
			function, is := one.(*ast.FuncDecl)
			if !is || function.Name.Name != name || function.Body == nil || len(function.Body.List) != 1 {
				continue
			}
			if gives, is := function.Body.List[0].(*ast.ReturnStmt); is && len(gives.Results) == 1 {
				return gives.Results[0]
			}
		}
	}
	return nil
}
