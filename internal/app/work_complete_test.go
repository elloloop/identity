package app

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// workVerbs are the names of what a Service does by the clock, beside every one that begins with Sweep.
var workVerbs = map[string]bool{
	"Run": true, "RunHelp": true, "Send": true, "Deliver": true, "Tell": true, "Watch": true,
}

// workNotByClock are the methods of these names that somebody calls, each with who.
var workNotByClock = map[string]string{
	"message.Tell": "whoever does something that a person is told of",
}

// workPlaces are the places of the areas by the name of the package that fills them.
func workPlaces() map[string]string {
	of := map[string]string{}
	places := reflect.TypeFor[areas]()
	for i := range places.NumField() {
		place := places.Field(i)
		of[path.Base(place.Type.Field(0).Type.Elem().PkgPath())] = place.Name
	}
	return of
}

// workInSources are the methods of every Service under internal that are work by their name, as "package.Method". They
// are read from the sources, so one of a package that no place is there for is found as well.
func workInSources(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../*/*.go")
	require.NoError(t, err)
	var found []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, declared := range file.Decls {
			method, is := declared.(*ast.FuncDecl)
			if is && workOnService(method) {
				found = append(found, file.Name.Name+"."+method.Name.Name)
			}
		}
	}
	return found
}

// workOnService says whether a function is a method of a Service that is work by its name.
func workOnService(method *ast.FuncDecl) bool {
	if method.Recv == nil || (!strings.HasPrefix(method.Name.Name, "Sweep") && !workVerbs[method.Name.Name]) {
		return false
	}
	on := method.Recv.List[0].Type
	if pointer, is := on.(*ast.StarExpr); is {
		on = pointer.X
	}
	owner, is := on.(*ast.Ident)
	return is && owner.Name == "Service"
}

func TestEverySweepIsInTheList(t *testing.T) {
	t.Parallel()
	places, calls := workPlaces(), workCalls(t)
	found := map[string]bool{}
	for _, name := range workInSources(t) {
		found[name] = true
		pkg, method, _ := strings.Cut(name, ".")
		place, filled := places[pkg]
		if !assert.True(t, filled, "%s has work by the clock, and no area is made of it", name) {
			continue
		}
		called := calls[place+"."+method]
		if _, is := workNotByClock[name]; is {
			assert.Zero(t, called, "%s is in the list, so take it off workNotByClock", name)
			continue
		}
		assert.Equal(t, 1, called, "%s is in workOf once, or in workNotByClock with who calls it", name)
	}
	assert.NotEmpty(t, found)
	for name := range workNotByClock {
		assert.True(t, found[name], "%s is in workNotByClock and not in the sources", name)
	}
}
