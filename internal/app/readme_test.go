package app

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/ways"
)

// readmeRoot is the way from this package to the top of the repository.
const readmeRoot = "../../"

// readmeServer is how the table calls whoever serves an interface: by the package and the type.
var readmeServer = regexp.MustCompile(`\b[a-z]\w*\.[A-Za-z]\w*`)

// readmeSources are the packages of this repository as they are written. Each is read when it is first asked for.
type readmeSources struct {
	// dirs are the directories of the packages that have a name. A name is the last part of the directory.
	dirs map[string][]string
	read map[string]map[string]*readmeType
}

// readmeType is a type as it is written, with the names of the methods written on it. imports are the packages of this
// repository by what its file calls them.
type readmeType struct {
	is      ast.Expr
	alias   bool
	methods []string
	imports map[string]string
}

func readmeSourcesOf(t *testing.T) *readmeSources {
	t.Helper()
	s := &readmeSources{dirs: map[string][]string{}, read: map[string]map[string]*readmeType{}}
	for _, top := range []string{"internal", "pkg"} {
		require.NoError(t, filepath.WalkDir(readmeRoot+top, func(file string, entry fs.DirEntry, err error) error {
			if err == nil && entry.IsDir() && entry.Name() == "testdata" {
				return filepath.SkipDir // Go leaves these out too: what is in them is read by a test.
			}
			if err != nil || !readmeIsSource(file) {
				return err
			}
			dir := path.Dir(filepath.ToSlash(file))
			if name := path.Base(dir); !slices.Contains(s.dirs[name], dir) {
				s.dirs[name] = append(s.dirs[name], dir)
			}
			return nil
		}))
	}
	return s
}

func readmeIsSource(file string) bool {
	return strings.HasSuffix(file, ".go") && !strings.HasSuffix(file, "_test.go")
}

// types returns the types of a package by their names.
func (s *readmeSources) types(t *testing.T, name string) map[string]*readmeType {
	t.Helper()
	if types, done := s.read[name]; done {
		return types
	}
	require.Len(t, s.dirs[name], 1, "the packages that are called %s", name)
	files, err := os.ReadDir(s.dirs[name][0])
	require.NoError(t, err)
	types := map[string]*readmeType{}
	of := func(name string) *readmeType {
		if types[name] == nil {
			types[name] = &readmeType{}
		}
		return types[name]
	}
	for _, file := range files {
		if !readmeIsSource(file.Name()) {
			continue
		}
		at := path.Join(s.dirs[name][0], file.Name())
		source, err := parser.ParseFile(token.NewFileSet(), at, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		imports := readmeImports(source)
		for _, decl := range source.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if decl.Recv == nil {
					continue
				}
				if on, named := readmeBare(decl.Recv.List[0].Type).(*ast.Ident); named {
					of(on.Name).methods = append(of(on.Name).methods, decl.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					if spec, isType := spec.(*ast.TypeSpec); isType {
						one := of(spec.Name.Name)
						one.is, one.alias, one.imports = spec.Type, spec.Assign.IsValid(), imports
					}
				}
			}
		}
	}
	s.read[name] = types
	return types
}

func readmeImports(source *ast.File) map[string]string {
	imports := map[string]string{}
	for _, spec := range source.Imports {
		at, ours := strings.CutPrefix(strings.Trim(spec.Path.Value, `"`), areasModule)
		if !ours {
			continue
		}
		called := path.Base(at)
		if spec.Name != nil {
			called = spec.Name.Name
		}
		imports[called] = path.Base(at)
	}
	return imports
}

// readmeBare is the type that a pointer, a list, a map or a type with parameters is made of.
func readmeBare(is ast.Expr) ast.Expr {
	for {
		switch of := is.(type) {
		case *ast.StarExpr:
			is = of.X
		case *ast.ArrayType:
			is = of.Elt
		case *ast.MapType:
			is = of.Value
		case *ast.IndexExpr:
			is = of.X
		case *ast.IndexListExpr:
			is = of.X
		default:
			return is
		}
	}
}

// named calls a type as the table does, where it stands in the file of this one. It is empty for one that has no name,
// and for one of another repository.
func (r *readmeType) named(pkg string, is ast.Expr) string {
	switch is := readmeBare(is).(type) {
	case *ast.Ident:
		return pkg + "." + is.Name
	case *ast.SelectorExpr:
		if from, isPackage := is.X.(*ast.Ident); isPackage && r.imports[from.Name] != "" {
			return r.imports[from.Name] + "." + is.Sel.Name
		}
	}
	return ""
}

// find returns a type by the name the table has for it, or nil.
func (s *readmeSources) find(t *testing.T, name string) *readmeType {
	t.Helper()
	pkg, name, _ := strings.Cut(name, ".")
	one := s.types(t, pkg)[name]
	if one == nil || one.is == nil {
		return nil
	}
	return one
}

// methods names whatever a type answers to: the methods written on it, and those it has from the types inside it.
func (s *readmeSources) methods(t *testing.T, name string) []string {
	t.Helper()
	one := s.find(t, name)
	if one == nil {
		t.Errorf("there is no type %s", name)
		return nil
	}
	methods, inside := slices.Clone(one.methods), []ast.Expr(nil)
	switch is := one.is.(type) {
	case *ast.InterfaceType:
		for _, method := range is.Methods.List {
			for _, called := range method.Names {
				methods = append(methods, called.Name)
			}
			if len(method.Names) == 0 {
				inside = append(inside, method.Type)
			}
		}
	case *ast.StructType:
		for _, field := range is.Fields.List {
			if len(field.Names) == 0 {
				inside = append(inside, field.Type)
			}
		}
	default:
		if one.alias {
			inside = append(inside, is)
		}
	}
	pkg, _, _ := strings.Cut(name, ".")
	for _, part := range inside {
		if part := one.named(pkg, part); part != "" {
			methods = append(methods, s.methods(t, part)...)
		}
	}
	return methods
}

// isInterface says whether a name is that of an interface of this repository.
func (s *readmeSources) isInterface(t *testing.T, name string) bool {
	t.Helper()
	one := s.find(t, name)
	if one == nil {
		return false
	}
	_, is := one.is.(*ast.InterfaceType)
	return is
}

// needs lists the interfaces in the Deps of an area by the fields they are in: its own, and those of the package every
// area shares.
func (s *readmeSources) needs(t *testing.T, area string) map[string]string {
	t.Helper()
	deps := s.find(t, area+".Deps")
	require.NotNil(t, deps, "%s has no Deps", area)
	fields, isStruct := deps.is.(*ast.StructType)
	require.True(t, isStruct)
	needs := map[string]string{}
	for _, field := range fields.Fields.List {
		need := deps.named(area, field.Type)
		pkg, name, _ := strings.Cut(need, ".")
		if (pkg != area && pkg != "identity") || !ast.IsExported(name) || !s.isInterface(t, need) {
			continue
		}
		for _, called := range field.Names {
			needs[called.Name] = need
		}
	}
	return needs
}

// readmeRows reads the table: who serves each interface, by the name of the interface.
func readmeRows(t *testing.T, sources *readmeSources) map[string]string {
	t.Helper()
	text, err := os.ReadFile("README.md")
	require.NoError(t, err)
	rows := map[string]string{}
	for _, row := range areasRow.FindAllStringSubmatch(string(text), -1) {
		pkg := path.Base(row[1])
		assert.Equal(t, []string{readmeRoot + row[1]}, sources.dirs[pkg], "there is no package %s", row[1])
		for _, name := range strings.Split(row[2], ", ") {
			name = pkg + "." + strings.Trim(name, "`")
			assert.NotContains(t, rows, name, "it has two rows")
			rows[name] = row[3]
		}
	}
	return rows
}

// readmeServers names the types a row says. Some rows say it in words, as the type is the host's to choose or there are
// several.
func readmeServers(said string) []string {
	switch said {
	case "the signer of the host":
		return []string{"app.signing"}
	case "the resolver of the host":
		return []string{"service.DNSResolver"}
	case "the transport of service.NewProjectMailTransport":
		return []string{"service.projectMailTransport"}
	case "each way of ways.Service, and connection.Service":
		return append(strings.Split(areasNames(new(ways.Service).Provers()), ", "), "connection.Service")
	case "connect.ProjectGates, then family.Service":
		return append(strings.Split(areasNames(identityconnect.ProjectGates()), ", "), "family.Service")
	default:
		return readmeServer.FindAllString(said, -1)
	}
}

func TestReadmeNamesWhoServesEachInterface(t *testing.T) {
	t.Parallel()
	sources := readmeSourcesOf(t)
	rows := readmeRows(t, sources)

	var asked int
	for place := range reflect.TypeFor[areas]().Fields() {
		area := path.Base(place.Type.Field(0).Type.Elem().PkgPath())
		for field, need := range sources.needs(t, area) {
			asked++
			assert.Contains(t, rows, need, "%s asks for it as Deps.%s, and no row says who serves it", area, field)
		}
	}
	require.Greater(t, asked, 200, "what the areas ask for was not found")

	for declared, said := range rows {
		if !assert.True(t, sources.isInterface(t, declared), "there is a row for %s, which is no interface", declared) {
			continue
		}
		needs, servers := sources.methods(t, declared), readmeServers(said)
		assert.NotEmpty(t, needs, "%s asks for nothing", declared)
		assert.NotEmpty(t, servers, "the row of %s names nobody", declared)
		for _, server := range servers {
			assert.Subset(t, sources.methods(t, server), needs, "%s does not serve %s", server, declared)
		}
	}

	// One that cannot serve is found.
	assert.Contains(t, sources.methods(t, "identity.Proofs"), "Verify")
	assert.NotContains(t, sources.methods(t, "words.Service"), "Verify")
}
