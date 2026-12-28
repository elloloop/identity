// This test keeps the environment and the server in step: what an operator may set is read by somebody, and what the
// server reads is written down.
package arch_test

import (
	"encoding/json"
	"go/ast"
	"go/token"
	"maps"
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

// readByNoReader are the variables whose field nobody outside the configuration asks for, each with its reason.
var readByNoReader = map[string]string{
	"GATEWAY_ASSURANCE_ALLOW_PROJECT_ONLY": "a check of the assurance arms: with it the server starts with none of its own",
	"GATEWAY_PROJECT_POLICY_BOUNDS":        "parsed when the configuration is checked, and every policy value is held to it",
}

// undocumented are the variables the server reads and its own reference leaves out, each with its reason.
var undocumented = map[*regexp.Regexp]string{
	regexp.MustCompile(`^OTEL_`): "OpenTelemetry's own names, which its specification says",
}

// configurationChecks begins the names of the functions that only check or load the configuration.
var configurationChecks = regexp.MustCompile(`(?i)^(validate|load|detect)`)

// variableName matches the name of a variable of the environment.
var variableName = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)

const settingSpecs = "internal/config/server_settings_gen.go"

func TestNoVariableIsReadByNobody(t *testing.T) {
	var sources []source
	programSources(t, func(s source) {
		if !strings.HasPrefix(s.path, "examples/") && s.dir != "cmd/docsgen" && s.dir != "internal/store/storetest" {
			sources = append(sources, s)
		}
	})
	fields := variableFields(t, sources)
	documented := documentedVariables(t)
	assert.ElementsMatch(t, documented, slices.Collect(maps.Keys(fields)),
		"the reference and the configuration name the same variables")

	t.Run("each variable that is named is read", func(t *testing.T) {
		read := fieldsRead(sources)
		var unread []string
		for name, of := range fields {
			if !slices.ContainsFunc(of, func(field string) bool { return read[field] }) {
				unread = append(unread, name)
			}
		}
		assert.ElementsMatch(t, slices.Collect(maps.Keys(readByNoReader)), unread, "variables that nobody reads")
	})

	t.Run("each variable that is read is named", func(t *testing.T) {
		read := variablesRead(t, sources)
		require.NotEmpty(t, read)
		for name, at := range read {
			excepted := false
			for names := range undocumented {
				excepted = excepted || names.MatchString(name)
			}
			assert.True(t, excepted || slices.Contains(documented, name), "%s reads %s, which no reference names", at, name)
		}
	})
}

// documentedVariables are the names in the reference of the documentation.
func documentedVariables(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "docs-site", "src", "data", "generated", "config.json"))
	require.NoError(t, err)
	var variables []struct{ Name string }
	require.NoError(t, json.Unmarshal(raw, &variables))
	require.NotEmpty(t, variables)
	names := make([]string, len(variables))
	for i, v := range variables {
		names[i] = v.Name
	}
	return names
}

// variableFields are the fields of config.Config that each variable of the configuration fills.
func variableFields(t *testing.T, sources []source) map[string][]string {
	t.Helper()
	fields := map[string][]string{}
	for _, s := range sources {
		if s.path != settingSpecs {
			continue
		}
		ast.Inspect(s.syntax, func(n ast.Node) bool {
			spec, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			var name string
			var of []string
			for _, element := range spec.Elts {
				pair, ok := element.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				switch key, _ := pair.Key.(*ast.Ident); {
				case key == nil:
				case key.Name == "Name":
					if literal, ok := pair.Value.(*ast.BasicLit); ok {
						name, _ = strconv.Unquote(literal.Value)
					}
				case key.Name == "Value":
					of = selectedNames(pair.Value)
				}
			}
			if name != "" {
				fields[name] = of
			}
			return true
		})
	}
	require.NotEmpty(t, fields, "%s lists the variables", settingSpecs)
	return fields
}

// selectedNames are the names that are selected anywhere in n.
func selectedNames(n ast.Node) []string {
	var names []string
	ast.Inspect(n, func(n ast.Node) bool {
		if selected, ok := n.(*ast.SelectorExpr); ok {
			names = append(names, selected.Sel.Name)
		}
		return true
	})
	return names
}

// fieldsRead are the names of config.Config that program code asks for: those selected outside the configuration, and
// those selected by a function of the configuration that such code reaches.
func fieldsRead(sources []source) map[string]bool {
	read := map[string]bool{}
	functions := map[string][]*ast.BlockStmt{}
	var next []string
	for _, s := range sources {
		if s.dir != "internal/config" {
			for _, name := range selectedNames(s.syntax) {
				read[name] = true
			}
			continue
		}
		if s.path == settingSpecs {
			continue
		}
		for _, declared := range s.syntax.Decls {
			switch d := declared.(type) {
			case *ast.FuncDecl:
				if d.Body != nil && !configurationChecks.MatchString(d.Name.Name) {
					functions[d.Name.Name] = append(functions[d.Name.Name], d.Body)
				}
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					next = append(next, namesIn(d)...)
				}
			}
		}
	}
	for name := range functions {
		if read[name] {
			next = append(next, name)
		}
	}
	reached := map[string]bool{}
	for ; len(next) > 0; next = next[1:] {
		if reached[next[0]] {
			continue
		}
		reached[next[0]] = true
		for _, body := range functions[next[0]] {
			for _, name := range selectedNames(body) {
				read[name] = true
			}
			next = append(next, namesIn(body)...)
		}
	}
	return read
}

// namesIn are all the names written in n.
func namesIn(n ast.Node) []string {
	var names []string
	ast.Inspect(n, func(n ast.Node) bool {
		if name, ok := n.(*ast.Ident); ok {
			names = append(names, name.Name)
		}
		return true
	})
	return names
}

// variablesRead are the variables program code asks the environment for, each with one place that does.
func variablesRead(t *testing.T, sources []source) map[string]string {
	t.Helper()
	constants := map[string]string{}
	for _, s := range sources {
		maps.Copy(constants, s.textConstants(s.dir+"."))
	}
	read := map[string]string{}
	for _, s := range sources {
		ast.Inspect(s.syntax, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 || !asksTheEnvironment(s, call.Fun) {
				return true
			}
			var name string
			switch argument := call.Args[0].(type) {
			case *ast.BasicLit:
				name, _ = strconv.Unquote(argument.Value)
			case *ast.Ident:
				name = constants[s.dir+"."+argument.Name]
			}
			if variableName.MatchString(name) {
				read[name] = s.at(call)
			}
			return true
		})
	}
	return read
}

// asksTheEnvironment reports whether fun reads a variable: os.Getenv, os.LookupEnv, a getenv that was handed in, or a
// reader of the configuration, whose names begin with env.
func asksTheEnvironment(s source, fun ast.Expr) bool {
	switch f := fun.(type) {
	case *ast.SelectorExpr:
		from, ok := f.X.(*ast.Ident)
		return ok && from.Name == "os" && (f.Sel.Name == "Getenv" || f.Sel.Name == "LookupEnv")
	case *ast.Ident:
		return f.Name == "getenv" || s.dir == "internal/config" && strings.HasPrefix(f.Name, "env")
	}
	return false
}

// textConstants are the constants of the file that are written out as a string, by their names with prefix before.
func (s source) textConstants(prefix string) map[string]string {
	constants := map[string]string{}
	for _, declared := range s.syntax.Decls {
		group, ok := declared.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range value.Names {
				if i >= len(value.Values) {
					break
				}
				if literal, ok := value.Values[i].(*ast.BasicLit); ok && literal.Kind == token.STRING {
					constants[prefix+name.Name], _ = strconv.Unquote(literal.Value)
				}
			}
		}
	}
	return constants
}
