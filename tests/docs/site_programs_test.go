package docs_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	programExample       = "examples/program"
	programExampleReadme = programExample + "/README.md"
)

var (
	exampleCodeRe     = regexp.MustCompile(`(?s)<code>(.*?)</code>`)
	exampleFieldRe    = regexp.MustCompile(`^([a-z][a-z0-9_]*)(?:=.*)?$`)
	exampleKeyRe      = regexp.MustCompile(`"([a-z][a-z0-9_]*)"\s*:`)
	exampleParamRe    = regexp.MustCompile(`\b([a-z][a-z_]*)="`)
	exampleHeaderRe   = regexp.MustCompile(`\b[A-Z][A-Za-z]*-[A-Z][A-Za-z]+\b|\bAuthorization\b`)
	exampleErrorRe    = regexp.MustCompile(`^(?:invalid|insufficient)_[a-z_]+$`)
	exampleSettingRe  = regexp.MustCompile(`^DEMO_[A-Z_]+$`)
	exampleHostRe     = regexp.MustCompile(`https?://([^/\s"'` + "`" + `<>)\\?#]+)`)
	exampleOwnHostRe  = regexp.MustCompile(`^(?:(?:[a-z0-9\-]+\.)*example\.(?:com|org|net)|localhost|127\.0\.0\.1)(?::\d+)?$`)
	exampleLongWordRe = regexp.MustCompile(`[A-Za-z0-9+/_\-]{24,}`)
)

// exampleSource is what the Go files of the example say to others: what they send, read and handle.
type exampleSource struct {
	// literals are every string and struct tag.
	literals []string
	// fields are the names of what goes over the wire: of JSON, of forms, of addresses and of headers' parameters.
	fields, headers, settings []string
}

// TestTheExampleGoesTheWayOfThePage keeps the page for whoever writes a program or a service and the example to each
// other. What the page names and the example leaves is in its table of another way, and nothing else is.
//
//plan:serves uc.agents s.secret
func TestTheExampleGoesTheWayOfThePage(t *testing.T) {
	t.Parallel()
	page := mustReadPage(t, programsMakerPage)
	source := readExample(t)
	blocks := extractCodeBlocks(page.text, true)
	another := anotherWay(page)
	require.NotEmpty(t, another)

	var metadata map[string]any
	for _, block := range blocks {
		if strings.Contains(block, `"authorization_endpoint"`) {
			require.NoError(t, json.Unmarshal([]byte(block), &metadata))
		}
	}
	require.NotEmpty(t, metadata)

	// Every word of code on the page, those of its tables too.
	var codes []string
	for _, found := range exampleCodeRe.FindAllStringSubmatch(page.text, -1) {
		codes = append(codes, plainText(found[1]))
	}

	t.Run("addresses", func(t *testing.T) {
		t.Parallel()
		for _, address := range programAddressRe.FindAllString(page.text, -1) {
			if address == "/oauth/client.json" { // The program's own document, whose address is one of its settings.
				continue
			}
			used := source.says(address)
			for key, value := range metadata { // Or the example reads it from the server's document.
				if at, is := value.(string); is && strings.HasSuffix(at, address) {
					used = used || slices.Contains(source.fields, key)
				}
			}
			assert.True(t, used || slices.Contains(another, address), "the example has no %s", address)
		}
		for _, literal := range source.literals {
			for _, address := range programAddressRe.FindAllString(literal, -1) {
				assert.Contains(t, page.text, address, "the page has no %s", address)
			}
		}
	})

	t.Run("headers", func(t *testing.T) {
		t.Parallel()
		for _, header := range exampleHeaderRe.FindAllString(page.text, -1) {
			assert.Contains(t, source.headers, header)
		}
		for _, header := range source.headers {
			assert.Contains(t, page.text, header)
		}
	})

	t.Run("fields", func(t *testing.T) {
		t.Parallel()
		named := map[string]bool{}
		for _, code := range codes {
			if found := exampleFieldRe.FindStringSubmatch(code); found != nil {
				named[found[1]] = true
			}
		}
		for _, block := range blocks {
			for _, re := range []*regexp.Regexp{exampleKeyRe, exampleParamRe} {
				for _, found := range re.FindAllStringSubmatch(block, -1) {
					named[found[1]] = true
				}
			}
		}
		for _, name := range slices.Sorted(maps.Keys(named)) {
			assert.True(t, source.says(name) || slices.Contains(another, name), "the example has no %s", name)
		}
		for _, name := range source.fields {
			assert.True(t, named[name] || slices.Contains(codes, name), "the page has no %s", name)
		}
	})

	t.Run("errors", func(t *testing.T) {
		t.Parallel()
		for _, word := range programNames(page, "Error") {
			assert.True(t, source.says(word) || slices.Contains(another, word), "the example has no %s", word)
		}
		for _, literal := range source.literals {
			if exampleErrorRe.MatchString(literal) {
				assert.Contains(t, page.text, literal)
			}
		}
	})

	t.Run("another way is one the example does not go", func(t *testing.T) {
		t.Parallel()
		for _, name := range another {
			assert.False(t, source.says(name), "the example has %s", name)
		}
	})

	t.Run("settings", func(t *testing.T) {
		t.Parallel()
		require.NotEmpty(t, source.settings)
		assert.ElementsMatch(t, source.settings, programNames(page, "Setting"))
	})

	t.Run("the README", func(t *testing.T) {
		t.Parallel()
		readme := mustReadPage(t, programExampleReadme).text
		for _, want := range append([]string{programsPage, programsMakerPage, "## Another way"}, source.settings...) {
			assert.Contains(t, readme, want)
		}
	})

	t.Run("no address of anybody, and nothing like a secret", func(t *testing.T) {
		t.Parallel()
		files := []string{programsPage, programsMakerPage, programExampleReadme}
		for _, name := range exampleFiles(t) {
			files = append(files, programExample+"/"+filepath.Base(name))
		}
		for _, path := range files {
			text := mustReadPage(t, path).text
			for _, host := range exampleHostRe.FindAllStringSubmatch(text, -1) {
				assert.Regexp(t, exampleOwnHostRe, host[1], path)
			}
			for _, word := range exampleLongWordRe.FindAllString(text, -1) {
				mixed := strings.ContainsAny(word, "0123456789") && strings.ToLower(word) != word &&
					strings.ToUpper(word) != word
				assert.False(t, mixed, "%s: %s looks like a secret", path, word)
			}
		}
	})
}

// anotherWay is what the page's table of another way names: every word of code in each row's first cell.
func anotherWay(page docFile) []string {
	var names []string
	for _, table := range strings.Split(page.text, "<table")[1:] {
		table, _, _ = strings.Cut(table, "</table>")
		rows := companyRows(table)
		if len(rows) == 0 || plainText(rows[0][0]) != "Another way" {
			continue
		}
		for _, row := range rows[1:] {
			for _, code := range exampleCodeRe.FindAllStringSubmatch(row[0], -1) {
				names = append(names, plainText(code[1]))
			}
		}
	}
	return names
}

// says tells whether the example has a word, alone in a string or as a part of one.
func (s exampleSource) says(word string) bool {
	re := regexp.MustCompile(`(?:^|[^a-z0-9_])` + regexp.QuoteMeta(word) + `(?:$|[^a-z0-9_])`)
	return slices.ContainsFunc(s.literals, re.MatchString)
}

func exampleFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(repoRoot(t), filepath.FromSlash(programExample), "*.go"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	return files
}

// readExample reads the example's Go files. What its service answers about notes is its own, and no field of the way.
func readExample(t *testing.T) exampleSource {
	t.Helper()
	var source exampleSource
	text := func(expr ast.Expr) (string, bool) {
		literal, is := expr.(*ast.BasicLit)
		if !is || literal.Kind != token.STRING {
			return "", false
		}
		value, err := strconv.Unquote(literal.Value)
		require.NoError(t, err)
		return value, true
	}
	field := func(name string) {
		if name != "notes" && exampleFieldRe.FindString(name) == name && !slices.Contains(source.fields, name) {
			source.fields = append(source.fields, name)
		}
	}
	header := func(name string) {
		if !slices.Contains(source.headers, name) {
			source.headers = append(source.headers, name)
		}
	}
	for _, path := range exampleFiles(t) {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		require.NoError(t, err)
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.Field:
				if n.Tag == nil {
					return true
				}
				tag, _ := text(n.Tag)
				for _, found := range regexp.MustCompile(`json:"([a-z_]+)`).FindAllStringSubmatch(tag, -1) {
					source.literals = append(source.literals, found[1])
					field(found[1])
				}
				return false
			case *ast.KeyValueExpr:
				if key, is := text(n.Key); is {
					field(key)
				}
			case *ast.CallExpr:
				var called, on string
				switch fun := n.Fun.(type) {
				case *ast.Ident:
					called = fun.Name
				case *ast.SelectorExpr:
					called = fun.Sel.Name
					switch x := fun.X.(type) {
					case *ast.Ident:
						on = x.Name
					case *ast.SelectorExpr:
						on = x.Sel.Name
					case *ast.CallExpr:
						if inner, is := x.Fun.(*ast.SelectorExpr); is {
							on = inner.Sel.Name
						}
					}
				}
				switch {
				case called == "SetBasicAuth":
					header("Authorization")
				case on == "Header" && (called == "Set" || called == "Get"):
					if name, is := text(n.Args[0]); is {
						header(name)
					}
				case called == "one" || called == "Has" || called == "Set" && on == "form":
					if name, is := text(n.Args[0]); is {
						field(name)
					}
				case called == "parameter":
					if name, is := text(n.Args[1]); is {
						field(name)
					}
				}
			case *ast.BasicLit:
				if value, is := text(n); is {
					source.literals = append(source.literals, value)
					if exampleSettingRe.MatchString(value) && !slices.Contains(source.settings, value) {
						source.settings = append(source.settings, value)
					}
				}
			}
			return true
		})
	}
	return source
}
