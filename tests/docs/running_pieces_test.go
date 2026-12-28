package docs_test

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/elloloop/identity/internal/identity"
)

// What the pages for whoever runs the server are compared with: the migrations, the exported names of a package, the
// tests there are and the files of the repository.

// runningEntry is the one entry of the upgrade guide whose title has a word in it, as a page of its own. It is empty
// where there is none.
func runningEntry(guide docFile, word string) docFile {
	for _, h := range pageHeadings(guide) {
		if h.Level == 2 && strings.Contains(h.Text, word) {
			return docFile{relPath: guide.relPath, text: guide.text[h.from:h.to]}
		}
	}
	return docFile{relPath: guide.relPath}
}

// runningConsts are the text constants of a file whose name begins so, by their names.
func runningConsts(t *testing.T, path, start string) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	out := map[string]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range spec.Names {
			if !strings.HasPrefix(name.Name, start) || i >= len(spec.Values) {
				continue
			}
			if text, ok := spec.Values[i].(*ast.BasicLit); ok && text.Kind == token.STRING {
				value, err := strconv.Unquote(text.Value)
				require.NoError(t, err)
				out[name.Name] = value
			}
		}
		return false
	})
	return out
}

var (
	runningCodeRe  = regexp.MustCompile("`([^`\n]+)`")
	runningIndexRe = regexp.MustCompile(`(?s)CREATE INDEX IF NOT EXISTS [^;]+;`)
)

// runningCells are the names in the first column of the table of a .md page whose first heading is this one. A row
// that has several names in its cell gives each of them.
func runningCells(markdown, heading string) []string {
	var out []string
	inside := false
	for line := range strings.Lines(markdown) {
		cells := strings.Split(strings.TrimSpace(line), "|")
		if len(cells) < 3 {
			inside = false
			continue
		}
		if strings.TrimSpace(cells[1]) == heading {
			inside = true
			continue
		}
		if !inside {
			continue
		}
		for _, name := range runningCodeRe.FindAllStringSubmatch(cells[1], -1) {
			out = append(out, name[1])
		}
	}
	return out
}

// runningIndexes are the statements of a migration that make an index somebody may have made before by hand, each in
// one line.
func runningIndexes(t *testing.T, path string) []string {
	t.Helper()
	text, err := os.ReadFile(path)
	require.NoError(t, err)
	statements := runningIndexRe.FindAllString(string(text), -1)
	for i, statement := range statements {
		statements[i] = spacesRe.ReplaceAllString(statement, " ")
	}
	return statements
}

var (
	runningNoteRe  = regexp.MustCompile(`--[^\n]*`)
	runningTableRe = regexp.MustCompile(`(?im)^\s*(?:CREATE TABLE(?: IF NOT EXISTS)?\s+(\w+)|DROP TABLE(?: IF EXISTS)?\s+(\w+)|` +
		`ALTER TABLE(?: IF EXISTS)?(?: ONLY)?\s+(\w+)\s+(?:RENAME TO\s+(\w+)|(NO FORCE|FORCE|ENABLE|DISABLE) ROW LEVEL SECURITY))`)
)

// runningHeldTables are the tables that are under forced row security once these migrations ran one after the other,
// by their names of the end, and those that are not.
func runningHeldTables(migrations []string) (held, open []string) {
	enabled, forced := map[string]bool{}, map[string]bool{}
	for _, migration := range migrations {
		for _, m := range runningTableRe.FindAllStringSubmatch(runningNoteRe.ReplaceAllString(migration, ""), -1) {
			created, dropped, altered, renamed, security := m[1], m[2], m[3], m[4], strings.ToUpper(m[5])
			switch {
			case created != "": // One that is there already keeps what it has.
				if _, there := enabled[created]; !there {
					enabled[created], forced[created] = false, false
				}
			case dropped != "":
				delete(enabled, dropped)
				delete(forced, dropped)
			case renamed != "":
				if _, is := enabled[altered]; is {
					enabled[renamed], forced[renamed] = enabled[altered], forced[altered]
					delete(enabled, altered)
					delete(forced, altered)
				}
			case security == "ENABLE" || security == "DISABLE":
				enabled[altered] = security == "ENABLE"
			default:
				forced[altered] = security == "FORCE"
			}
		}
	}
	for _, table := range slices.Sorted(maps.Keys(enabled)) {
		if enabled[table] && forced[table] {
			held = append(held, table)
		} else {
			open = append(open, table)
		}
	}
	return held, open
}

// runningMigrations are the texts of all migrations, in the order they run in.
func runningMigrations(t *testing.T, root string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(root, migrationsDir, "*.up.sql"))
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	slices.Sort(paths)
	out := make([]string, len(paths))
	for i, path := range paths {
		text, err := os.ReadFile(path)
		require.NoError(t, err)
		out[i] = string(text)
	}
	return out
}

// runningExports are the exported names of the package in a folder: X for what stands alone, T.X for a field or a
// method of an exported type.
func runningExports(t *testing.T, dir string) map[string]bool {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	require.NoError(t, err)
	out := map[string]bool{}
	add := func(of string, names ...*ast.Ident) {
		for _, name := range names {
			if name.IsExported() {
				out[of+name.Name] = true
			}
		}
	}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				add(runningReceiver(decl), decl.Name)
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.ValueSpec:
						add("", spec.Names...)
					case *ast.TypeSpec:
						add("", spec.Name)
						if is, ok := spec.Type.(*ast.StructType); ok {
							for _, field := range is.Fields.List {
								add(spec.Name.Name+".", field.Names...)
							}
						}
					}
				}
			}
		}
	}
	return out
}

// runningReceiver is the type a method hangs on, with the dot after it, and nothing for a function.
func runningReceiver(decl *ast.FuncDecl) string {
	if decl.Recv == nil {
		return ""
	}
	of := decl.Recv.List[0].Type
	if star, ok := of.(*ast.StarExpr); ok {
		of = star.X
	}
	if name, ok := of.(*ast.Ident); ok {
		return name.Name + "."
	}
	return ""
}

var (
	runningTestFuncRe = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w+)\(`)
	runningTestNameRe = regexp.MustCompile(`^(…|(?:Test|Fuzz))([A-Za-z0-9_]+)(?:/|$)`)
)

// runningTests are the names of all tests of the repository.
func runningTests(t *testing.T, root string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range runningTestFuncRe.FindAllStringSubmatch(string(text), -1) {
			out[m[1]] = true
		}
		return nil
	}))
	return out
}

// runningLostTests are the tests a page names that are not there. A name may be cut at its front, where the test it
// ends is named in full beside it: "…RefusesNobody" is there if some test's name ends so. What stands behind a slash
// is a case of the test and is not looked up.
func runningLostTests(markdown string, there map[string]bool) []string {
	var out []string
	for _, code := range runningCodeRe.FindAllStringSubmatch(markdown, -1) {
		m := runningTestNameRe.FindStringSubmatch(code[1])
		if m == nil {
			continue
		}
		is := there[m[1]+m[2]]
		if m[1] == "…" {
			is = slices.ContainsFunc(slices.Collect(maps.Keys(there)), func(name string) bool { return strings.HasSuffix(name, m[2]) })
		}
		if !is {
			out = append(out, code[1])
		}
	}
	return out
}

var runningLinkRe = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// runningDeadLinks are the links of a .md page to a file of the repository that is not there, or to a heading of its
// own that is not.
func runningDeadLinks(root string, page docFile) []string {
	var out []string
	ids := idsOf(page)
	for _, m := range runningLinkRe.FindAllStringSubmatch(page.text, -1) {
		to, at, _ := strings.Cut(m[1], "#")
		switch {
		case strings.Contains(to, "://"), strings.HasPrefix(to, "mailto:"):
			continue
		case to == "":
			if !ids[at] {
				out = append(out, m[1])
			}
		default:
			if _, err := os.Stat(filepath.Join(root, filepath.Dir(page.relPath), to)); err != nil {
				out = append(out, m[1])
			}
		}
	}
	return out
}

// runningSiteLinkRe is a link of a .md page to the published site.
var runningSiteLinkRe = regexp.MustCompile(`https://elloloop\.github\.io/identity/docs/([a-z0-9/-]+)(?:#([A-Za-z0-9_-]+))?`)

// runningDeadSiteLinks are the links of a .md page to a page of the site that is not there, or to a heading a page
// does not have. The headings of the page on the server's variables come from a generated list, and are not looked up.
func runningDeadSiteLinks(root string, page docFile) []string {
	var out []string
	for _, m := range runningSiteLinkRe.FindAllStringSubmatch(page.text, -1) {
		to, err := readPage(root, "docs-site/src/pages/docs/"+m[1]+".astro")
		if err != nil || m[2] != "" && !idsOf(to)[m[2]] && m[1] != "installation/configuration" {
			out = append(out, m[0])
		}
	}
	return out
}

func TestRunningEntryAndCells(t *testing.T) {
	t.Parallel()
	guide := docFile{relPath: "docs/GUIDE.md", text: "# Guide\n\n## 0002 to the next\n\n### Before\n\n" +
		"| Goes | Instead |\n| --- | --- |\n| `A_ONE`, `A_TWO` | a page |\n| nothing in code | `NOT_THIS` |\n\n" +
		"| Name | Goes |\n| --- | --- |\n| `ANOTHER` | here |\n\n## 0001 to the next\n\n| Goes | |\n| - | - |\n| `OLD` | |\n"}

	entry := runningEntry(guide, "0002")
	assert.Equal(t, guide.relPath, entry.relPath)
	assert.Contains(t, entry.text, "A_ONE")
	assert.NotContains(t, entry.text, "0001")
	assert.Equal(t, []string{"A_ONE", "A_TWO"}, runningCells(entry.text, "Goes"))
	assert.Equal(t, []string{"ANOTHER"}, runningCells(entry.text, "Name"))
	assert.Empty(t, runningCells(entry.text, "Nowhere"))
	assert.Equal(t, docFile{relPath: guide.relPath}, runningEntry(guide, "0003"))
}

func TestRunningConstsAndExports(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
		return path
	}
	path := write("a.go", "package a\n\nconst (\n\tkindOne = \"one\"\n\tkindTwo = \"two\"\n\tkindMany = 3\n\tother = \"other\"\n)\n\n"+
		"// Server serves.\ntype Server struct {\n\tName, Address string\n\thidden int\n}\n\n"+
		"func (s *Server) Start() {}\nfunc (s Server) Stop() {}\nfunc (s *Server) stop() {}\n\nfunc New() *Server { return nil }\n\n"+
		"// Most is how many.\nconst Most = 4\n\ntype inner struct{ Shown int }\n")
	write("a_test.go", "package a\n\nfunc OnlyInTests() {}\n")

	assert.Equal(t, map[string]string{"kindOne": "one", "kindTwo": "two"}, runningConsts(t, path, "kind"))
	assert.Equal(t, []string{"Most", "New", "Server", "Server.Address", "Server.Name", "Server.Start", "Server.Stop", "inner.Shown"},
		slices.Sorted(maps.Keys(runningExports(t, dir))))
}

func TestRunningIndexesAndTables(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "0001_first.up.sql")
	require.NoError(t, os.WriteFile(path, []byte("CREATE INDEX IF NOT EXISTS people_by_name\n    ON people (name);\nCREATE INDEX always ON people (id);\n"), 0o600))
	assert.Equal(t, []string{"CREATE INDEX IF NOT EXISTS people_by_name ON people (name);"}, runningIndexes(t, path))

	held, open := runningHeldTables([]string{
		"CREATE TABLE people (id text);\nCREATE TABLE IF NOT EXISTS notes (id text);\nCREATE TABLE gone (id text);\nCREATE TABLE half (id text);\n" +
			"ALTER TABLE people ENABLE ROW LEVEL SECURITY;\nALTER TABLE people FORCE ROW LEVEL SECURITY;\n" +
			"ALTER TABLE gone ENABLE ROW LEVEL SECURITY;\nALTER TABLE gone FORCE ROW LEVEL SECURITY;\n" +
			"ALTER TABLE half ENABLE ROW LEVEL SECURITY;\n-- ALTER TABLE half FORCE ROW LEVEL SECURITY;\n",
		"DROP TABLE gone;\nALTER TABLE people RENAME TO persons;\nALTER TABLE persons ADD COLUMN name text;\n",
		"ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\nALTER TABLE notes FORCE ROW LEVEL SECURITY;\nALTER TABLE notes NO FORCE ROW LEVEL SECURITY;\n",
	})
	assert.Equal(t, []string{"persons"}, held)
	assert.Equal(t, []string{"half", "notes"}, open)
}

func TestRunningLostTestsAndDeadLinks(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "docs", "adr"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(root, "docs", "adr", "0001.md"), []byte("# One\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "a_test.go"), []byte("package a\n\nfunc TestDoor_RefusesNobody(t *T) {}\n\nfunc FuzzDoor(f *F) {}\n\nfunc helper() {}\n"), 0o600))

	there := runningTests(t, root)
	assert.Equal(t, map[string]bool{"TestDoor_RefusesNobody": true, "FuzzDoor": true}, there)
	page := "`TestDoor_RefusesNobody/a_case`, `…_RefusesNobody`, `…/another_case`, `FuzzDoor`, `TestGone`, `…_Gone/a_case`, `testing`"
	assert.Equal(t, []string{"TestGone", "…_Gone/a_case"}, runningLostTests(page, there))

	links := docFile{relPath: "docs/GUIDE.md", text: "# Guide\n\n## A part\n\n[one](adr/0001.md) [part](adr/0001.md#one) [site](https://example.com/x) " +
		"[here](#a-part) [mail](mailto:alice@acme.example) [gone](adr/0002.md) [no part](#another)\n"}
	assert.Equal(t, []string{"adr/0002.md", "#another"}, runningDeadLinks(root, links))
}

func TestRunningDeadSiteLinks(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	pages := filepath.Join(root, "docs-site", "src", "pages", "docs", "installation")
	require.NoError(t, os.MkdirAll(pages, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(pages, "docker.astro"), []byte(`<h2 id="ports">Ports</h2>`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(pages, "configuration.astro"), []byte(`<h1>Variables</h1>`), 0o600))

	const site = "https://elloloop.github.io/identity/docs/installation/"
	page := docFile{relPath: "README.md", text: "[a](" + site + "docker) [b](" + site + "docker#ports) [c](" + site + "configuration#mail) " +
		"[d](" + site + "docker#gone) [e](" + site + "helm) [f](https://example.com/docs/none)"}
	assert.Equal(t, []string{site + "docker#gone", site + "helm"}, runningDeadSiteLinks(root, page))
}

// runningBox is one box of the drawing of the server: its title and the page it leads to, with the heading there.
type runningBox struct{ Title, Page string }

// runningDocsHost is where the site's pages are published.
const runningDocsHost = "https://elloloop.github.io/identity/docs/"

var runningSVGBoxRe = regexp.MustCompile(`(?s)<a href="\.\./docs/([^"]+)"[^>]*>.*?<text class="t"[^>]*>([^<]+)</text>`)

// runningSVGBoxes are the boxes of the drawing as a browser shows it.
func runningSVGBoxes(svg string) []runningBox {
	var boxes []runningBox
	for _, m := range runningSVGBoxRe.FindAllStringSubmatch(svg, -1) {
		boxes = append(boxes, runningBox{Title: html.UnescapeString(m[2]), Page: m[1]})
	}
	return boxes
}

// runningSceneBoxes are the boxes of the drawing as Excalidraw opens it. The title of a box is the first line of the
// text inside it.
func runningSceneBoxes(scene []byte) ([]runningBox, error) {
	var drawn struct {
		Elements []struct {
			ID          string `json:"id"`
			Type        string `json:"type"`
			Link        string `json:"link"`
			Text        string `json:"text"`
			ContainerID string `json:"containerId"`
		} `json:"elements"`
	}
	if err := json.Unmarshal(scene, &drawn); err != nil {
		return nil, err
	}
	titles := map[string]string{}
	for _, e := range drawn.Elements {
		if e.Type == "text" && e.ContainerID != "" {
			titles[e.ContainerID], _, _ = strings.Cut(e.Text, "\n")
		}
	}
	var boxes []runningBox
	for _, e := range drawn.Elements {
		if e.Link != "" {
			boxes = append(boxes, runningBox{Title: titles[e.ID], Page: strings.TrimPrefix(e.Link, runningDocsHost)})
		}
	}
	return boxes, nil
}

func TestRunningBoxes(t *testing.T) {
	t.Parallel()
	want := []runningBox{{Title: "The gate", Page: "concepts/one#gate"}, {Title: "Yours & mine", Page: "two"}}
	assert.Equal(t, want, runningSVGBoxes(`<svg><text class="t">No box</text>`+
		`<a href="../docs/concepts/one#gate" target="_top"><rect/><text class="t" x="1">The gate</text><text class="l">asks</text></a>`+
		`<a href="../docs/two"><text class="t">Yours &amp; mine</text></a></svg>`))

	boxes, err := runningSceneBoxes([]byte(`{"elements": [
		{"id": "a", "type": "rectangle", "link": "https://elloloop.github.io/identity/docs/concepts/one#gate"},
		{"id": "a-text", "type": "text", "text": "The gate\nasks", "containerId": "a", "link": null},
		{"id": "b", "type": "rectangle", "link": "https://elloloop.github.io/identity/docs/two"},
		{"id": "b-text", "type": "text", "text": "Yours & mine", "containerId": "b"},
		{"id": "c", "type": "arrow"}]}`))
	require.NoError(t, err)
	assert.Equal(t, want, boxes)

	_, err = runningSceneBoxes([]byte(`{`))
	require.Error(t, err)
}

// runningTags are the names the fields of a struct have in JSON. A field that is never written has none.
func runningTags(of any) []string {
	var names []string
	for _, field := range reflect.VisibleFields(reflect.TypeOf(of)) {
		if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "" && name != "-" {
			names = append(names, name)
		}
	}
	return names
}

func TestRunningTags(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"sub", "tenant_role"}, runningTags(struct {
		Sub    string `json:"sub"`
		Role   string `json:"tenant_role,omitempty"`
		Hidden string `json:"-"`
		Plain  string
	}{}))
	assert.Empty(t, runningTags(struct{}{}))
}

var runningMetricRe = regexp.MustCompile(`\bidentity_[a-z0-9_]+\b`)

// runningMetrics are the names of the metrics the server makes, each once: every name that begins as theirs do in a
// file that makes meters.
func runningMetrics(t *testing.T, root string) []string {
	t.Helper()
	names := map[string]bool{}
	for _, dir := range []string{"cmd", "identityserver", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			for _, name := range runningMetricsIn(t, path) {
				names[name] = true
			}
			return nil
		})
		require.NoError(t, err)
	}
	return slices.Sorted(maps.Keys(names))
}

// runningMetricsIn are the names of the metrics in one file. One that imports no meters makes none, whatever its log
// lines are called.
func runningMetricsIn(t *testing.T, path string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	meters := false
	for _, of := range file.Imports {
		meters = meters || of.Path.Value == `"go.opentelemetry.io/otel/metric"` ||
			of.Path.Value == `"github.com/prometheus/client_golang/prometheus"`
	}
	if !meters {
		return nil
	}
	var names []string
	ast.Inspect(file, func(n ast.Node) bool {
		if text, ok := n.(*ast.BasicLit); ok && text.Kind == token.STRING {
			value, err := strconv.Unquote(text.Value)
			require.NoError(t, err)
			if runningMetricRe.FindString(value) == value && value != "" {
				names = append(names, value)
			}
		}
		return true
	})
	return names
}

func TestRunningMetrics(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, dir := range []string{"cmd", "identityserver", "internal/one", "pkg"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, dir), 0o750))
	}
	write := func(name, text string) {
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(text), 0o600))
	}
	write("internal/one/meters.go", "package one\n\nimport \"go.opentelemetry.io/otel/metric\"\n\n"+
		"var _ metric.Meter\n\nconst b, a = \"identity_b_total\", \"identity_a_total\"\n\nvar said = \"counts identity_c_total\"\n")
	write("internal/one/meters_test.go", "package one\n\nimport \"go.opentelemetry.io/otel/metric\"\n\nvar _ metric.Meter\n\nconst c = \"identity_c_total\"\n")
	write("cmd/main.go", "package main\n\nconst started = \"identity_started\"\n")
	write("pkg/old.go", "package old\n\nimport \"github.com/prometheus/client_golang/prometheus\"\n\n"+
		"var opts = prometheus.CounterOpts{Name: \"identity_b_total\"}\n")
	assert.Equal(t, []string{"identity_a_total", "identity_b_total"}, runningMetrics(t, root))
}

// runningCall is one call as the generated list has it.
type runningCall struct {
	Name     string `json:"name"`
	Request  string `json:"request"`
	Response string `json:"response"`
	Group    string `json:"group"`
	Asks     string `json:"asks"`
	Auth     string `json:"auth"`
	RunsAs   string `json:"runsAs"`
}

// runningReference is the generated list the pages of the reference draw: the groups in the order they are shown, and
// the calls.
type runningReference struct {
	Groups []string
	Calls  []runningCall
}

// runningReadReference reads the generated list. A file with more than one service is refused, as the pages show one.
func runningReadReference(root string) (runningReference, error) {
	raw, err := os.ReadFile(filepath.Join(root, "docs-site", "src", "data", "generated", "services.json"))
	if err != nil {
		return runningReference{}, fmt.Errorf("the list of calls: %w", err)
	}
	var list struct {
		Groups   []string `json:"groups"`
		Services []struct {
			Calls []runningCall `json:"rpcs"`
		} `json:"services"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return runningReference{}, fmt.Errorf("the list of calls: %w", err)
	}
	if len(list.Services) != 1 {
		return runningReference{}, fmt.Errorf("the list of calls has %d services, and the pages show one", len(list.Services))
	}
	return runningReference{Groups: list.Groups, Calls: list.Services[0].Calls}, nil
}

// runningReferenceFaults are the ways the generated list differs from the contract and from the table the server asks.
// The older calls stand together in the last group, and nothing else does.
func runningReferenceFaults(list runningReference, methods map[string]protoreflect.MethodDescriptor, asks map[string]identity.Rule) []string {
	var faults []string
	used := map[string]bool{}
	seen := map[string]bool{}
	for _, call := range list.Calls {
		if seen[call.Name] {
			faults = append(faults, call.Name+" is there twice")
			continue
		}
		seen[call.Name] = true
		method, there := methods[call.Name]
		if !there {
			faults = append(faults, call.Name+" is no call of the contract")
			continue
		}
		if call.Request != string(method.Input().Name()) || call.Response != string(method.Output().Name()) {
			faults = append(faults, call.Name+" has other messages in the contract")
		}
		rule := asks[call.Name]
		if call.Asks != string(rule.Ask) {
			faults = append(faults, fmt.Sprintf("%s says it asks %q, and the server asks %q", call.Name, call.Asks, rule.Ask))
		}
		if call.Auth == "" {
			faults = append(faults, call.Name+" has no sentence on who may make it")
		}
		if call.RunsAs != rule.As {
			faults = append(faults, fmt.Sprintf("%s says it runs as %q, and it runs as %q", call.Name, call.RunsAs, rule.As))
		}
		if !slices.Contains(list.Groups, call.Group) {
			faults = append(faults, fmt.Sprintf("%s is in %q, which is no group of the page", call.Name, call.Group))
			continue
		}
		used[call.Group] = true
		if last := call.Group == list.Groups[len(list.Groups)-1]; last != (rule.As != "") {
			faults = append(faults, call.Name+" is on the wrong side of the older calls")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(methods)) {
		if !seen[name] {
			faults = append(faults, name+" is missing")
		}
	}
	for _, group := range list.Groups {
		if !used[group] {
			faults = append(faults, fmt.Sprintf("the group %q has no call", group))
		}
	}
	return faults
}

func TestRunningReference(t *testing.T) {
	t.Parallel()
	all, err := loadIdentityMethods()
	require.NoError(t, err)
	methods := map[string]protoreflect.MethodDescriptor{"StartProof": all["StartProof"], "BeginOAuthLogin": all["BeginOAuthLogin"]}
	asks := map[string]identity.Rule{
		"StartProof":      {Ask: identity.AskNothing},
		"BeginOAuthLogin": {Ask: identity.AskNothing, As: "StartProof"},
	}
	start := runningCall{Name: "StartProof", Request: "StartProofRequest", Response: "StartProofResponse", Group: "Proofs", Asks: "nothing", Auth: "Anybody."}
	older := runningCall{Name: "BeginOAuthLogin", Request: "BeginOAuthLoginRequest", Response: "BeginOAuthLoginResponse", Group: "Older calls", Asks: "nothing", Auth: "Anybody.", RunsAs: "StartProof"}
	groups := []string{"Proofs", "Older calls"}

	tests := []struct {
		name string
		list func() runningReference
		want []string
	}{
		{"as it is", func() runningReference { return runningReference{groups, []runningCall{start, older}} }, nil},
		{"a call is missing", func() runningReference { return runningReference{groups[1:], []runningCall{older}} }, []string{"StartProof is missing"}},
		{"a call is there twice", func() runningReference { return runningReference{groups, []runningCall{start, older, start}} }, []string{"StartProof is there twice"}},
		{"a call that went", func() runningReference {
			gone := start
			gone.Name = "Gone"
			return runningReference{groups, []runningCall{start, older, gone}}
		}, []string{"Gone is no call of the contract"}},
		{"what a call says of itself is old", func() runningReference {
			old := start
			old.Request, old.Asks, old.Auth, old.RunsAs = "Other", "session", "", "FinishProof"
			return runningReference{groups, []runningCall{old, older}}
		}, []string{
			"StartProof has other messages in the contract",
			`StartProof says it asks "session", and the server asks "nothing"`,
			"StartProof has no sentence on who may make it",
			`StartProof says it runs as "FinishProof", and it runs as ""`,
		}},
		{"a group the page does not have", func() runningReference {
			lost := start
			lost.Group = "Other"
			return runningReference{groups, []runningCall{lost, older}}
		}, []string{`StartProof is in "Other", which is no group of the page`, `the group "Proofs" has no call`}},
		{"an older call among the new ones", func() runningReference {
			moved := older
			moved.Group = "Proofs"
			return runningReference{groups[:1], []runningCall{start, moved}}
		}, []string{"StartProof is on the wrong side of the older calls"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, runningReferenceFaults(tt.list(), methods, asks))
		})
	}
}

func TestRunningReadReference(t *testing.T) {
	t.Parallel()
	write := func(t *testing.T, text string) string {
		t.Helper()
		root := t.TempDir()
		dir := filepath.Join(root, "docs-site", "src", "data", "generated")
		require.NoError(t, os.MkdirAll(dir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "services.json"), []byte(text), 0o600))
		return root
	}

	list, err := runningReadReference(write(t, `{"groups":["Proofs"],"services":[{"rpcs":[{"name":"StartProof","asks":"nothing"}]}]}`))
	require.NoError(t, err)
	assert.Equal(t, runningReference{Groups: []string{"Proofs"}, Calls: []runningCall{{Name: "StartProof", Asks: "nothing"}}}, list)

	_, err = runningReadReference(t.TempDir())
	require.ErrorIs(t, err, fs.ErrNotExist)
	for _, text := range []string{`{`, `{"services":[]}`, `{"services":[{},{}]}`} {
		_, err = runningReadReference(write(t, text))
		require.Error(t, err, text)
	}
}

// runningCalled are the calls that the examples in a piece of an .astro page make, in the order they stand there.
func runningCalled(markup string) []string {
	var calls []string
	for _, block := range extractCodeBlocks(markup, true) {
		for _, call := range protoMethodURLRe.FindAllStringSubmatch(block, -1) {
			calls = append(calls, call[1])
		}
	}
	return calls
}

var runningHeadRe = regexp.MustCompile(`(?s)<th\b[^>]*>(.*?)</th>`)

// runningHeads are the heading cells of the tables in a piece of an .astro page, as a reader sees them.
func runningHeads(markup string) []string {
	var heads []string
	for _, cell := range runningHeadRe.FindAllStringSubmatch(markup, -1) {
		heads = append(heads, plainText(cell[1]))
	}
	return heads
}

var (
	runningShellUseRe = regexp.MustCompile(`\$\{?([A-Z][A-Z0-9_]*)`)
	runningShellSetRe = regexp.MustCompile(`(?m)^([A-Z][A-Z0-9_]*)=`)
)

// runningUnset are the variables that commands take from the shell though none above them puts them there.
func runningUnset(commands string) []string {
	setAt := map[string]int{}
	for _, at := range runningShellSetRe.FindAllStringSubmatchIndex(commands, -1) {
		name := commands[at[2]:at[3]]
		if _, there := setAt[name]; !there {
			setAt[name] = at[0]
		}
	}
	var unset []string
	for _, at := range runningShellUseRe.FindAllStringSubmatchIndex(commands, -1) {
		name := commands[at[2]:at[3]]
		if from, there := setAt[name]; (!there || from > at[0]) && !slices.Contains(unset, name) {
			unset = append(unset, name)
		}
	}
	return unset
}

func TestRunningCalledAndHeads(t *testing.T) {
	t.Parallel()
	markup := "<table><thead><tr><th>What happens</th><th scope=\"col\"><code>Desktop</code></th></tr></thead></table>\n" +
		"<p>FinishProof, and /identity.v1.IdentityService/Logout in the text</p>\n" +
		"<Code lang=\"bash\" code={`curl -s https://auth.example.com/identity.v1.IdentityService/StartProof -d '{}'\n" +
		"curl -s https://auth.example.com/identity.v1.IdentityService/FinishProof -d '{}'`} />\n" +
		"<Code code={`await fetch(\"/identity.v1.IdentityService/StartProof\");`} lang=\"javascript\" />"
	assert.Equal(t, []string{"StartProof", "FinishProof", "StartProof"}, runningCalled(markup))
	assert.Empty(t, runningCalled("<p>StartProof</p>"))
	assert.Equal(t, []string{"What happens", "Desktop"}, runningHeads(markup))
	assert.Empty(t, runningHeads("<table><tr><td>one</td></tr></table>"))
}

func TestRunningUnset(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, commands string
		want           []string
	}{
		{"none is used", "docker compose up -d", nil},
		{"one is set above", "TOKEN=$(jq -r .token)\ncurl -H \"Bearer $TOKEN\"", nil},
		{"one is set below", "curl -H \"Bearer $TOKEN\"\nTOKEN=$(jq -r .token)", []string{"TOKEN"}},
		{"one is never set, and named once", "echo ${KEY} $KEY", []string{"KEY"}},
		{"the first time it is set counts", "KEY=a\necho $KEY\nKEY=b", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, runningUnset(tt.commands))
		})
	}
}
