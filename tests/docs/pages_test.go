package docs_test

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// says is what a page has to say, so that its reader can do what the server does.
type says struct {
	// Calls are calls of the contract the page names. One the contract does not have is a fault of the test.
	Calls []string
	// Sections are the page's headings, in its order. Others may stand between them.
	Sections []string
	// Words are names of fields, files and commands a reader needs, exactly as they are written.
	Words []string
	// Not are words that are no longer true of the server, in any case.
	Not []string
}

// holds fails the test for everything a page lacks, or says that is no longer true, all at once and by name.
// The examples on the page are held to the contract by TestDocsCurlPayloadsMatchProto and
// TestDocsResponsePayloadsMatchProto.
func holds(t *testing.T, path string, want says) {
	t.Helper()
	page, err := readPage(repoRoot(t), path)
	if err != nil {
		t.Fatal(err)
	}
	methods, err := loadIdentityMethods()
	require.NoError(t, err)
	for _, fault := range pageFaults(page, want, methods) {
		t.Errorf("%s: %s", path, fault)
	}
}

// readPage reads one page by its path from the root of the repository.
func readPage(root, path string) (docFile, error) {
	text, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
	if err != nil {
		return docFile{}, fmt.Errorf("the page %s: %w", path, err)
	}
	return docFile{relPath: path, text: string(text)}, nil
}

// mustReadPage reads a page the test cannot do without.
func mustReadPage(t *testing.T, path string) docFile {
	t.Helper()
	page, err := readPage(repoRoot(t), path)
	if err != nil {
		t.Fatal(err)
	}
	return page
}

// pageFaults names each thing a page lacks, or says that is no longer true.
func pageFaults(page docFile, want says, methods map[string]protoreflect.MethodDescriptor) []string {
	var faults []string
	text := unescapeAstro(page.text)
	for _, call := range want.Calls {
		switch {
		case methods[call] == nil:
			faults = append(faults, "the test names "+call+", which the contract does not have")
		case !namesWord(text, call):
			faults = append(faults, "does not name the call "+call)
		}
	}
	headings := pageHeadings(page)
	for _, section := range want.Sections {
		at := slices.IndexFunc(headings, func(h pageHeading) bool { return beginsWith(h.Text, section) })
		if at < 0 {
			faults = append(faults, "has no section "+strconv.Quote(section)+", or not in its place")
			continue
		}
		headings = headings[at+1:]
	}
	for _, word := range want.Words {
		if !strings.Contains(text, word) {
			faults = append(faults, "does not name "+word)
		}
	}
	now := strings.ToLower(withoutOlder(page))
	for _, word := range want.Not {
		if strings.Contains(now, strings.ToLower(word)) {
			faults = append(faults, "still says "+strconv.Quote(word))
		}
	}
	return faults
}

// namesWord says whether text has word by itself, and not as a part of a longer one.
func namesWord(text, word string) bool {
	return regexp.MustCompile(`\b` + regexp.QuoteMeta(word) + `\b`).MatchString(text)
}

func beginsWith(text, start string) bool {
	return strings.HasPrefix(strings.ToLower(text), strings.ToLower(start))
}

// pageHeading is one heading of a page: how deep it is, what a link calls it, what it says, and where its section
// begins and ends in the page's text.
type pageHeading struct {
	Level    int
	ID       string
	Text     string
	from, to int
}

var (
	astroHeadingRe = regexp.MustCompile(`(?s)<h([2-6])\b([^>]*)>(.*?)</h[2-6]>`)
	mdHeadingRe    = regexp.MustCompile(`(?m)^(#{1,6})\s+(.+?)\s*#*\s*$`)
	idAttrRe       = regexp.MustCompile(`\bid="([^"]+)"`)
	astroTextRe    = regexp.MustCompile("\\{\\s*(?:\"([^\"]*)\"|`([^`]*)`)\\s*\\}")
	tagRe          = regexp.MustCompile(`</?[A-Za-z][^>]*>`)
	spacesRe       = regexp.MustCompile(`\s+`)
	notInHeadingRe = regexp.MustCompile(`[^a-z0-9\s-]`)
	manyHyphensRe  = regexp.MustCompile(`-+`)
	olderTableRe   = regexp.MustCompile(`(?is)<table\b[^>]*class="[^"]*\bolder\b[^"]*"[^>]*>.*?</table>`)
	olderLinkRe    = regexp.MustCompile(`(?is)<a\b[^>]*class="[^"]*\bolder\b[^"]*"[^>]*>.*?</a>|<a\b[^>]*>[^<]*\bolder\b[^<]*</a>|\[[^\]]*\bolder\b[^\]]*\]\([^)]*\)`)
	anyTableRe     = regexp.MustCompile(`(?is)<table\b.*?</table>|(?m-s)^\|.*$`)
	saysOlderRe    = regexp.MustCompile(`(?i)\bolder\b`)
	blockEdgeRe    = regexp.MustCompile(`(?i)</?(?:p|li|ul|ol|dl|dt|dd|table|thead|tbody|tr|td|th|h[1-6]|div|section|details|summary|blockquote|DocsLayout)\b[^>]*>`)
	mdBlockEdgeRe  = regexp.MustCompile(`\n\s*\n|\n\s*(?:[-*+]|\d+\.)\s+|\n\s*\|`)
	tableRowRe     = regexp.MustCompile(`(?s)<tr\b[^>]*>(.*?)</tr>`)
	tableCellRe    = regexp.MustCompile(`(?s)<td\b[^>]*>(.*?)</td>`)
	callInCodeRe   = regexp.MustCompile(`<code>\s*([A-Z][A-Za-z0-9]+)\s*</code>`)
	// firstCellCodeRe is the name a row of a table is about: what stands alone in <code> at the start of its first cell.
	firstCellCodeRe = regexp.MustCompile(`(?s)^\s*<code>\s*([A-Za-z0-9_.]+)\s*</code>`)
)

// pageHeadings are the headings of a page below its title, in their order. A heading of an .astro page that has no id
// gets the one the site gives it in the browser.
func pageHeadings(page docFile) []pageHeading {
	var out []pageHeading
	if filepath.Ext(page.relPath) == ".astro" {
		for _, m := range astroHeadingRe.FindAllStringSubmatchIndex(page.text, -1) {
			level, _ := strconv.Atoi(page.text[m[2]:m[3]])
			h := pageHeading{Level: level, Text: plainText(page.text[m[6]:m[7]]), from: m[0]}
			if id := idAttrRe.FindStringSubmatch(page.text[m[4]:m[5]]); id != nil {
				h.ID = id[1]
			} else {
				h.ID = headingID(h.Text)
			}
			out = append(out, h)
		}
	} else {
		text := mdCodeFenceRe.ReplaceAllStringFunc(page.text, func(code string) string {
			return strings.Repeat(" ", len(code))
		})
		for _, m := range mdHeadingRe.FindAllStringSubmatchIndex(text, -1) {
			h := pageHeading{Level: m[3] - m[2], Text: strings.ReplaceAll(text[m[4]:m[5]], "`", ""), from: m[0]}
			h.ID = headingID(h.Text)
			out = append(out, h)
		}
	}
	for i := range out {
		out[i].to = len(page.text)
		for _, next := range out[i+1:] {
			if next.Level <= out[i].Level {
				out[i].to = next.from
				break
			}
		}
	}
	return out
}

// pageSection is the text of the section whose heading begins so, with what is below it, or nothing.
func pageSection(page docFile, heading string) string {
	for _, h := range pageHeadings(page) {
		if beginsWith(h.Text, heading) {
			return page.text[h.from:h.to]
		}
	}
	return ""
}

// plainText is what a reader sees of a piece of an .astro page: no tags, no braces, no entities.
func plainText(markup string) string {
	text := astroTextRe.ReplaceAllString(markup, "$1$2")
	text = html.UnescapeString(tagRe.ReplaceAllString(text, ""))
	return strings.TrimSpace(spacesRe.ReplaceAllString(text, " "))
}

// headingID is the id the site gives a heading without one, as src/components/HeadingAnchors.astro makes it.
func headingID(text string) string {
	id := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(text)), "&", " and ")
	id = notInHeadingRe.ReplaceAllString(id, "")
	id = spacesRe.ReplaceAllString(id, "-")
	return strings.Trim(manyHyphensRe.ReplaceAllString(id, "-"), "-")
}

// withoutOlder is a page without what it marks as older: a table or a link of the class older, a link that says older,
// and every table under a heading that says older.
func withoutOlder(page docFile) string {
	var out strings.Builder
	last := 0
	for _, h := range pageHeadings(page) {
		if !saysOlderRe.MatchString(h.Text) || h.from < last {
			continue
		}
		out.WriteString(page.text[last:h.from])
		out.WriteString(anyTableRe.ReplaceAllString(page.text[h.from:h.to], ""))
		last = h.to
	}
	out.WriteString(page.text[last:])
	return olderLinkRe.ReplaceAllString(olderTableRe.ReplaceAllString(out.String(), ""), "")
}

// pageBlocks are the pieces of a page a reader takes in at once: a paragraph, a cell, an item of a list, an example.
func pageBlocks(page docFile) []string {
	if filepath.Ext(page.relPath) == ".astro" {
		blocks := blockEdgeRe.Split(astroCodeBlockRe.ReplaceAllString(page.text, "<p></p>"), -1)
		return append(blocks, extractCodeBlocks(page.text, true)...)
	}
	blocks := mdBlockEdgeRe.Split(mdCodeFenceRe.ReplaceAllString(page.text, "\n\n"), -1)
	return append(blocks, extractCodeBlocks(page.text, false)...)
}

func TestHolds(t *testing.T) {
	t.Parallel()
	methods, err := loadIdentityMethods()
	require.NoError(t, err)
	page := docFile{relPath: "docs-site/src/pages/docs/auth/x.astro", text: `
<h2 id="start">Start <code>here</code>{" "}first</h2>
<p>Call <code>StartProof</code> with <code>way</code>.</p>
<h2>What comes back</h2>
<p>A StartProofResponse, or a FinishProofResponse.</p>
<Code code={` + "`{ \\`proofId\\`: 1 }`" + `} lang="json" />
<h2>The older calls</h2>
<table><tr><td>login_challenge_id</td></tr></table>
<p>See the <a href="/x">older magic_link_tokens</a>.</p>
<h2>Login_Policy</h2>`}
	guide := docFile{relPath: "docs/x.md", text: "# Title\n\n## One `flow`\n\n```\n## not a heading\n```\n\n## Older ones\n\n| gone_table |\n\n## Two\n"}

	tests := []struct {
		name string
		page docFile
		want says
		is   []string
	}{
		{"everything is there", page, says{
			Calls: []string{"StartProof"}, Sections: []string{"start here", "The Older"},
			Words: []string{"`proofId`"}, Not: []string{"login_challenge_id", "magic_link_tokens"},
		}, nil},
		{"one of each is not", page, says{
			Calls: []string{"FindWays"}, Sections: []string{"The ways"}, Words: []string{"pick_user_id"}, Not: []string{"what comes back"},
		}, []string{
			"does not name the call FindWays", `has no section "The ways", or not in its place`,
			"does not name pick_user_id", `still says "what comes back"`,
		}},
		{"a call that is a part of a longer word", page, says{Calls: []string{"FinishProof"}}, []string{"does not name the call FinishProof"}},
		{"sections in another order", page, says{Sections: []string{"What comes back", "Start"}}, []string{`has no section "Start", or not in its place`}},
		{"a word that went, in capitals", page, says{Not: []string{"LOGIN_POLICY"}}, []string{`still says "LOGIN_POLICY"`}},
		{"a call the contract does not have", page, says{Calls: []string{"StartEverything"}}, []string{"the test names StartEverything, which the contract does not have"}},
		{"a guide", guide, says{Sections: []string{"One flow", "Two"}, Not: []string{"gone_table"}}, nil},
		{"a heading inside an example of a guide", guide, says{Sections: []string{"not a heading"}}, []string{`has no section "not a heading", or not in its place`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.is, pageFaults(tt.page, tt.want, methods))
		})
	}

	t.Run("a page that is not there", func(t *testing.T) {
		t.Parallel()
		_, err := readPage(repoRoot(t), "docs-site/src/pages/docs/auth/not-there.astro")
		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.Contains(t, err.Error(), "auth/not-there.astro")
	})
}

const (
	olderCallsFile = "internal/connect/calls_older.go"
	signingInPage  = "docs-site/src/pages/docs/auth/signing-in.astro"
	olderCallsLink = "auth/signing-in#older-calls"
)

// TestOlderCallsAreSaidToBeOlder keeps a reader from starting with a call that will be taken away: each has a row in
// the table on signing in, with what takes its place, and every other page that names one says that it is older and
// links there. Once the file of the older calls is gone there are none, and TestDocsRPCMethodsExist fails for a page
// that still names one.
func TestOlderCallsAreSaidToBeOlder(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	methods, err := loadIdentityMethods()
	require.NoError(t, err)
	older, err := olderCallNames(filepath.Join(root, olderCallsFile))
	require.NoError(t, err)
	for _, fault := range olderRowFaults(older, olderRows(mustReadPage(t, signingInPage)), methods) {
		t.Errorf("%s: %s", signingInPage, fault)
	}
	for _, doc := range collectDocs(t, root) {
		if saysWhatIsOlder(doc.relPath) {
			continue
		}
		for _, fault := range olderNameFaults(doc, older) {
			t.Errorf("%s: %s", doc.relPath, fault)
		}
	}

	t.Run("a call without a row, and a row for a call that is not older", func(t *testing.T) {
		t.Parallel()
		page := docFile{relPath: "x.astro", text: `<h2>The older calls</h2><table class="older">
<tr><th>Older</th><th>Instead</th></tr>
<tr><td><code>PasswordLogin</code></td><td><code>StartProof</code> with <code>WAY_PASSWORD</code>, then <code>FinishProof</code></td></tr>
<tr><td><code>VerifyTotp</code></td><td>Nothing.</td></tr>
<tr><td><code>FindWays</code></td><td><code>StartProof</code></td></tr>
<tr><td><code>OAuthLogin</code></td><td><code>FinishEverything</code></td></tr></table>`}
		assert.ElementsMatch(t, []string{
			"has no row for the older call UnlinkIdentity",
			"the row of VerifyTotp names nothing that takes its place",
			"has a row for FindWays, which is not older",
			"the row of OAuthLogin names FinishEverything, which is not a call to start with",
		}, olderRowFaults([]string{"PasswordLogin", "VerifyTotp", "OAuthLogin", "UnlinkIdentity"}, olderRows(page), methods))
	})
	t.Run("a page that names one as if it were new", func(t *testing.T) {
		t.Parallel()
		page := docFile{relPath: "docs-site/src/pages/docs/auth/x.astro", text: `<ul><li>Call <code>PasswordLogin</code>.</li>
<li>The older <code>PasswordLogin</code> is in <a href="/identity/docs/auth/signing-in#older-calls">a table</a>.</li></ul>
<Code code={` + "`curl /identity.v1.IdentityService/VerifyTotp`" + `} lang="bash" />
<p>A PasswordLoginResponse is another word.</p>`}
		assert.ElementsMatch(t, []string{
			"names PasswordLogin and does not say that it is older, with a link to " + olderCallsLink,
			"names VerifyTotp and does not say that it is older, with a link to " + olderCallsLink,
		}, olderNameFaults(page, []string{"PasswordLogin", "VerifyTotp"}))
		guide := docFile{relPath: "docs/x.md", text: "An older app.\n\n- `VerifyTotp` is older, see [the table](../docs/auth/signing-in#older-calls).\n- `VerifyTotp` signs in.\n"}
		assert.Len(t, olderNameFaults(guide, []string{"VerifyTotp"}), 1)
	})
	t.Run("the file is gone", func(t *testing.T) {
		t.Parallel()
		none, err := olderCallNames(filepath.Join(t.TempDir(), "calls_older.go"))
		require.NoError(t, err)
		assert.Empty(t, none)
	})
}

// saysWhatIsOlder says whether a page may name an older call by itself: the table of them, the history of the service
// and the reference, which lists every call.
func saysWhatIsOlder(path string) bool {
	path = filepath.ToSlash(path)
	return path == signingInPage || path == upgradeGuide || strings.HasPrefix(path, "docs/adr/") ||
		strings.HasPrefix(path, "docs-site/src/pages/docs/api-reference/")
}

// olderCallNames are the exported methods of olderCalls in a file, and none where there is no such file.
func olderCallNames(path string) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the older calls: %w", err)
	}
	var names []string
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.IsExported() && receiverName(fn) == "olderCalls" {
			names = append(names, fn.Name.Name)
		}
	}
	return names, nil
}

// receiverName is the type a function is a method of, or nothing.
func receiverName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	of := fn.Recv.List[0].Type
	if star, ok := of.(*ast.StarExpr); ok {
		of = star.X
	}
	if name, ok := of.(*ast.Ident); ok {
		return name.Name
	}
	return ""
}

// olderRows are the rows of the table of older calls: each older call, with every call named in the rest of its row.
func olderRows(page docFile) map[string][]string {
	rows := map[string][]string{}
	for _, row := range tableRowRe.FindAllStringSubmatch(pageSection(page, "The older calls"), -1) {
		cells := tableCellRe.FindAllStringSubmatch(row[1], -1)
		if len(cells) < 2 {
			continue
		}
		for _, call := range callInCodeRe.FindAllStringSubmatch(cells[0][1], -1) {
			rows[call[1]] = []string{}
			for _, cell := range cells[1:] {
				for _, instead := range callInCodeRe.FindAllStringSubmatch(cell[1], -1) {
					rows[call[1]] = append(rows[call[1]], instead[1])
				}
			}
		}
	}
	return rows
}

func olderRowFaults(older []string, rows map[string][]string, methods map[string]protoreflect.MethodDescriptor) []string {
	var faults []string
	for _, call := range older {
		if _, ok := rows[call]; !ok {
			faults = append(faults, "has no row for the older call "+call)
		}
	}
	for call, instead := range rows {
		if !slices.Contains(older, call) {
			faults = append(faults, "has a row for "+call+", which is not older")
			continue
		}
		if len(instead) == 0 {
			faults = append(faults, "the row of "+call+" names nothing that takes its place")
		}
		for _, name := range instead {
			if methods[name] == nil || slices.Contains(older, name) {
				faults = append(faults, "the row of "+call+" names "+name+", which is not a call to start with")
			}
		}
	}
	return faults
}

// olderNameFaults finds each older call a page names without saying in the same place that it is one.
func olderNameFaults(page docFile, older []string) []string {
	var faults []string
	for _, block := range pageBlocks(page) {
		for _, call := range older {
			if !strings.Contains(block, call) || !namesWord(block, call) {
				continue
			}
			if saysOlderRe.MatchString(block) && strings.Contains(block, olderCallsLink) {
				continue
			}
			faults = append(faults, "names "+call+" and does not say that it is older, with a link to "+olderCallsLink)
		}
	}
	return faults
}

const menuFile = "docs-site/src/data/nav.ts"

// menuEntry is one entry of the site's menu. Page is the path of its page below src/pages, without the extension.
type menuEntry struct{ Section, Label, Page string }

// menuPlaces are the pages that have to be found where a reader looks for them: first in their section, or in it.
var menuPlaces = []struct {
	Section string
	First   bool
	Pages   []string
}{
	{"Authentication", true, []string{"docs/auth/signing-in"}},
	{"Accounts", true, []string{"docs/users/ways-in", "docs/users/attached-logins", "docs/auth/app-passwords"}},
	{"Tenants", true, []string{"docs/tenants/rule", "docs/tenants/sign-in-connections", "docs/tenants/members", "docs/operations/scim"}},
	{"Operations", false, []string{"docs/operations/messages", "docs/operations/looks"}},
}

// TestEveryPageIsInTheMenu finds a page nobody can get to, an entry that leads nowhere, and a link to a page or a
// heading that is not there.
func TestEveryPageIsInTheMenu(t *testing.T) {
	t.Parallel()
	menu := menuEntries(mustReadPage(t, menuFile).text)
	require.NotEmpty(t, menu)
	pages := sitePages(collectDocs(t, repoRoot(t)))
	for _, fault := range slices.Concat(menuFaults(menu, pages), menuPlaceFaults(menu), siteLinkFaults(pages)) {
		t.Error(fault)
	}

	page := func(path, text string) docFile {
		return docFile{relPath: "docs-site/src/pages/" + path + ".astro", text: text}
	}
	t.Run("a page without an entry, an entry without a page, and twice", func(t *testing.T) {
		t.Parallel()
		some := menuEntries("export const sidebarSections = [\n  { title: \"A\", items: [\n" +
			"  { label: \"Start\", href: `${BASE}/` },\n  { label: \"One\", href: `${BASE}/docs/a/one` },\n" +
			"  {\n    label: \"Gone\",\n    href: `${BASE}/docs/a/gone`,\n  } ] },\n" +
			"  { title: \"B\", items: [ { label: \"One again\", href: `${BASE}/docs/a/one` } ] },\n];\n" +
			"const docsRoot = { label: \"Docs\", href: `${BASE}/docs/a/not-in-the-menu` };")
		assert.Equal(t, menuEntry{"A", "One", "docs/a/one"}, some[1])
		assert.ElementsMatch(t, []string{
			"the menu has docs/a/gone, and there is no such page",
			"the menu has docs/a/one 2 times",
			"the page docs/a/two is not in the menu",
		}, menuFaults(some, []docFile{page("docs/a/one", ""), page("docs/a/two", "")}))
	})
	t.Run("a page in another place", func(t *testing.T) {
		t.Parallel()
		var right []menuEntry
		for _, place := range menuPlaces {
			for _, p := range place.Pages {
				right = append(right, menuEntry{Section: place.Section, Page: p})
			}
		}
		assert.Empty(t, menuPlaceFaults(right))
		assert.Equal(t, []string{"the section Authentication of the menu begins with docs/auth/password and not with docs/auth/signing-in"},
			menuPlaceFaults(append([]menuEntry{{Section: "Authentication", Page: "docs/auth/password"}}, right...)))
		assert.Equal(t, []string{"the section Operations of the menu lacks docs/operations/looks"}, menuPlaceFaults(right[:len(right)-1]))
	})
	t.Run("a link that leads nowhere", func(t *testing.T) {
		t.Parallel()
		assert.ElementsMatch(t, []string{
			"docs/a/one links to docs/a/gone, which is not a page",
			"docs/a/one links to docs/a/two#lost, which is not a heading there",
			"docs/a/one links to #nowhere, which is not a heading there",
		}, siteLinkFaults([]docFile{
			page("docs/a/one", `<h2 id="here">Here</h2><a href="#here">x</a><a href="#nowhere">x</a>
<a href="/identity/docs/a/gone">x</a><a href="/identity/docs/a/two#lost">x</a><a href="/identity/docs/a/two/#kept">x</a>
<a href={`+"`${import.meta.env.BASE_URL}/docs/a/two#one-two-more`"+`}>x</a>`),
			page("docs/a/two", `<div id="kept"></div><h3>One, <em>two</em> &amp; more</h3><h3>One, two more</h3>`),
		}))
	})
}

var (
	menuPieceRe = regexp.MustCompile(`title:\s*"([^"]+)"|label:\s*"([^"]+)",\s*href:\s*` + "`" + `\$\{BASE\}/([^` + "`" + `]*)` + "`")
	siteLinkRe  = regexp.MustCompile(`(?:/identity|\$\{BASE\}|\$\{import\.meta\.env\.BASE_URL\})/(docs/[a-z0-9/-]*[a-z0-9])/?(?:#([A-Za-z0-9_-]+))?[^A-Za-z0-9_./#-]`)
	ownLinkRe   = regexp.MustCompile(`href="#([A-Za-z0-9_-]+)"`)
)

// menuEntries reads the entries of the menu out of the text of nav.ts.
func menuEntries(nav string) []menuEntry {
	_, menu, _ := strings.Cut(nav, "sidebarSections")
	menu, _, _ = strings.Cut(menu, "\n];")
	var out []menuEntry
	section := ""
	for _, m := range menuPieceRe.FindAllStringSubmatch(menu, -1) {
		if m[1] != "" {
			section = m[1]
			continue
		}
		out = append(out, menuEntry{Section: section, Label: m[2], Page: m[3]})
	}
	return out
}

// sitePages are the files of the site that become a page below /docs/.
func sitePages(docs []docFile) []docFile {
	return slices.DeleteFunc(docs, func(doc docFile) bool {
		return !strings.HasPrefix(pageOf(doc), "docs/")
	})
}

// pageOf is the path of a page below src/pages, without the extension, as the menu has it.
func pageOf(doc docFile) string {
	path, ok := strings.CutPrefix(filepath.ToSlash(doc.relPath), "docs-site/src/pages/")
	if !ok {
		return ""
	}
	return strings.TrimSuffix(path, ".astro")
}

func menuFaults(menu []menuEntry, pages []docFile) []string {
	times := map[string]int{}
	for _, entry := range menu {
		if strings.HasPrefix(entry.Page, "docs/") {
			times[entry.Page]++
		}
	}
	var faults []string
	for _, page := range pages {
		path := pageOf(page)
		switch n := times[path]; {
		case n == 0:
			faults = append(faults, "the page "+path+" is not in the menu")
		case n > 1:
			faults = append(faults, "the menu has "+path+" "+strconv.Itoa(n)+" times")
		}
		delete(times, path)
	}
	for path := range times {
		faults = append(faults, "the menu has "+path+", and there is no such page")
	}
	return faults
}

func menuPlaceFaults(menu []menuEntry) []string {
	in := map[string][]string{}
	for _, entry := range menu {
		in[entry.Section] = append(in[entry.Section], entry.Page)
	}
	var faults []string
	for _, place := range menuPlaces {
		for i, page := range place.Pages {
			has := in[place.Section]
			switch {
			case !slices.Contains(has, page):
				faults = append(faults, "the section "+place.Section+" of the menu lacks "+page)
			case place.First && i == 0 && has[0] != page:
				faults = append(faults, "the section "+place.Section+" of the menu begins with "+has[0]+" and not with "+page)
			case place.First && i > 0 && slices.Index(has, page) != i:
				faults = append(faults, "in the section "+place.Section+" of the menu "+page+" is not in its place")
			}
		}
	}
	return faults
}

// siteLinkFaults follows every link from one page of the site to another, and to a heading of its own. The headings of
// the configuration page are made from the settings, and TestDocsConfigurationAnchorsResolve follows the links to them.
func siteLinkFaults(pages []docFile) []string {
	ids := map[string]map[string]bool{}
	for _, page := range pages {
		ids[pageOf(page)] = idsOf(page)
	}
	var faults []string
	for _, page := range pages {
		path := pageOf(page)
		for _, m := range siteLinkRe.FindAllStringSubmatch(page.text, -1) {
			there, ok := ids[m[1]]
			switch {
			case !ok:
				faults = append(faults, path+" links to "+m[1]+", which is not a page")
			case m[2] != "" && !there[m[2]] && m[1] != "docs/installation/configuration":
				faults = append(faults, path+" links to "+m[1]+"#"+m[2]+", which is not a heading there")
			}
		}
		for _, m := range ownLinkRe.FindAllStringSubmatch(page.text, -1) {
			if !ids[path][m[1]] {
				faults = append(faults, path+" links to #"+m[1]+", which is not a heading there")
			}
		}
	}
	return faults
}

// idsOf are the places of a page a link can lead to: every id it writes, and what the site calls its headings.
func idsOf(page docFile) map[string]bool {
	ids := map[string]bool{}
	for _, m := range idAttrRe.FindAllStringSubmatch(page.text, -1) {
		ids[m[1]] = true
	}
	for _, h := range pageHeadings(page) {
		ids[h.ID] = true
	}
	return ids
}

const upgradeGuide = "docs/UPGRADE.md"

// went is what the server had and has no more.
type went struct{ Calls, Tables, Settings []string }

var (
	// wentCalls are the calls that left the contract. TestNoPageNamesWhatWent fails for one that is still in it.
	wentCalls = []string{
		"CreateOAuthClient", "DecideNonHumanIdentityAuthorization", "DeleteLoginPolicy", "GetLoginPolicy",
		"GetNonHumanIdentityAuthorization", "GetOAuthClient", "ListOAuthClients", "MergeUsers", "RedeemMagicLink",
		"RequestMagicLink", "UpdateOAuthClient", "UpsertLoginPolicy",
		// Written in two pieces: another test keeps the whole words out of the repository.
		"ListNonHumanIdentity" + "Delegations", "RevokeNonHumanIdentity" + "Delegation",
	}
	// olderTables leave the database with the older calls. A page may name one until a migration drops it.
	olderTables = []string{
		"email_change_tokens", "email_login_codes", "email_verification_tokens", "login_challenges", "login_policies",
		"magic_link_tokens", "oauth_identities", "oauth_one_time_codes", "phone_number_claims",
		"phone_verification_codes", "recovery_email_codes", "user_recovery_emails",
	}
	// archivedReports describe a state of long ago, and are kept in the history alone.
	archivedReports = []string{
		"docs/redesign/implementation-plan.md", "docs/redesign/overnight-summary.md", "docs/redesign/schema.md",
		"docs/launch-plan.md", "docs/multi-replica-auth-state-audit.md",
	}

	dropTableRe   = regexp.MustCompile(`(?im)^\s*DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-z_]+)`)
	machinePathRe = regexp.MustCompile("(?m)(?:^|[\\s\"'`(\\[=:])(/(?:Users|home)/[A-Za-z][^\\s\"'`)]*)")
	containerRe   = regexp.MustCompile(`(?im)\bdocker|\bcontainers?:|^FROM\s|\bvolumes:`)
)

// TestNoPageNamesWhatWent keeps calls, tables, settings and reports that are gone out of the pages. The upgrade guide
// and the written decisions are history, and may name them.
func TestNoPageNamesWhatWent(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	methods, err := loadIdentityMethods()
	require.NoError(t, err)
	for _, call := range wentCalls {
		assert.Nil(t, methods[call], "%s is in the contract", call)
	}
	gone := went{Calls: wentCalls, Tables: droppedTables(t, root), Settings: wentSettings(t, root)}
	for _, doc := range collectDocs(t, root) {
		if path := filepath.ToSlash(doc.relPath); path == upgradeGuide || strings.HasPrefix(path, "docs/adr/") {
			continue
		}
		for _, fault := range wentFaults(doc, gone) {
			t.Errorf("%s: %s", doc.relPath, fault)
		}
	}
	for _, report := range archivedReports {
		assert.NoFileExists(t, filepath.Join(root, filepath.FromSlash(report)))
	}
	for _, file := range docsTexts(t, root) {
		for _, path := range machinePaths(file) {
			t.Errorf("%s names %s, a path of somebody's machine", file.relPath, path)
		}
	}

	t.Run("a call, a table, a setting and a report", func(t *testing.T) {
		t.Parallel()
		page := docFile{relPath: "docs/x.md", text: "Call `MergeUsers`, read `login_policies`, set GATEWAY_GONE. See [the plan](launch-plan.md).\n" +
			"MergeUsersLater, old_login_policies_2 and GATEWAY_GONE_TOO are other words."}
		assert.Equal(t, []string{
			"names the call MergeUsers, which went", "names the table login_policies, which went",
			"names the setting GATEWAY_GONE, which went", "links to docs/launch-plan.md, which went",
		}, wentFaults(page, went{Calls: []string{"MergeUsers"}, Tables: []string{"login_policies"}, Settings: []string{"GATEWAY_GONE"}}))
	})
	t.Run("a path of a machine", func(t *testing.T) {
		t.Parallel()
		page := docFile{relPath: "docs/x.md", text: "See `/Users/alice/identity/main.go`.\n\n`GET /scim/v2/Users/123`\n\n" +
			"```yaml\ncontainers:\n  - command: [/home/app/identity]\n```\n\n```sh\ncd /home/alice/identity\n```\n"}
		assert.Equal(t, []string{"/Users/alice/identity/main.go", "/home/alice/identity"}, machinePaths(page))
	})
}

func wentFaults(doc docFile, gone went) []string {
	var faults []string
	named := func(kind string, words []string) {
		for _, word := range words {
			if strings.Contains(doc.text, word) && namesWord(doc.text, word) {
				faults = append(faults, "names the "+kind+" "+word+", which went")
			}
		}
	}
	named("call", gone.Calls)
	named("table", gone.Tables)
	named("setting", gone.Settings)
	for _, report := range archivedReports {
		if strings.Contains(doc.text, "/"+filepath.Base(report)) || strings.Contains(doc.text, "("+filepath.Base(report)) {
			faults = append(faults, "links to "+report+", which went")
		}
	}
	return faults
}

// droppedTables are the older tables a migration has dropped.
func droppedTables(t *testing.T, root string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(root, "internal/repo/postgres/migrations/*.up.sql"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	var dropped []string
	for _, file := range files {
		text, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, m := range dropTableRe.FindAllStringSubmatch(string(text), -1) {
			if slices.Contains(olderTables, m[1]) {
				dropped = append(dropped, m[1])
			}
		}
	}
	return dropped
}

// wentSettings are the settings a server refuses to start with, as it no longer reads them: the keys of removedEnvVars.
func wentSettings(t *testing.T, root string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, "internal/config/config.go"), nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	var names []string
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || spec.Names[0].Name != "removedEnvVars" || len(spec.Values) == 0 {
			return true
		}
		list, ok := spec.Values[0].(*ast.CompositeLit)
		require.True(t, ok, "removedEnvVars is a list of names")
		for _, elt := range list.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if key, ok := kv.Key.(*ast.BasicLit); ok {
					name, err := strconv.Unquote(key.Value)
					require.NoError(t, err)
					names = append(names, name)
				}
			}
		}
		return false
	})
	require.NotEmpty(t, names)
	return names
}

// machinePaths are the paths in a file that lead into somebody's home. An example of a container may have one.
func machinePaths(file docFile) []string {
	var out []string
	for _, block := range pageBlocks(file) {
		if containerRe.MatchString(block) {
			continue
		}
		for _, m := range machinePathRe.FindAllStringSubmatch(block, -1) {
			out = append(out, m[1])
		}
	}
	return out
}

// docsTexts are all files of docs and docs-site that somebody wrote, pages or not.
func docsTexts(t *testing.T, root string) []docFile {
	t.Helper()
	var out []docFile
	for _, dir := range []string{"docs", "docs-site"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if slices.Contains([]string{"node_modules", "dist", ".astro", "public"}, d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			text, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			out = append(out, docFile{relPath: rel, text: string(text)})
			return nil
		})
		require.NoError(t, err)
	}
	require.NotEmpty(t, out)
	return out
}
