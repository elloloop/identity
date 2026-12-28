package docs_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/elloloop/identity/internal/identity"
)

const (
	siteWorkflow = ".github/workflows/docs.yml"
	siteConfig   = "docs-site/astro.config.mjs"

	// siteSignInPages is where the pages about signing in are.
	siteSignInPages = "docs/auth/"
	// siteNotFound is the page a reader gets for an address the site does not have. It is in no menu.
	siteNotFound = "404"
)

// siteSources are what the build reads.
var siteSources = []string{"docs-site", "proto", "gen/openapi", "VERSION", "buf.yaml", "buf.gen.docs.yaml"}

// siteMade are the folders of docs-site that an earlier build left there. A build begins without them.
var siteMade = []string{"node_modules", "dist", ".astro", "public/openapi", "public/scalar", "public/proto"}

// TestSiteBuildsWithItsPages builds the site once, as the workflow does, and reads what came out: every page of the menu
// and no other, no link that leads nowhere, and no example on a page about signing in that the contract would refuse.
func TestSiteBuildsWithItsPages(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("installs the site's packages and builds it")
	}
	root := repoRoot(t)
	address, err := siteAddress(mustReadPage(t, siteConfig).text)
	require.NoError(t, err)
	methods, err := loadIdentityMethods()
	require.NoError(t, err)

	site := siteBuild(t, root)
	built := filepath.Join(site, "dist")
	pages, err := siteReadPages(built, filepath.Join(site, "public"))
	require.NoError(t, err)

	menu := menuEntries(mustReadPage(t, menuFile).text)
	require.NotEmpty(t, menu)
	for _, fault := range slices.Concat(siteMenuFaults(menu, pages), siteBrokenLinks(address, built, pages)) {
		t.Error(fault)
	}
	examples := 0
	for _, page := range pages {
		if !strings.HasPrefix(page.Path, siteSignInPages) {
			continue
		}
		examples += len(page.Examples)
		for _, fault := range siteExampleFaults(page, methods) {
			t.Error(fault)
		}
	}
	assert.NotZero(t, examples, "no JSON was found on the pages about signing in, so none was read")
}

// siteBuild builds the site by the steps of the workflow that publishes it, and returns the folder of its sources with
// the result in dist. It works on a copy, as other tests read the sources at the same time.
func siteBuild(t *testing.T, root string) string {
	t.Helper()
	steps := siteSteps(mustReadPage(t, siteWorkflow).text)
	require.NotEmpty(t, steps, "%s runs nothing", siteWorkflow)
	tools := []string{"node"}
	for _, step := range steps {
		tools = append(tools, step.Command[0])
	}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("CI cannot build the site: %v", err)
			}
			t.Skipf("the site cannot be built here: %v", err)
		}
	}
	work := t.TempDir()
	for _, source := range siteSources {
		require.NoError(t, siteCopy(filepath.Join(root, source), filepath.Join(work, source)))
	}
	pnpm, version := sitePnpm(t, filepath.Join(work, "docs-site"))
	for _, step := range steps {
		command := step.Command
		if command[0] == "pnpm" {
			command = slices.Concat(pnpm, command[1:])
		}
		// The command is a step of this repository's own workflow.
		run := exec.CommandContext(t.Context(), command[0], command[1:]...) //nolint:gosec // G204
		run.Dir = filepath.Join(work, step.Dir)
		run.Env = append(os.Environ(), "CI=true", "ASTRO_TELEMETRY_DISABLED=1", "COREPACK_ENABLE_DOWNLOAD_PROMPT=0")
		if out, err := run.CombinedOutput(); err != nil {
			t.Fatalf("%s (%s): %v\n%s", strings.Join(step.Command, " "), version, err, out)
		}
	}
	return filepath.Join(work, "docs-site")
}

// sitePnpm is how pnpm is started to build the site, and which pnpm that is. Where corepack is there, it is the one
// docs-site/package.json names in packageManager, or the workflow's PNPM_VERSION where it names none. Without
// corepack it is the pnpm of this machine.
func sitePnpm(t *testing.T, site string) (command []string, version string) {
	t.Helper()
	if _, err := exec.LookPath("corepack"); err != nil {
		said, err := exec.CommandContext(t.Context(), "pnpm", "--version").Output()
		require.NoError(t, err, "asking pnpm which it is")
		return []string{"pnpm"}, "pnpm " + strings.TrimSpace(string(said)) + " of this machine"
	}
	var manifest struct {
		PackageManager string `json:"packageManager"`
	}
	text, err := os.ReadFile(filepath.Join(site, "package.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(text, &manifest))
	named := manifest.PackageManager
	if named == "" {
		m := sitePnpmRe.FindStringSubmatch(mustReadPage(t, siteWorkflow).text)
		require.NotNil(t, m, "neither docs-site/package.json nor %s names a pnpm", siteWorkflow)
		named = "pnpm@" + m[1]
	}
	return []string{"corepack", named}, named + " by corepack"
}

var sitePnpmRe = regexp.MustCompile(`(?m)^\s+PNPM_VERSION: '?([0-9][0-9.]*)'?\s*$`)

// siteStep is one command of the workflow, and the folder it runs in.
type siteStep struct {
	Dir     string
	Command []string
}

var siteStepRe = regexp.MustCompile(`(?m)^\s+(?:working-directory: (\S+)\n\s+)?run: (\S.*)$`)

func siteSteps(workflow string) []siteStep {
	var steps []siteStep
	for _, m := range siteStepRe.FindAllStringSubmatch(workflow, -1) {
		steps = append(steps, siteStep{Dir: m[1], Command: strings.Fields(m[2])})
	}
	return steps
}

func TestSiteStepsAreTheWorkflows(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []siteStep{
		{Command: []string{"buf", "generate", "--template", "x.yaml"}},
		{Dir: "docs-site", Command: []string{"pnpm", "build"}},
	}, siteSteps(`    steps:
      - name: Checkout
        uses: actions/checkout@v7
      - name: Generate
        run: buf generate --template x.yaml

      - name: Build
        working-directory: docs-site
        run: pnpm build
`))
	assert.Equal(t, []siteStep{
		{Command: []string{"buf", "generate", "--template", "buf.gen.docs.yaml"}},
		{Dir: "docs-site", Command: []string{"pnpm", "install", "--frozen-lockfile"}},
		{Dir: "docs-site", Command: []string{"pnpm", "build"}},
	}, siteSteps(mustReadPage(t, siteWorkflow).text), "the workflow builds the site in other steps: see that siteSources has all they read")
}

// siteCopy copies a file, or a folder without what an earlier build left in it.
func siteCopy(from, to string) error {
	return filepath.WalkDir(from, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		inside, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if slices.Contains(siteMade, filepath.ToSlash(inside)) {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(to, inside), 0o750)
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, inside), text, 0o600) //nolint:gosec // G703: the pages are the repository's own.
	})
}

func TestSiteCopyLeavesWhatWasMade(t *testing.T) {
	t.Parallel()
	from, to := t.TempDir(), t.TempDir()
	siteWrite(t, from, map[string]string{
		"package.json": "{}", "src/pages/index.astro": "<p>Home</p>", "public/picture.svg": "<svg/>",
		"dist/index.html": "old", "node_modules/astro/index.js": "old", "public/proto/index.html": "old",
	})
	require.NoError(t, siteCopy(from, filepath.Join(to, "site")))
	require.NoError(t, siteCopy(filepath.Join(from, "package.json"), filepath.Join(to, "one.json")))

	var files []string
	require.NoError(t, fs.WalkDir(os.DirFS(to), ".", func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			files = append(files, path)
		}
		return err
	}))
	assert.ElementsMatch(t, []string{"one.json", "site/package.json", "site/src/pages/index.astro", "site/public/picture.svg"}, files)
	text, err := os.ReadFile(filepath.Join(to, "site/src/pages/index.astro"))
	require.NoError(t, err)
	assert.Equal(t, "<p>Home</p>", string(text))
	assert.ErrorIs(t, siteCopy(filepath.Join(from, "gone"), to), fs.ErrNotExist)
}

// siteWrite makes files, with the folders they are in.
func siteWrite(t *testing.T, folder string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		file := filepath.Join(folder, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o750))
		require.NoError(t, os.WriteFile(file, []byte(text), 0o600))
	}
}

var (
	siteOriginRe = regexp.MustCompile(`(?m)^\s*site:\s*"([^"]+)"`)
	siteBaseRe   = regexp.MustCompile(`(?m)^\s*base:\s*"([^"]+)"`)
)

// siteAddress is where the site's first page is, as its configuration says.
func siteAddress(config string) (*url.URL, error) {
	origin, base := siteOriginRe.FindStringSubmatch(config), siteBaseRe.FindStringSubmatch(config)
	if origin == nil || base == nil {
		return nil, errors.New("the site's configuration names no site or no base")
	}
	return url.Parse(strings.TrimSuffix(origin[1], "/") + "/" + strings.Trim(base[1], "/") + "/")
}

// sitePage is one page the build made. Path is what a link to it says below the site's first page, without a slash at
// either end, so the first page itself has none.
type sitePage struct {
	Path     string
	Text     string
	IDs      map[string]bool
	Links    []string
	Examples []siteExample
}

// siteExample is one block of JSON on a page, with the title above it where it has one.
type siteExample struct{ Title, Text string }

// siteReadPages reads the pages the build made. A file of the folder public is served as it is, and is no page.
func siteReadPages(built, public string) ([]sitePage, error) {
	var pages []sitePage
	err := filepath.WalkDir(built, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".html" {
			return err
		}
		file, err := filepath.Rel(built, path)
		if err != nil {
			return err
		}
		if siteHas(public, file) {
			return nil
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		at := strings.TrimSuffix(strings.TrimSuffix(filepath.ToSlash(file), ".html"), "index")
		page, err := siteRead(strings.Trim(at, "/"), bytes.NewReader(text))
		pages = append(pages, page)
		return err
	})
	return pages, err
}

// siteHas says whether a folder has the file, or a page in a folder of that name.
func siteHas(folder, name string) bool {
	at := filepath.Join(folder, filepath.FromSlash(name))
	info, err := os.Stat(at) //nolint:gosec // G703: the pages are the repository's own.
	if err == nil && info.IsDir() {
		_, err = os.Stat(filepath.Join(at, "index.html")) //nolint:gosec // G703: the pages are the repository's own.
	}
	return err == nil
}

// siteRead reads one page. A heading without an id gets one in the browser, so it is a place a link can lead to.
func siteRead(path string, markup io.Reader) (sitePage, error) {
	doc, err := html.Parse(markup)
	if err != nil {
		return sitePage{}, fmt.Errorf("read the page %s: %w", path, err)
	}
	page := sitePage{Path: path, Text: siteText(doc, " "), IDs: map[string]bool{}}
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		if id := siteAttribute(node, "id"); id != "" {
			page.IDs[id] = true
		}
		for _, link := range []string{siteAttribute(node, "href"), siteAttribute(node, "src")} {
			if link != "" {
				page.Links = append(page.Links, link)
			}
		}
		switch node.Data {
		case "h2", "h3":
			page.IDs[headingID(siteText(node, ""))] = true
		case "figure":
			if example, ok := siteJSON(node); ok {
				page.Examples = append(page.Examples, example)
			}
		}
	}
	return page, nil
}

func siteAttribute(node *html.Node, name string) string {
	for _, attribute := range node.Attr {
		if attribute.Key == name {
			return attribute.Val
		}
	}
	return ""
}

// siteText is every piece of text below a node, with something between two of them.
func siteText(node *html.Node, between string) string {
	var pieces []string
	for inside := range node.Descendants() {
		if inside.Type == html.TextNode {
			pieces = append(pieces, inside.Data)
		}
	}
	return strings.Join(pieces, between)
}

// siteJSON is the example in a figure, if it is JSON.
func siteJSON(figure *html.Node) (siteExample, bool) {
	var example siteExample
	found := false
	for node := range figure.Descendants() {
		switch {
		case node.Data == "pre" && siteAttribute(node, "data-language") == "json":
			example.Text, found = siteText(node, ""), true
		case node.Data == "span" && slices.Contains(strings.Fields(siteAttribute(node, "class")), "title"):
			example.Title = siteText(node, "")
		}
	}
	return example, found
}

// siteMenuFaults compares the pages the build made with the menu.
func siteMenuFaults(menu []menuEntry, pages []sitePage) []string {
	made := map[string]bool{}
	for _, page := range pages {
		made[page.Path] = true
	}
	delete(made, siteNotFound)
	var faults []string
	for _, entry := range menu {
		if !made[entry.Page] {
			faults = append(faults, "the menu has /"+entry.Page+", and the build made no such page")
		}
	}
	for _, path := range slices.Sorted(maps.Keys(made)) {
		if !slices.ContainsFunc(menu, func(entry menuEntry) bool { return entry.Page == path }) {
			faults = append(faults, "the build made /"+path+", which is not in the menu")
		}
	}
	return faults
}

// siteBrokenLinks follows every link to a page, a place in a page or a file of the site.
func siteBrokenLinks(site *url.URL, built string, pages []sitePage) []string {
	places := map[string]map[string]bool{}
	for _, page := range pages {
		places[page.Path] = page.IDs
	}
	var faults []string
	for _, page := range pages {
		here := site.JoinPath(page.Path, "/")
		for _, link := range page.Links {
			to, err := here.Parse(link)
			if err != nil {
				faults = append(faults, "/"+page.Path+" links to "+link+", which is no address")
				continue
			}
			path, inside := strings.CutPrefix(strings.TrimSuffix(to.Path, "/")+"/", site.Path)
			path = strings.TrimSuffix(path, "/")
			ids, isPage := places[path]
			switch {
			case to.Host != site.Host:
			case !inside:
				// Other sites have the same host, but their whole address is written out.
				if strings.HasPrefix(link, "/") {
					faults = append(faults, "/"+page.Path+" links to "+link+", which is outside "+site.Path)
				}
			case !isPage && !siteHas(built, path):
				faults = append(faults, "/"+page.Path+" links to "+link+", which the site does not have")
			case isPage && to.Fragment != "" && !ids[to.Fragment]:
				faults = append(faults, "/"+page.Path+" links to "+link+", which is no heading there")
			}
		}
	}
	return faults
}

// siteExampleFaults reads every block of JSON on a page as a request or a response of a call the page names. A title
// that says neither is of something else, such as a project's settings: that only has to be JSON.
func siteExampleFaults(page sitePage, methods map[string]protoreflect.MethodDescriptor) []string {
	var messages []protoreflect.MessageDescriptor
	for name, method := range methods {
		if namesWord(page.Text, name) {
			messages = append(messages, method.Input(), method.Output())
		}
	}
	var faults []string
	for _, example := range page.Examples {
		text := []byte(cleanEllipsisJSON(example.Text))
		title := strings.ToLower(example.Title)
		switch {
		case !json.Valid(text):
			faults = append(faults, "/"+page.Path+" has an example that is not JSON: "+example.Text)
		case title != "" && !strings.Contains(title, "request") && !strings.Contains(title, "response"):
		case !slices.ContainsFunc(messages, func(message protoreflect.MessageDescriptor) bool {
			return protojson.Unmarshal(text, dynamicpb.NewMessage(message)) == nil
		}):
			faults = append(faults, "/"+page.Path+" has an example that no call it names takes or answers: "+example.Text)
		}
	}
	return faults
}

func TestSiteFaultsAreFound(t *testing.T) {
	t.Parallel()
	address, err := siteAddress("export default defineConfig({\n  site: \"https://docs.example.com\",\n  base: \"/identity\",\n});")
	require.NoError(t, err)
	assert.Equal(t, "https://docs.example.com/identity/", address.String())
	_, err = siteAddress(`{ site: "https://docs.example.com" }`)
	require.Error(t, err)

	folder := t.TempDir()
	built, public := filepath.Join(folder, "dist"), filepath.Join(folder, "public")
	siteWrite(t, public, map[string]string{"proto/index.html": "<p>Made by a tool</p>"})
	siteWrite(t, built, map[string]string{
		"proto/index.html": "<p>Made by a tool</p>",
		"openapi/api.yaml": "openapi: 3",
		"404.html":         `<a href="/identity/">Home</a>`,
		"index.html":       `<a href="docs/auth/one/">One</a>`,
		"docs/auth/one/index.html": `<h2>One, <em>two</em> &amp; more</h2><h3 id="kept">Kept</h3>
<a href="#one-two-and-more">x</a><a href="#lost">x</a><a href="/identity/docs/auth/two#there">x</a><a href="/identity/docs/auth/two/#gone">x</a>
<a href="/identity/docs/auth/three">x</a><a href="/docs/auth/two">x</a><a href="/identity/openapi/api.yaml">x</a><a href="/identity/proto/">x</a>
<a href="https://docs.example.com/other/">x</a><a href="https://example.com/identity/gone">x</a><a href="mailto:alice@acme.example">x</a>
<img src="/identity/picture.svg">`,
		"docs/auth/two/index.html": `<div id="there"></div><p>Call <code>FindWays</code>.</p>
<figure><pre data-language="json"><code><div><span>{ "address"</span><span>: "alice@acme.example" }</span></div></code></pre></figure>
<figure><pre data-language="json"><code>{ "adress": "alice@acme.example" }</code></pre></figure>
<figure><figcaption><span class="title">settings of a project</span></figcaption><pre data-language="json"><code>{ "ways": {} }</code></pre></figure>
<figure><figcaption><span class="title">The request</span></figcaption><pre data-language="json"><code>{ "ways": {} }</code></pre></figure>
<figure><figcaption><span class="title">claims</span></figcaption><pre data-language="json"><code>{ iss }</code></pre></figure>
<figure><pre data-language="bash"><code>echo { iss }</code></pre></figure>`,
	})
	pages, err := siteReadPages(built, public)
	require.NoError(t, err)
	byPath := map[string]sitePage{}
	for _, page := range pages {
		byPath[page.Path] = page
	}
	require.ElementsMatch(t, []string{"", "404", "docs/auth/one", "docs/auth/two"}, slices.Collect(maps.Keys(byPath)))

	assert.Empty(t, siteMenuFaults([]menuEntry{{Page: ""}, {Page: "docs/auth/one"}, {Page: "docs/auth/two"}}, pages))
	assert.ElementsMatch(t, []string{
		"the menu has /docs/auth/three, and the build made no such page",
		"the build made /docs/auth/two, which is not in the menu",
	}, siteMenuFaults([]menuEntry{{Page: ""}, {Page: "docs/auth/one"}, {Page: "docs/auth/three"}}, pages))

	assert.ElementsMatch(t, []string{
		"/docs/auth/one links to #lost, which is no heading there",
		"/docs/auth/one links to /identity/docs/auth/two/#gone, which is no heading there",
		"/docs/auth/one links to /identity/docs/auth/three, which the site does not have",
		"/docs/auth/one links to /docs/auth/two, which is outside /identity/",
		"/docs/auth/one links to /identity/picture.svg, which the site does not have",
	}, siteBrokenLinks(address, built, pages))

	methods, err := loadIdentityMethods()
	require.NoError(t, err)
	assert.Equal(t, []string{
		`/docs/auth/two has an example that no call it names takes or answers: { "adress": "alice@acme.example" }`,
		`/docs/auth/two has an example that no call it names takes or answers: { "ways": {} }`,
		`/docs/auth/two has an example that is not JSON: { iss }`,
	}, siteExampleFaults(byPath["docs/auth/two"], methods))
}

// accountAsks are what the calls ask that a person makes about their own account, or anybody makes who is not signed in.
var accountAsks = []identity.Ask{
	identity.AskNothing, identity.AskSession, identity.AskOwnSpace, identity.AskOwnSpaceRecent, identity.AskItsOwner,
}

// accountCallRe is a call about somebody's account that a tenant or a project makes.
var accountCallRe = regexp.MustCompile(`Account|Identifier|AttachedLogin|Password|Passkey|Child|Guardian|Parental|NonHumanIdentit`)

// accountOthers are calls a person makes, or anybody, that are about a project or its tenants and not about an account.
var accountOthers = []string{"CreateProject", "GetProjectEmailDelivery", "ListJoinableTenants"}

// TestAccountPagesNameEveryCall keeps a call about somebody's account from being served and explained nowhere, and an
// older one from being shown as the way to do it.
func TestAccountPagesNameEveryCall(t *testing.T) {
	t.Parallel()
	calls, older := accountCalls(identity.Asks)
	require.NotEmpty(t, calls)
	for _, call := range accountOthers {
		assert.Contains(t, identity.Asks, call, "accountOthers names a call that is not served")
	}
	pages := slices.DeleteFunc(sitePages(collectDocs(t, repoRoot(t))), func(page docFile) bool {
		return strings.HasPrefix(pageOf(page), "docs/api-reference/") // These list every call, and explain none.
	})
	for _, call := range accountUnnamed(calls, pages) {
		t.Errorf("no page of the site names %s", call)
	}

	signingIn := mustReadPage(t, signingInPage)
	assert.ElementsMatch(t, older, slices.Collect(maps.Keys(olderRows(signingIn))), "the table of older calls")
	assert.Empty(t, signingNames(withoutOlder(signingIn), older), "older calls outside their table")
	for _, page := range pages {
		if saysWhatIsOlder(page.relPath) {
			continue
		}
		for _, fault := range olderNameFaults(page, older) {
			t.Errorf("%s: %s", page.relPath, fault)
		}
	}

	t.Run("which calls are about an account", func(t *testing.T) {
		t.Parallel()
		calls, older := accountCalls(map[string]identity.Rule{
			"FindWays":              {Ask: identity.AskNothing},
			"AddIdentifier":         {Ask: identity.AskOwnSpaceRecent},
			"PasswordLogin":         {Ask: identity.AskNothing, Goes: "r5", As: "FinishProof"},
			"ResetUserPassword":     {Ask: identity.AskTenant},
			"SetTenantRule":         {Ask: identity.AskTenant},
			"AdminSetProjectConfig": {Ask: identity.AskOperator},
			"CreateProject":         {Ask: identity.AskOwnSpace},
		})
		assert.Equal(t, []string{"AddIdentifier", "FindWays", "ResetUserPassword"}, calls)
		assert.Equal(t, []string{"PasswordLogin"}, older)
		assert.Equal(t, []string{"AddIdentifier"}, accountUnnamed(calls, []docFile{
			{text: "<code>FindWays</code>, and AddIdentifierRequest is another word."}, {text: "<code>ResetUserPassword</code>"},
		}))
	})
}

// accountCalls are the calls about an account: those to use, and the older ones that another took the place of.
func accountCalls(asks map[string]identity.Rule) (calls, older []string) {
	for _, call := range slices.Sorted(maps.Keys(asks)) {
		rule := asks[call]
		switch {
		case rule.Goes != "":
			older = append(older, call)
		case slices.Contains(accountOthers, call):
		case slices.Contains(accountAsks, rule.Ask) || accountCallRe.MatchString(call):
			calls = append(calls, call)
		}
	}
	return calls, older
}

// accountUnnamed are the calls that none of the pages names.
func accountUnnamed(calls []string, pages []docFile) []string {
	return slices.DeleteFunc(slices.Clone(calls), func(call string) bool {
		return slices.ContainsFunc(pages, func(page docFile) bool { return namesWord(page.text, call) })
	})
}
