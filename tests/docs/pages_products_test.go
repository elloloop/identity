package docs_test

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
)

// The pages for whoever sets up a product on this server. Each test says what one page has to say, and fails while the page does not.

const (
	settingsPage = "docs-site/src/pages/docs/operations/configuration-api.astro"
	messagesPage = "docs-site/src/pages/docs/operations/messages.astro"
	looksPage    = "docs-site/src/pages/docs/operations/looks.astro"
	consolePage  = "docs-site/src/pages/docs/operations/project-console.astro"
	staffPage    = "docs-site/src/pages/docs/operations/platform-admins.astro"
)

// TestPageConfigurationAPI keeps the page on a project's settings to the list the server itself gives.
func TestPageConfigurationAPI(t *testing.T) {
	t.Parallel()
	holds(t, settingsPage, says{
		Calls: []string{
			"DescribeProjectSettings", "GetProjectSettings", "UpdateProjectSettings", "AdminDescribeProjectSettings",
		},
		Sections: []string{"Reading what can be set", "Changing a setting", "Who may change what", "Three products"},
	})

	page := mustReadPage(t, settingsPage)
	catalog, err := service.DescribeProjectSettings()
	require.NoError(t, err)

	t.Run("every setting it names is in the server's list", func(t *testing.T) {
		t.Parallel()
		list := make([]string, 0, len(catalog.Settings))
		for _, setting := range catalog.Settings {
			list = append(list, setting.Path)
		}
		named := productSettingNames(page.text)
		require.NotEmpty(t, named)
		for _, name := range named {
			assert.Contains(t, list, name)
		}
	})

	t.Run("every section it names is in the server's list", func(t *testing.T) {
		t.Parallel()
		list := make([]string, 0, len(catalog.Sections))
		for _, section := range catalog.Sections {
			list = append(list, section.Name)
		}
		var named []string
		for _, row := range companyRows(pageSection(page, "Reading what can be set")) {
			if len(row) == productGroupCells {
				named = append(named, companyNames(row[1])...)
			}
		}
		for _, row := range companyRows(pageSection(page, "Who may change what")) {
			named = append(named, companyNames(row[1])...)
		}
		require.NotEmpty(t, named)
		for _, name := range named {
			if !strings.Contains(name, ".") {
				assert.Contains(t, list, name)
			}
		}
	})

	t.Run("the server takes each example", func(t *testing.T) {
		t.Parallel()
		examples := productTitled(pageSection(page, "Three products"))
		require.Len(t, examples, 3)
		for title, example := range examples {
			sections, err := settings.Parse(example)
			require.NoError(t, err, title)
			require.NoError(t, settings.CheckWays(sections.Ways), title)
			var set struct {
				Access struct {
					Mode string `json:"mode"`
				} `json:"access"`
			}
			require.NoError(t, json.Unmarshal([]byte(example), &set), title)
			at := slices.IndexFunc(catalog.Settings, func(s service.ProjectSetting) bool { return s.Path == "access.mode" })
			require.GreaterOrEqual(t, at, 0)
			assert.Contains(t, catalog.Settings[at].AllowedValues, set.Access.Mode, title)
		}
	})
}

// productGroupCells is how many cells a row has in the table of the groups of settings: the group, its sections, more.
const productGroupCells = 3

var productSettingRe = regexp.MustCompile(`<code>\s*([a-z][a-z0-9_]*(?:\.[a-z0-9_*]+)+)\s*</code>`)

// productSettingNames are the settings a page names by their path, each once.
func productSettingNames(markup string) []string {
	var names []string
	for _, name := range productSettingRe.FindAllStringSubmatch(markup, -1) {
		if !slices.Contains(names, name[1]) {
			names = append(names, name[1])
		}
	}
	return names
}

// productTitled are the examples of a piece of a page that have a title, by it.
func productTitled(markup string) map[string]string {
	examples := map[string]string{}
	for _, m := range astroCodeBlockRe.FindAllStringSubmatch(markup, -1) {
		title := matchAttr(codeTitleAttrRe, m[1])
		if title == "" {
			title = matchAttr(codeTitleAttrRe, m[3])
		}
		if title != "" {
			examples[title] = unescapeAstro(m[2])
		}
	}
	return examples
}

// TestPageMessages keeps the page on what people are sent complete.
func TestPageMessages(t *testing.T) {
	t.Parallel()
	holds(t, messagesPage, says{
		Calls: []string{
			"ListMessageKinds", "SetMessageWords", "GetMessagePreview", "SendTestMessage", "CheckSender",
			"ReportDelivery", "ReportInvitation", "UpdateProfile",
		},
		Sections: []string{
			"Every message", "Changing the words", "Languages", "The address mail comes from", "Bounces and reports",
		},
	})

	t.Run("the number of kinds is not on the page", func(t *testing.T) {
		t.Parallel()
		page := mustReadPage(t, messagesPage)
		assert.False(t, namesWord(plainText(page.text), strconv.Itoa(len(identity.Kinds))),
			"the page says how many kinds of message there are, which the next one makes wrong")
	})
}

// TestPageLooks keeps the page on names and marks complete, so that a product shows only its own.
func TestPageLooks(t *testing.T) {
	t.Parallel()
	holds(t, looksPage, says{
		Calls:    []string{"GetLook", "ListSurfaces", "SetTenantLook", "UpdateProjectSettings"},
		Sections: []string{"What a page shows", "Every place with a name", "The look of a tenant"},
		Words:    []string{"host", "missing"},
	})

	rows := companyRowNames(pageSection(mustReadPage(t, looksPage), "Every place with a name"))
	t.Run("every state", func(t *testing.T) {
		t.Parallel()
		for _, state := range productSurfaceStates {
			assert.Contains(t, rows, state)
		}
	})
	t.Run("every place", func(t *testing.T) {
		t.Parallel()
		for _, place := range identity.SurfaceIDs {
			assert.Contains(t, rows, place)
		}
	})
}

// productSurfaceStates are the states a place with a name may be in, as the contract says them of Surface.state.
var productSurfaceStates = []string{"ok", "host", "missing"}

// TestPageProjectConsole keeps the page on a project's own console to who may do what in it.
func TestPageProjectConsole(t *testing.T) {
	t.Parallel()
	holds(t, consolePage, says{
		Calls: []string{
			"ListMyProjects", "DescribeProjectSettings", "UpdateProjectSettings", "ListMessageKinds", "ListSurfaces",
			"CreateProjectOIDCClient",
		},
		Sections: []string{"Who may call it", "What it can do"},
	})

	t.Run("each call asks for a role in the project", func(t *testing.T) {
		t.Parallel()
		reads, changes := productConsoleCalls(pageSection(mustReadPage(t, consolePage), "What it can do"))
		require.NotEmpty(t, reads)
		require.NotEmpty(t, changes)
		for _, call := range slices.Concat(reads, changes) {
			rule, known := identity.Asks[call]
			require.True(t, known, "%s is no call", call)
			assert.Equal(t, identity.AskProject, rule.Ask, call)
			assert.Equal(t, identity.RoleAdmin, rule.ProjectRole, call)
			assert.Equal(t, slices.Contains(changes, call), rule.Recent, "whether %s asks for a recent proof", call)
		}
	})
}

// productConsoleCalls are the calls the table of the console names: those that read, and those that change something
// and so ask for a recent proof.
func productConsoleCalls(section string) (reads, changes []string) {
	for _, row := range companyRows(section) {
		if len(row) < 3 {
			continue
		}
		for _, call := range callInCodeRe.FindAllStringSubmatch(row[1], -1) {
			reads = append(reads, call[1])
		}
		for _, call := range callInCodeRe.FindAllStringSubmatch(row[2], -1) {
			changes = append(changes, call[1])
		}
	}
	return reads, changes
}

// TestPagePlatformAdmins keeps the page on the staff to people who sign in, with a secret that only starts it.
func TestPagePlatformAdmins(t *testing.T) {
	t.Parallel()
	holds(t, staffPage, says{
		Calls: []string{
			"CreateFirstPlatformAdmin", "AdminGrantPlatformAdmin", "AdminRevokePlatformAdmin", "AdminListPlatformAdmins",
			"AdminCreateProjectCredential", "AdminRecoverTenantOwnership",
		},
		Sections: []string{"The first one", "Granting and revoking", "What a program may do", "What is told"},
	})

	t.Run("the admin secret goes with one call", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"CreateFirstPlatformAdmin"}, productSecretCalls(mustReadPage(t, staffPage)))
	})
}

// productAdminSecret is the header that carries the server's admin secret.
const productAdminSecret = "X-Admin-Secret"

// productSecretCalls are the calls that a page's examples send the admin secret with, each once.
func productSecretCalls(page docFile) []string {
	var calls []string
	for _, example := range extractCodeBlocks(page.text, true) {
		for _, command := range splitCurlCommands(example) {
			call := protoMethodURLRe.FindStringSubmatch(command)
			if call != nil && strings.Contains(command, productAdminSecret) && !slices.Contains(calls, call[1]) {
				calls = append(calls, call[1])
			}
		}
	}
	return calls
}

func TestProductPieces(t *testing.T) {
	t.Parallel()
	page := docFile{relPath: "x.astro", text: `
<p>Set <code>ways.allowed</code> and <code>ways.allowed</code>, <code>rate_limits.*.per_minute</code>, not <code>ways</code> or user.merged.</p>
<table>
<tr><th>About</th><th>Reading</th><th>Changing</th></tr>
<tr><td>Settings</td><td><code>GetProjectSettings</code></td><td><code>UpdateProjectSettings</code>, <code>SetProjectSecret</code></td></tr>
<tr><td>Short</td><td><code>GetLook</code></td></tr>
</table>
<Code lang="json" title="one.json" code={` + "`{ \\`a\\`: 1 }`" + `} />
<Code lang="json" code={` + "`{}`" + `} />
<Code code={` + "`" + `curl https://auth.example.com/identity.v1.IdentityService/AdminListProjects -H "X-Admin-Secret: $SECRET"
curl https://auth.example.com/identity.v1.IdentityService/GetLook
curl https://auth.example.com/healthz -H "X-Admin-Secret: $SECRET"` + "`" + `} lang="bash" title="two.sh" />`}

	assert.Equal(t, []string{"ways.allowed", "rate_limits.*.per_minute"}, productSettingNames(page.text))
	examples := productTitled(page.text)
	assert.Equal(t, "{ `a`: 1 }", examples["one.json"])
	assert.Len(t, examples, 2)
	reads, changes := productConsoleCalls(page.text)
	assert.Equal(t, []string{"GetProjectSettings"}, reads)
	assert.Equal(t, []string{"UpdateProjectSettings", "SetProjectSecret"}, changes)
	assert.Equal(t, []string{"AdminListProjects"}, productSecretCalls(page))
}
