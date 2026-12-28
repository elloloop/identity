package docs_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

const (
	programsPage      = "docs-site/src/pages/docs/auth/programs.astro"
	programsMakerPage = "docs-site/src/pages/docs/auth/writing-a-program.astro"
)

// TestPagePrograms keeps the page about programs to what a project, a company and a person can say of them, and to what
// each of them reads afterwards.
//
//plan:serves uc.agents uc.project uc.rule uc.told
//plan:does 1. Sections: What a program is; Turning programs on; How a program is known; What a tenant decides; What the project's staff decide; What a person sees; Tokens made by hand; What ends a program; What people are told; Logs and numbers.
//plan:does 2. Calls: the ten about services, the four of a tenant's admins, the three of the project's, and the seven of a person. A table names each with who may call it, and is compared with identity.Asks.
//plan:does 3. A table with the heading Setting has every ways.programs row, with its bounds and what it starts as; the fields of a tenant's rule are linked and not repeated.
//plan:does 4. The four mails, the four events, the audit lines and the reasons a program ends for are compared with the lists in internal/identity, and the numbers with NewMeters.
//plan:test TestPagePrograms: a call, a setting, a mail, an event, a line of the audit list, a reason or a number that is missing, and one there is none of
func TestPagePrograms(t *testing.T) {
	t.Parallel()
	page := mustReadPage(t, programsPage)

	t.Run("sections", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{
			"What a program is", "Turning programs on", "How a program is known", "What a tenant decides",
			"What the project's staff decide", "What a person sees", "Tokens made by hand", "What ends a program",
			"What people are told", "Logs and numbers",
		}, programSections(page))
	})

	t.Run("calls, and who may make each", func(t *testing.T) {
		t.Parallel()
		var services []string
		for call := range identity.Asks {
			if strings.Contains(call, "ResourceServer") {
				services = append(services, call)
			}
		}
		require.Len(t, services, 10)
		calls := slices.Concat(services, []string{
			"ListTenantPrograms", "ListTenantProgramGrants", "SetTenantProgram", "EndTenantPrograms",
			"ListProjectPrograms", "SetProjectProgram", "EndProjectPrograms",
			"GetAskingProgram", "AnswerProgram", "AskTenantForProgram", "ListMyPrograms", "EndMyPrograms",
			"ListProgramServices", "CreateProgramToken",
		})
		assert.ElementsMatch(t, calls, programNames(page, "Call"))
		who := map[identity.Ask]string{
			identity.AskSession: "person", identity.AskTenant: "admin", identity.AskProject: "project",
			identity.AskOperator: "staff",
		}
		for _, row := range companyRows(page.text) {
			for _, call := range companyNames(row[0]) {
				if rule, known := identity.Asks[call]; known {
					require.NotEmpty(t, who[rule.Ask], call)
					assert.Contains(t, plainText(row[1]), who[rule.Ask], call)
				}
			}
		}
	})

	t.Run("settings, with their bounds and starts", func(t *testing.T) {
		t.Parallel()
		rows := map[string][]string{}
		for _, cells := range companyRows(page.text) {
			for _, name := range companyNames(cells[0]) {
				rows[name] = cells
			}
		}
		var paths []string
		for _, row := range settings.Rows() {
			if !strings.HasPrefix(row.Path, "ways.programs.") {
				continue
			}
			paths = append(paths, row.Path)
			start, err := settings.Default(row.Path)
			require.NoError(t, err)
			assert.Empty(t, companyRowFaults(row, start, rows[row.Path], false), row.Path)
		}
		assert.ElementsMatch(t, paths, programNames(page, "Setting"))
		assert.Contains(t, page.text, "/identity/docs/tenants/rule", "the fields of a tenant's rule are linked")
	})

	t.Run("mails, events, audit lines, reasons and numbers", func(t *testing.T) {
		t.Parallel()
		var mails []string
		for kind := range identity.Kinds {
			if strings.HasPrefix(kind, "program_") {
				mails = append(mails, kind)
			}
		}
		assert.ElementsMatch(t, mails, programNames(page, "Mail"))
		assert.ElementsMatch(t, programPrefixed(identity.EventTypes, "program."), programNames(page, "Event"))
		assert.ElementsMatch(t, programPrefixed(identity.AuditEventTypes, "program_"), programNames(page, "Audit line"))
		assert.ElementsMatch(t, identity.ProgramEndReasons, programNames(page, "Reason"))
		assert.ElementsMatch(t, programNumbers(t), programNames(page, "Number"))
	})
}

// TestPageWritingAProgram keeps the page for whoever writes a program or a service to what the addresses answer.
//
//plan:serves uc.agents
//plan:does 1. Sections: The way in one picture; Finding where to ask; Saying who you are; Asking; Trading the answer; Renewing; With no browser; Leaving; Writing a service; What goes wrong.
//plan:does 2. The document of the metadata in the example is internal/grant/testdata/metadata.json, which TestMetadata holds the code to, and the document of a program in the example is read by document.Read.
//plan:does 3. The table of errors has every word WireCode gives, with what the program does then. The answers of a service have the header with resource_metadata, and insufficient_scope with every scope.
//plan:does 4. A service is told to remember an answer for ten seconds at most, to ask with client_address where a company names networks, and never to read a token by itself for more than that.
//plan:test TestPageWritingAProgram: an example that the code would refuse; an error that is missing; an address there is none of
func TestPageWritingAProgram(t *testing.T) {
	t.Parallel()
	page := mustReadPage(t, programsMakerPage)
	blocks := extractCodeBlocks(page.text, true)
	// block is the one example that has the text.
	block := func(t *testing.T, has string) string {
		t.Helper()
		var found []string
		for _, b := range blocks {
			if strings.Contains(b, has) {
				found = append(found, b)
			}
		}
		require.Len(t, found, 1, has)
		return found[0]
	}

	t.Run("sections", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{
			"The way in one picture", "Finding where to ask", "Saying who you are", "Asking", "Trading the answer",
			"Renewing", "With no browser", "Leaving", "Writing a service", "What goes wrong",
		}, programSections(page))
	})

	t.Run("the examples are taken by the code", func(t *testing.T) {
		t.Parallel()
		shown, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "grant", "testdata", "metadata.json"))
		require.NoError(t, err)
		assert.JSONEq(t, string(shown), block(t, `"authorization_endpoint"`))

		address, err := document.ReadAddress("https://editor.example.com/oauth/client.json")
		require.NoError(t, err)
		_, err = document.Read([]byte(block(t, `"redirect_uris"`)), address)
		require.NoError(t, err)
	})

	t.Run("every error", func(t *testing.T) {
		t.Parallel()
		var words []string
		for _, entry := range refusal.Catalog() {
			if word := grant.WireCode(entry.Reason); word != "" && !slices.Contains(words, word) {
				words = append(words, word)
			}
		}
		assert.ElementsMatch(t, words, programNames(page, "Error"))
	})

	t.Run("no address that is none", func(t *testing.T) {
		t.Parallel()
		addresses := []string{
			grant.AuthorizePath, grant.TokenPath, grant.IntrospectPath, grant.RevokePath, grant.RegisterPath,
			grant.DevicePath, grant.MetadataPath, "/.well-known/jwks.json", "/.well-known/oauth-protected-resource",
			"/oauth/client.json", // The program's own, where its document is.
		}
		for _, named := range programAddressRe.FindAllString(page.text, -1) {
			assert.Contains(t, addresses, named)
		}
	})

	t.Run("what a service is told", func(t *testing.T) {
		t.Parallel()
		text := plainText(page.text)
		for _, want := range []string{"ten seconds at most", "client_address", "never reads a token by itself"} {
			assert.Contains(t, text, want)
		}
		assert.Contains(t, block(t, "insufficient_scope"), `scope="notes:read notes:write"`)
		for _, b := range blocks {
			if strings.HasPrefix(b, "WWW-Authenticate") {
				assert.Contains(t, b, "resource_metadata=")
			}
		}
	})
}

var (
	programSectionRe = regexp.MustCompile(`(?s)<h2[^>]*>(.*?)</h2>`)
	programAddressRe = regexp.MustCompile(`/(?:oauth|\.well-known)/[a-z_.\-]*[a-z_]`)
)

func programSections(page docFile) []string {
	var titles []string
	for _, title := range programSectionRe.FindAllStringSubmatch(page.text, -1) {
		titles = append(titles, plainText(title[1]))
	}
	return titles
}

func programPrefixed(all []string, prefix string) []string {
	return slices.DeleteFunc(slices.Clone(all), func(name string) bool { return !strings.HasPrefix(name, prefix) })
}

// programNumbers are the names of the numbers about programs, once each has counted something.
func programNumbers(t *testing.T) []string {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	meters, err := grant.NewMeters(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("docs"))
	require.NoError(t, err)
	ctx := t.Context()
	meters.Made(ctx, identity.ProgramByApp)
	meters.Ended(ctx, "unused", 1)
	meters.Refused(ctx, "unused")
	meters.Decided(ctx, identity.ProgramAnswerYes)
	meters.Told(ctx, "active")
	meters.Document(ctx, "good")
	meters.Registered(ctx)
	var read metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(ctx, &read))
	var names []string
	for _, scope := range read.ScopeMetrics {
		for _, m := range scope.Metrics {
			names = append(names, m.Name)
		}
	}
	return names
}

// headingCells makes the headings of a table cells like all others.
var headingCells = strings.NewReplacer("<th>", "<td>", "</th>", "</td>")

// programNames returns the names in the first cells of the tables with this heading, in their order.
func programNames(page docFile, heading string) []string {
	var names []string
	for _, table := range strings.Split(page.text, "<table")[1:] {
		table, _, _ = strings.Cut(table, "</table>")
		rows := companyRows(headingCells.Replace(table))
		if len(rows) == 0 || len(rows[0]) == 0 || plainText(rows[0][0]) != heading {
			continue
		}
		for _, row := range rows[1:] {
			if len(row) > 0 {
				names = append(names, companyNames(row[0])...)
			}
		}
	}
	return names
}
