package docs_test

import (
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

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt"
)

// The pages for whoever runs the server, the written decision and the reference. Each test says what one page has to say, and fails while the page does not.

const (
	decisionPage      = "docs/adr/0028-one-account-many-ways-in.md"
	configurationPage = "docs-site/src/pages/docs/installation/configuration.astro"
	authModelPage     = "docs-site/src/pages/docs/concepts/auth-model.astro"
	sessionsPage      = "docs-site/src/pages/docs/concepts/sessions.astro"
	architecturePage  = "docs-site/src/pages/docs/concepts/architecture.astro"
	observingPage     = "docs-site/src/pages/docs/operations/observability.astro"
	migrationsPage    = "docs-site/src/pages/docs/installation/database-migrations.astro"
	referencePage     = "docs-site/src/pages/docs/api-reference/grpc.astro"
	onboardingPage    = "docs-site/src/pages/docs/examples/passwordless-onboarding.astro"
	severalAppsPage   = "docs-site/src/pages/docs/examples/multi-app-sso.astro"
	quickstartPage    = "docs-site/src/pages/docs/quickstart.astro"
	// runningMoveName is the migration that carries every account over. The entry of the upgrade guide about it has it
	// in its title.
	runningMoveName = "0100_copy_names_and_rules"
	laterMoveName   = "v8.0.1"
	migrationsDir   = "internal/repo/postgres/migrations"
)

// TestPageDecision keeps the written decision in the form of the others, with what was chosen and what it costs. The
// two decisions it takes the place of say so, and no other has its number.
func TestPageDecision(t *testing.T) {
	t.Parallel()
	holds(t, decisionPage, says{
		Sections: []string{"Status", "Context", "Decision", "Consequences"},
		Words:    []string{"ADR-0003", "ADR-0018"},
	})
	name := filepath.Base(decisionPage)
	for _, replaced := range []string{
		"docs/adr/0003-global-user-pool-per-project-login-by-email.md",
		"docs/adr/0018-self-service-tenants-and-tenant-selection.md",
	} {
		assert.Contains(t, pageSection(mustReadPage(t, replaced), "Status"), "]("+name+")", "%s says what took its place", replaced)
	}
	numbered, err := filepath.Glob(filepath.Join(repoRoot(t), "docs", "adr", "0028-*"))
	require.NoError(t, err)
	require.Len(t, numbered, 1)
	assert.Equal(t, name, filepath.Base(numbered[0]))
}

// TestPageUpgrade keeps the guide complete for whoever moves a server that people use: what the check finds, the
// variables that are said elsewhere, the indexes made by hand, and the calls an app has to change.
func TestPageUpgrade(t *testing.T) {
	t.Parallel()
	holds(t, upgradeGuide, says{
		Sections: []string{"Before you upgrade", "Upgrading", "After", "For an app", "Rolling back", "Go API"},
		Words:    []string{"identity migrate check", "identity migrate force 99", runningMoveName},
	})
	root := repoRoot(t)
	entry := runningEntry(mustReadPage(t, upgradeGuide), runningMoveName)
	before := pageSection(entry, "Before you upgrade")
	require.NotEmpty(t, before)

	kinds := runningConsts(t, filepath.Join(root, "internal/older/check.go"), "Found")
	require.NotEmpty(t, kinds)
	// What a later release changed about the move stands in an entry of its own.
	later := runningEntry(mustReadPage(t, upgradeGuide), laterMoveName)
	for name, kind := range kinds {
		explained := strings.Contains(before, "\n#### `"+kind+"`\n") || strings.Contains(before, "\n| `"+kind+"` |") ||
			strings.Contains(later.text, "\n| `"+kind+"` |")
		assert.True(t, explained, "%s, which the check calls %s, is not explained", name, kind)
	}

	went := wentSettings(t, root)
	changed := runningCells(before, "Goes")
	require.NotEmpty(t, changed)
	for _, name := range changed {
		assert.Contains(t, went, name, "the guide says that a server with %s does not start", name)
	}

	indexes := runningIndexes(t, filepath.Join(root, migrationsDir, "0099_add_identifiers_doors_and_apps.up.sql"))
	require.NotEmpty(t, indexes)
	for _, index := range indexes {
		assert.Contains(t, before, strings.Replace(index, "CREATE INDEX ", "CREATE INDEX CONCURRENTLY ", 1))
	}

	older, err := olderCallNames(filepath.Join(root, olderCallsFile))
	require.NoError(t, err)
	forApp := pageSection(entry, "For an app")
	assert.Contains(t, forApp, olderCallsLink)
	for _, call := range slices.Concat(older, wentCalls) {
		assert.True(t, namesWord(forApp, call), "the guide does not name %s to an app", call)
	}
}

// TestPageReadme keeps the first page of the repository to what the server does now.
func TestPageReadme(t *testing.T) {
	t.Parallel()
	const page = "README.md"
	holds(t, page, says{
		Calls:    []string{"StartProof", "FinishProof"},
		Sections: []string{"Documentation", "What it provides", "Storage", "Configuration", "Deployment"},
		Words:    []string{"0028-one-account-many-ways-in", "identity migrate", "GATEWAY_PROJECT_SECRETS_KEY"},
		Not:      []string{"docs/redesign", "docs/launch-plan", "sqlite", "GATEWAY_REPO_DRIVER"},
	})
	root := repoRoot(t)
	readme := mustReadPage(t, page)
	assert.Empty(t, runningDeadLinks(root, readme))
	assert.Empty(t, runningDeadSiteLinks(root, readme))
	older, err := olderCallNames(filepath.Join(root, olderCallsFile))
	require.NoError(t, err)
	assert.Empty(t, olderNameFaults(readme, older))

	provides := pageSection(readme, "What it provides")
	for _, what := range []string{"many names", "door of their own", "Apps", "App passwords", "own words", "second step"} {
		assert.Contains(t, provides, what)
	}
}

// TestPageGuide keeps the long guide of the repository to the calls and the rules of today.
func TestPageGuide(t *testing.T) {
	t.Parallel()
	const page = "docs/IDENTITY.md"
	holds(t, page, says{
		Calls: []string{"StartProof", "FinishProof", "FindWays", "RefreshToken"},
		Sections: []string{
			"Projects", "Accounts and names", "Signing in", "Sessions", "Tenants", "How the parts fit", "Keys", "Limits", "Events", "Decisions",
		},
		Words: []string{"X-Project-Key", "internal/repo/postgres/migrations"},
		Not:   []string{"docs/redesign", "(./redesign", "magic_link_tokens", "login_policies", "email_login_codes", "sqlite", "GATEWAY_REPO_DRIVER"},
	})
	root := repoRoot(t)
	guide := mustReadPage(t, page)
	assert.Empty(t, runningDeadLinks(root, guide))
	assert.Empty(t, runningDeadSiteLinks(root, guide))
	for _, heading := range []string{"Accounts and names", "Signing in", "Sessions", "Tenants"} {
		assert.Regexp(t, runningSiteLinkRe, pageSection(guide, heading), "%q says where the whole of it is", heading)
	}
	for _, table := range droppedTables(t, root) {
		assert.False(t, namesWord(guide.text, table), "the guide names the table %s, which went", table)
	}

	records, err := filepath.Glob(filepath.Join(root, "docs", "adr", "*.md"))
	require.NoError(t, err)
	decisions := pageSection(guide, "Decisions")
	for _, record := range records {
		assert.Contains(t, decisions, "./adr/"+filepath.Base(record), "every decision is in the list")
	}
}

// TestPageEmbedding keeps the page on running the server inside a Go program to the interfaces there are.
func TestPageEmbedding(t *testing.T) {
	t.Parallel()
	const page = "docs/embedding.md"
	holds(t, page, says{Not: []string{"service.Repository"}})
	text := mustReadPage(t, page).text
	there := runningExports(t, filepath.Join(repoRoot(t), "identityserver"))

	var named []string
	for _, m := range regexp.MustCompile(`\b(identityserver|srv|opts|Outside)\.([A-Z]\w+)`).FindAllStringSubmatch(text, -1) {
		of := map[string]string{"identityserver": "", "srv": "Server.", "opts": "Options.", "Outside": "Outside."}[m[1]]
		named = append(named, of+m[2])
	}
	fields := runningCells(text, "Field")
	require.NotEmpty(t, fields, "the options are listed")
	for _, field := range fields {
		named = append(named, "Options."+field)
	}
	for _, name := range named {
		assert.True(t, there[name], "%s is not in the package", name)
	}
	for _, method := range []string{"New", "Migrate", "Server.Handler", "Server.RegisterGRPC", "Server.Start", "Server.Shutdown"} {
		assert.Contains(t, named, method, "what a program calls is on the page")
	}
}

// TestPageRowSecurity keeps the page on row security to the tables there are. The migrations are read as they are
// written; that a migrated database holds the rows of these tables to their project is shown beside the stores.
func TestPageRowSecurity(t *testing.T) {
	t.Parallel()
	const page = "docs/postgres-rls.md"
	holds(t, page, says{
		Sections: []string{"Tables under row security", "Tables without it"},
		Words:    []string{"app.current_project_id"},
		Not:      []string{"login_policies"},
	})
	named := func(heading string) []string {
		var out []string
		for _, m := range runningCodeRe.FindAllStringSubmatch(pageSection(mustReadPage(t, page), heading), -1) {
			out = append(out, m[1])
		}
		slices.Sort(out)
		return out
	}
	held, open := runningHeldTables(runningMigrations(t, repoRoot(t)))
	assert.Equal(t, held, named("Tables under row security"), "each table once, and no other")
	without := named("Tables without it")
	for _, table := range open {
		if table != "login_policies" { // It goes with the older calls, and is on no page.
			assert.Contains(t, without, table)
		}
	}
}

// TestPageThreatModel keeps the threat model of non-human identities to tests that exist.
func TestPageThreatModel(t *testing.T) {
	t.Parallel()
	const page = "docs/security/non-human-identities-threat-model.md"
	holds(t, page, says{
		Sections: []string{"Scope", "Assets", "Actors", "Entry points", "Attack matrix", "Residual risks"},
		Words:    []string{"SetTenantRule", "TestWrongCountsEverywhere", "TestALeaverKeepsAKey", "TestWhatACompanysDoorAsks"},
	})
	model, root := mustReadPage(t, page), repoRoot(t)
	assert.Empty(t, runningLostTests(model.text, runningTests(t, root)), "every test a row names is there")
	assert.Empty(t, runningDeadLinks(root, model))

	attack := regexp.MustCompile(`(?m)^\| [A-Z]\d+ \|.*$`)
	rows := attack.FindAllString(pageSection(model, "Attack matrix"), -1)
	require.NotEmpty(t, rows)
	seen := map[string]bool{}
	for _, row := range rows {
		number := strings.Fields(row)[1]
		assert.False(t, seen[number], "%s is there twice", number)
		seen[number] = true
		assert.Regexp(t, "`(?:…|Test|Fuzz)", row, "a row names what proves it")
	}
}

// TestPageArchitecture keeps the page on the parts of the server to the packages there are, and its drawing to the
// pages it leads to. Both files of the drawing have the same boxes.
func TestPageArchitecture(t *testing.T) {
	t.Parallel()
	holds(t, architecturePage, says{Sections: []string{
		"Process layout", "Layers", "What is asked before a call", "Middleware chain", "Graceful shutdown",
	}})
	root := repoRoot(t)
	page := mustReadPage(t, architecturePage)
	packages := regexp.MustCompile(`<code>((?:internal|pkg|cmd)/[a-z0-9/]+)</code>`).FindAllStringSubmatch(page.text, -1)
	require.NotEmpty(t, packages)
	for _, m := range packages {
		sources, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(m[1]), "*.go"))
		require.NoError(t, err)
		assert.NotEmpty(t, sources, "%s is no package", m[1])
	}

	board := filepath.Join(root, "docs-site/public/architecture/identity")
	svg, err := os.ReadFile(board + ".svg")
	require.NoError(t, err)
	scene, err := os.ReadFile(board + ".excalidraw")
	require.NoError(t, err)
	shown := runningSVGBoxes(string(svg))
	drawn, err := runningSceneBoxes(scene)
	require.NoError(t, err)
	require.NotEmpty(t, shown)
	assert.ElementsMatch(t, shown, drawn)
	links := docFile{relPath: "docs-site/public/architecture/identity.svg"}
	for _, box := range shown {
		assert.NotEmpty(t, box.Title, box.Page)
		links.text += runningDocsHost + box.Page + "\n"
	}
	assert.Empty(t, runningDeadSiteLinks(root, links))
	for _, file := range []docFile{
		{relPath: "identity.svg", text: string(svg)}, {relPath: "identity.excalidraw", text: string(scene)},
	} {
		assert.Empty(t, wentFaults(file, went{Tables: olderTables}), file.relPath)
	}
}

// TestPageAuthModel keeps the page on tokens and rules to what a token says and opens now: its table has every claim
// pkg/jwt writes and no other, and each kind of call is shown with a call the gate asks just that of.
func TestPageAuthModel(t *testing.T) {
	t.Parallel()
	holds(t, authModelPage, says{
		Calls: []string{"RefreshToken"},
		Sections: []string{
			"Token roles", "Access token claims", "What a token opens", "What a call asks", "Roles", "Lockout",
			"Signup Enumeration Safety",
		},
	})
	page := mustReadPage(t, authModelPage)
	assert.ElementsMatch(t, runningTags(jwt.Claims{}), companyRowNames(pageSection(page, "Access token claims")))
	assert.ElementsMatch(t, []string{jwt.OpensAccount, jwt.OpensTenants}, companyRowNames(pageSection(page, "What a token opens")))

	asks := map[string]bool{}
	for _, rule := range identity.Asks {
		asks[string(rule.Ask)] = true
	}
	shown := map[string]bool{}
	for _, row := range companyRows(pageSection(page, "What a call asks")) {
		require.Len(t, row, 3)
		kind := companyNames(row[0])
		require.Len(t, kind, 1)
		shown[kind[0]] = true
		calls := companyNames(row[2])
		require.NotEmpty(t, calls, "%s has no example", kind[0])
		for _, call := range calls {
			assert.Equal(t, kind[0], string(identity.Asks[call].Ask), "what %s asks", call)
		}
	}
	assert.Equal(t, asks, shown)
}

// TestPageSessions keeps the page on sessions to the calls there are, and to the reasons the contract ends a session
// for. The audit page has them all.
func TestPageSessions(t *testing.T) {
	t.Parallel()
	holds(t, sessionsPage, says{
		Calls: []string{
			"RefreshToken", "EndTenantVisits", "ListMySessions", "RevokeSession", "SignOutEverywhere", "RevokeAllSessions",
		},
		Sections: []string{
			"Lifecycle", "The proofs of a session", "Listing sessions", "Revoking sessions", "Why a session ended",
			"Access-token revocation",
		},
	})
	page := mustReadPage(t, sessionsPage)
	section := pageSection(page, "Why a session ended")
	assert.Contains(t, section, `href="/identity/docs/operations/audit-logging#why-a-session-ended"`)
	rows := companyRows(section)
	require.NotEmpty(t, rows)
	named := map[string]bool{}
	for _, row := range rows {
		require.Len(t, row, 3)
		reasons := companyNames(row[2])
		require.NotEmpty(t, reasons, plainText(row[0]))
		for _, reason := range reasons {
			assert.Contains(t, identity.EndReasons, reason)
			assert.False(t, named[reason], "%s is there twice", reason)
			named[reason] = true
		}
	}

	modes := companyRowNames(pageSection(page, "Access-token revocation"))
	assert.Equal(t, []string{string(config.RevocationModeTTL), string(config.RevocationModeSession)}, modes)
}

// TestPageMigrations keeps the page on the database to how this move is run and undone, and its commands to the words
// the program takes.
func TestPageMigrations(t *testing.T) {
	t.Parallel()
	holds(t, migrationsPage, says{
		Sections: []string{"Connection", "First-time setup", "How migrations work", "Before a migration that moves rows"},
		Words:    []string{"identity migrate check", "identity migrate force", "dirty", "docs/UPGRADE.md"},
		Not:      []string{"GATEWAY_REPO_DRIVER", "sqlite", "in-memory"},
	})
	root := repoRoot(t)
	page := mustReadPage(t, migrationsPage)
	for _, id := range []string{"running-migrations", "failed-migration"} {
		assert.True(t, idsOf(page)[id], "the page has no %s", id)
	}

	source, err := os.ReadFile(filepath.Join(root, "cmd/identity/migrate.go"))
	require.NoError(t, err)
	given := regexp.MustCompile(`(?:identity|identity:[0-9.]+) migrate ([a-z-]+)`).FindAllStringSubmatch(page.text, -1)
	require.NotEmpty(t, given)
	for _, m := range given {
		assert.Contains(t, string(source), strconv.Quote(m[1]), "identity migrate takes no %s", m[1])
	}
	assert.Contains(t, string(source), `"--override"`)
	assert.Contains(t, page.text, "<code>--override</code>")
}

// TestPageObservability keeps the page on logs and metrics to what the server does: every piece of its work by the
// clock has a row, and an alert asks only for a metric there is.
func TestPageObservability(t *testing.T) {
	t.Parallel()
	holds(t, observingPage, says{
		Sections: []string{"Tracing", "Logs", "Health endpoints", "Metrics", "Recommended dashboards", "Alerts"},
		Words:    []string{"identity_older_calls_total", "identity_sweeper_runs_total"},
	})
	root := repoRoot(t)
	page := mustReadPage(t, observingPage)

	source, err := os.ReadFile(filepath.Join(root, "internal/app/work.go"))
	require.NoError(t, err)
	var works []string
	for _, m := range regexp.MustCompile(`(?:name: |older\()"([a-z_]+)"`).FindAllStringSubmatch(string(source), -1) {
		works = append(works, m[1])
	}
	require.NotEmpty(t, works)
	var shown []string
	for _, row := range companyRows(pageSection(page, "Work by the clock")) {
		if name := companyNames(row[0]); len(name) == 1 && strings.HasPrefix(plainText(row[1]), "Every ") {
			shown = append(shown, name[0])
		}
	}
	assert.ElementsMatch(t, works, shown)

	metrics := runningMetrics(t, root)
	named := runningMetricRe.FindAllString(pageSection(page, "Alerts")+pageSection(page, "Recommended dashboards"), -1)
	require.NotEmpty(t, named)
	for _, name := range named {
		if !strings.HasPrefix(name, "identity_server_") {
			assert.Contains(t, metrics, name)
		}
	}
}

// TestPageConfiguration keeps the page on the server's settings to those it reads. What a server does not start with
// any more is neither on it nor in the generated list, and what is a project's to say names the section of the
// project's settings.
func TestPageConfiguration(t *testing.T) {
	t.Parallel()
	holds(t, configurationPage, says{
		Calls: []string{"CheckSender"},
		Sections: []string{
			"Environment variable reference", "Per-project integrations and secrets", "Reset and verification links",
		},
	})
	root := repoRoot(t)
	page := mustReadPage(t, configurationPage)
	list := make([]string, 0, 300)
	for _, setting := range readGeneratedConfig(t, root) {
		list = append(list, setting.Name)
	}
	catalog, err := service.DescribeProjectSettings()
	require.NoError(t, err)

	t.Run("what went is gone", func(t *testing.T) {
		t.Parallel()
		moved := runningCells(pageSection(runningEntry(mustReadPage(t, upgradeGuide), runningMoveName), "Before you upgrade"), "Goes")
		require.NotEmpty(t, moved)
		for _, name := range slices.Concat(moved, wentSettings(t, root)) {
			assert.NotContains(t, list, name)
			assert.False(t, namesWord(page.text, name), "the page names %s", name)
		}
	})

	t.Run("what a project sets for itself names the section", func(t *testing.T) {
		t.Parallel()
		section := pageSection(page, "What a project sets for itself")
		assert.Contains(t, section, `href="/identity/docs/operations/configuration-api"`)
		sections := make([]string, 0, len(catalog.Sections))
		for _, one := range catalog.Sections {
			sections = append(sections, one.Name)
		}
		rows := companyRows(section)
		require.NotEmpty(t, rows)
		for _, row := range rows {
			require.Len(t, row, 2)
			variables, theirs := gatewayTokenRe.FindAllString(row[0], -1), companyNames(row[1])
			assert.NotEmpty(t, variables, row[0])
			assert.NotEmpty(t, theirs, row[0])
			for _, name := range variables {
				known := func(have string) bool { return have == name || isPrefixToken(name) && strings.HasPrefix(have, name) }
				assert.True(t, slices.ContainsFunc(list, known), "the server reads no %s", name)
			}
			for _, name := range theirs {
				assert.Contains(t, sections, name)
			}
		}
	})

	mail, links := pageSection(page, "Mail"), pageSection(page, "Reset and verification links")

	t.Run("mail and links are the project's own", func(t *testing.T) {
		t.Parallel()
		assert.True(t, namesWord(mail, "CheckSender"))
		assert.Contains(t, mail, "look.sender_address")
		assert.Contains(t, links, "look.link_base")
		paths := make([]string, 0, len(catalog.Settings))
		for _, setting := range catalog.Settings {
			paths = append(paths, setting.Path)
		}
		for _, name := range productSettingNames(pageSection(page, "Per-project integrations and secrets") + links) {
			assert.Contains(t, paths, name)
		}
	})

	t.Run("each page a link opens is on the page about looks", func(t *testing.T) {
		t.Parallel()
		looks := mustReadPage(t, looksPage).text
		rows := companyRows(links)
		require.NotEmpty(t, rows)
		for _, row := range rows {
			path, _, found := strings.Cut(strings.TrimPrefix(row[0], "<code>"), "?token=")
			require.True(t, found, row[0])
			assert.Contains(t, looks, "<code>"+path+"</code>")
		}
	})

	t.Run("each reason a mail is refused for is explained", func(t *testing.T) {
		t.Parallel()
		reasons := runningConsts(t, filepath.Join(root, "internal/service/project_email_delivery.go"), "emailRefused")
		require.NotEmpty(t, reasons)
		assert.ElementsMatch(t, slices.Collect(maps.Values(reasons)), companyRowNames(mail))
	})
}

// TestPageReference keeps the three pages of the reference to the generated list of calls: the groups the generator
// gives them, who may make each as the server itself asks it, and the older ones last with what takes their place.
func TestPageReference(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	holds(t, referencePage, says{
		Calls:    []string{"StartProof"},
		Sections: []string{"Calling Connect-RPC over JSON", "Field naming"},
	})
	for _, path := range []string{referencePage, "docs-site/src/pages/docs/api-reference/rest.astro", "docs-site/src/pages/docs/api-reference/proto.astro"} {
		page := mustReadPage(t, path)
		assert.Contains(t, page.text, "generated/services.json", path)
		assert.Contains(t, page.text, olderCallsLink, path)
	}

	listed, err := runningReadReference(root)
	require.NoError(t, err)
	methods, err := loadIdentityMethods()
	require.NoError(t, err)
	assert.Empty(t, runningReferenceFaults(listed, methods, identity.Asks))
}

// TestPageExampleOnboarding keeps the example of a person who never has a password to the new calls: invited, one mailed
// code, a passkey, signing in with it, and the same account by another way when the passkey is lost.
func TestPageExampleOnboarding(t *testing.T) {
	t.Parallel()
	holds(t, onboardingPage, says{
		Calls:    []string{"StartProof", "FinishProof", "BeginPasskeyRegistration", "CompletePasskeyRegistration", "ListIdentifiers"},
		Sections: []string{"Acme invites Alice", "One mailed code", "A passkey", "Signing in with it", "When the passkey is lost"},
	})

	page := mustReadPage(t, onboardingPage)
	steps := []struct {
		heading string
		calls   []string
		way     string
	}{
		{"Acme invites Alice", []string{"CreateTenantInvitation", "GetTenantInvitation"}, ""},
		{"One mailed code", []string{"StartProof", "FinishProof"}, "WAY_EMAIL_CODE"},
		{"A passkey", []string{"BeginPasskeyRegistration", "CompletePasskeyRegistration"}, ""},
		{"Signing in with it", []string{"StartProof", "FinishProof"}, "WAY_PASSKEY"},
		{"When the passkey is lost", []string{"StartProof", "FinishProof", "ListIdentifiers"}, "WAY_EMAIL_CODE"},
	}
	for _, step := range steps {
		section := pageSection(page, step.heading)
		assert.Equal(t, step.calls, runningCalled(section), step.heading)
		for _, sent := range signingSends(t, section, "StartProof") {
			assert.Equal(t, step.way, sent["way"], step.heading)
			_, invited := sent["invitationToken"]
			assert.Equal(t, step.heading == "One mailed code", invited, "only the first sign-in comes with the invitation")
		}
		for _, sent := range signingSends(t, section, "FinishProof") {
			assert.NotContains(t, sent, "password", step.heading)
		}
	}
}

// TestPageExampleApps keeps the example of several apps with one sign-in to lines of access: two apps of the product and
// one of a tenant, who opens each, and what each learns when somebody leaves.
func TestPageExampleApps(t *testing.T) {
	t.Parallel()
	holds(t, severalAppsPage, says{
		Calls:    []string{"CreateProjectOIDCClient", "SetTenantApp", "ListMyApps", "RevokeAllSessions"},
		Sections: []string{"Dashboards", "Desktop", "Payroll", "Alice opens them", "Checking the token", "When somebody leaves"},
	})

	page := mustReadPage(t, severalAppsPage)
	apps := []struct {
		name, call, kind string
		told             bool
	}{
		{"Dashboards", "CreateProjectOIDCClient", "OIDC_CLIENT_TYPE_CONFIDENTIAL", true},
		{"Desktop", "CreateProjectOIDCClient", "OIDC_CLIENT_TYPE_PUBLIC", false},
		{"Payroll", "SetTenantApp", "OIDC_CLIENT_TYPE_CONFIDENTIAL", false},
	}
	leaving := pageSection(page, "When somebody leaves")
	learns := []string{""}
	for _, app := range apps {
		learns = append(learns, app.name)
		sent := signingSends(t, pageSection(page, app.name), app.call)
		require.Len(t, sent, 1, app.name)
		assert.Equal(t, app.kind, sent[0]["type"], app.name)
		settings, ok := sent[0]["settings"].(map[string]any)
		require.True(t, ok, app.name)
		assert.Equal(t, app.name, settings["name"])
		assert.Equal(t, true, settings["requirePkce"], app.name)
		opens, ok := settings["app"].(map[string]any)
		require.True(t, ok, app.name)
		assert.NotEmpty(t, opens["access"], "without a line nobody opens %s", app.name)
		_, told := opens["signOutUrl"]
		assert.Equal(t, app.told, told, app.name)
	}

	heads := runningHeads(leaving)
	require.Len(t, heads, len(learns))
	assert.Equal(t, learns[1:], heads[1:], "the table has a column for each app")
	rows := companyRows(leaving)
	require.NotEmpty(t, rows)
	how := rows[len(rows)-1]
	require.Len(t, how, len(learns))
	assert.Contains(t, how[1], "signOutUrl")
	assert.Contains(t, how[2], "renewal")
	assert.Contains(t, how[3], "asks")
	assert.Equal(t, []string{"CheckAppAccess", "RevokeAllSessions"}, runningCalled(leaving))
}

// TestPageQuickstart keeps the first steps to a server that signs somebody in. The commands themselves are run as they
// are written by the tests of a whole server.
func TestPageQuickstart(t *testing.T) {
	t.Parallel()
	holds(t, quickstartPage, says{
		Calls: []string{"CreateFirstPlatformAdmin", "PasswordSignup", "StartProof", "FinishProof", "GetCurrentUser"},
		Sections: []string{
			"Start Postgres and the server", "The first platform admin", "Sign up a user", "Sign in", "Call an authenticated RPC", "Next steps",
		},
	})

	page := mustReadPage(t, quickstartPage)
	assert.Equal(t, []string{"CreateFirstPlatformAdmin", "PasswordSignup", "StartProof", "FinishProof", "GetCurrentUser"}, runningCalled(page.text))
	assert.Equal(t, []string{"CreateFirstPlatformAdmin"}, productSecretCalls(page))

	// The commands build on each other: the database is brought to the release before the server starts, and whatever a
	// command takes from the shell is put there by one above it.
	all := strings.Join(extractCodeBlocks(page.text, true), "\n")
	migrate, up := strings.Index(all, "docker compose run --rm identity migrate"), strings.Index(all, "docker compose up")
	require.Positive(t, migrate)
	assert.Less(t, migrate, up)
	assert.Empty(t, runningUnset(all))
}

// TestPageFirstAdminElsewhere keeps the two deployment pages that make the first platform admin to the one call that
// does it. They link to the page on platform admins, and do not explain it twice.
func TestPageFirstAdminElsewhere(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"docs-site/src/pages/docs/installation/docker.astro", "docs-site/src/pages/docs/deployment/kubernetes.astro"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			holds(t, path, says{Calls: []string{"CreateFirstPlatformAdmin"}, Sections: []string{"The first platform admin"}})
			page := mustReadPage(t, path)
			section := pageSection(page, "The first platform admin")
			assert.Equal(t, []string{"CreateFirstPlatformAdmin"}, runningCalled(section))
			assert.Equal(t, []string{"CreateFirstPlatformAdmin"}, productSecretCalls(page), "the secret opens nothing else")
			assert.Contains(t, section, `href="/identity/docs/operations/platform-admins#the-first"`)
		})
	}
}
