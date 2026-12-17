// Package docs_test is a docs-anti-drift guard: it fails the build when prose
// in the docs site (docs-site/, Astro) or the long-form docs (docs/, Markdown)
// references a code identifier that does not exist in the implementation.
//
// It is deliberately a plain `go test` (no build tag) so it runs in the default
// `go test ./...` set and the dedicated "Docs drift" CI job. The authoritative
// registries it checks against are:
//
//   - GATEWAY_* env vars  → internal/config/config.go
//   - audit event types   → pkg/audit/logger.go (EventType string constants)
//   - RPC method names     → proto/identity/v1/identity.proto
//
// The API reference itself is generated from proto and never drifts; this guard
// extends that "single source of truth" philosophy to hand-written prose. Every
// check accumulates and reports ALL violations at once (file + token), not just
// the first, so a single run surfaces the full delta.
package docs_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// allowedGatewayTokens is the small, intentional escape hatch for GATEWAY_*
// tokens that legitimately appear in prose but are NOT live keys in
// internal/config/config.go. Keep it tiny and keep every entry justified —
// an unjustified entry defeats the whole guard.
//
// Two categories live here:
//
//  1. Removed/legacy env vars that the upgrade guide (docs/UPGRADE.md) names
//     precisely so operators know what to delete. They MUST be documented even
//     though — because — config.go no longer defines them.
//  2. Test-harness env vars read by *_test.go (e.g. the dockerpostgres DSN),
//     not by the runtime config, but referenced in ops/testing docs.
//
// NOTE: a token ending in "_" is treated as a prefix glob (see isPrefixToken),
// which already covers documented families like `GATEWAY_SMS_*` and prose that
// line-wraps a long name; such tokens do not belong here.
var allowedGatewayTokens = map[string]string{
	// (1) Removed in v1.0 (Project/Tenant/Domain redesign, ADR-0002); the
	// upgrade guide tells operators to unset them.
	"GATEWAY_IDENTITY_MODE":             "removed in v1.0; documented in docs/UPGRADE.md as an env var to delete",
	"GATEWAY_TENANT_HOST_BASE_DOMAIN":   "removed in v1.0; documented in docs/UPGRADE.md as an env var to delete",
	"GATEWAY_TENANT_RESOLUTION_SOURCES": "removed in v1.0; documented in docs/UPGRADE.md as an env var to delete",

	// Native OAuth per-product audience stopgap, superseded by per-project
	// config_json oauth.<provider>.native_audiences; documented in
	// docs/UPGRADE.md as removed env vars to migrate off.
	"GATEWAY_NATIVE_OAUTH_GOOGLE_AUDIENCES_BY_PRODUCT": "removed; migrate to per-project config_json native_audiences (docs/UPGRADE.md)",
	"GATEWAY_NATIVE_OAUTH_APPLE_AUDIENCES_BY_PRODUCT":  "removed; migrate to per-project config_json native_audiences (docs/UPGRADE.md)",

	// Removed in v6.2: the server-wide SAML entityID and endpoints, replaced by
	// each project's own, derived from its origin; docs/UPGRADE.md names them
	// so operators know what to delete.
	"GATEWAY_SAML_ENTITY_ID": "removed in v6.2; derived per project from its origin (docs/UPGRADE.md)",
	"GATEWAY_SAML_SSO_URL":   "removed in v6.2; derived per project from its origin (docs/UPGRADE.md)",
	"GATEWAY_SAML_SLO_URL":   "removed in v6.2; derived per project from its origin (docs/UPGRADE.md)",
	// Removed in v6.2: the QR login address follows the project's app base
	// (links.app_base_url); documented in docs/UPGRADE.md as a variable to delete.
	"GATEWAY_QR_LOGIN_BASE_URL": "removed in v6.2; the QR login address follows the project's app base (docs/UPGRADE.md)",

	// Removed in v4.0 (client-assurance layer, ADR-0012): the inline-CAPTCHA
	// env surface, renamed to GATEWAY_ASSURANCE_*; the upgrade guide's
	// rename table names the old vars so operators know what to replace.
	"GATEWAY_CAPTCHA_ENABLED":                   "removed in v4.0; renamed to GATEWAY_ASSURANCE_ENABLED (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_PROVIDER":                  "removed in v4.0; renamed to GATEWAY_ASSURANCE_WEB_PROVIDER (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_TURNSTILE_SECRET":          "removed in v4.0; renamed to GATEWAY_ASSURANCE_TURNSTILE_SECRET (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_TURNSTILE_SITE_KEY":        "removed in v4.0; renamed to GATEWAY_ASSURANCE_TURNSTILE_SITE_KEY (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_RECAPTCHA_SECRET":          "removed in v4.0; renamed to GATEWAY_ASSURANCE_RECAPTCHA_SECRET (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_RECAPTCHA_SCORE_THRESHOLD": "removed in v4.0; renamed to GATEWAY_ASSURANCE_RECAPTCHA_SCORE_THRESHOLD (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_ENFORCE_PASSWORD_SIGNUP":   "removed in v4.0; renamed to GATEWAY_ASSURANCE_ENFORCE_PASSWORD_SIGNUP (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_ENFORCE_PASSWORD_LOGIN":    "removed in v4.0; renamed to GATEWAY_ASSURANCE_ENFORCE_PASSWORD_LOGIN (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_ENFORCE_PASSWORD_RESET":    "removed in v4.0; renamed to GATEWAY_ASSURANCE_ENFORCE_PASSWORD_RESET (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_ENFORCE_EMAIL_LOGIN_CODE":  "removed in v4.0; renamed to GATEWAY_ASSURANCE_ENFORCE_EMAIL_LOGIN_CODE (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_ENFORCE_MAGIC_LINK":        "removed in v4.0; renamed to GATEWAY_ASSURANCE_ENFORCE_MAGIC_LINK (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_ENFORCE_PASSKEY_SIGNUP":    "removed in v4.0; renamed to GATEWAY_ASSURANCE_ENFORCE_PASSKEY_SIGNUP (docs/UPGRADE.md)",
	"GATEWAY_CAPTCHA_ENFORCE_":                  "prefix fragment of the removed v3.x enforce family named in the UPGRADE rename table",
	"GATEWAY_CAPTCHA_":                          "prefix fragment of the removed v3.x captcha family named in ADR-0012 and the UPGRADE rename table",

	// Removed in v5.0 (non-human identity keys, ADR-0024): the upgrade guide
	// names the old switch so operators know what to replace, and its earlier
	// entries are history.
	"GATEWAY_TEAMMATE_KEYS_ENABLED": "removed in v5.0; renamed to GATEWAY_NON_HUMAN_IDENTITY_KEYS_ENABLED (docs/UPGRADE.md)",

	// Removed in v6.0 with machine registration (ADR-0025): the upgrade guide
	// names both settings so operators know what to delete, ADR-0017 is the
	// record of the decision that added them, and earlier entries of the
	// guide are history.
	"GATEWAY_AGENT_MACHINE_ENABLED":          "removed in v6.0 with machine registration (docs/UPGRADE.md)",
	"GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP": "removed in v6.0 with machine registration (docs/UPGRADE.md)",

	// Removed in v6.0 with non-human identities' own keys (ADR-0025): the
	// upgrade guide and the identities page name the cap's old variable so
	// operators know what replaces it, ADR-0014 is the record of the decision
	// that added it, and the v5 switch is named where its entries are history.
	"GATEWAY_AGENTS_MAX_PER_OWNER":            "removed in v6.0; the project setting non_human_identities.max_per_owner (docs/UPGRADE.md)",
	"GATEWAY_NON_HUMAN_IDENTITY_KEYS_ENABLED": "removed in v6.0 with the v5 key-provisioning service (docs/UPGRADE.md)",

	// Renamed in v6.0 with the non-human identity vocabulary (ADR-0025): the
	// upgrade guide names the v5 variables so operators know what to rename,
	// and ADR-0014 records the decision that added the switch.
	"GATEWAY_AGENTS_ENABLED":                        "removed in v6.0; renamed to GATEWAY_NON_HUMAN_IDENTITIES_ENABLED (docs/UPGRADE.md)",
	"GATEWAY_AGENT_OAUTH_":                          "prefix fragment of the delegated-access variables v6.0 renamed, named in docs/UPGRADE.md",
	"GATEWAY_AGENT_OAUTH_ENABLED":                   "removed in v6.0; renamed to GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ENABLED (docs/UPGRADE.md)",
	"GATEWAY_AGENT_OAUTH_ACCESS_SECONDS":            "removed in v6.0; renamed to GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ACCESS_SECONDS (docs/UPGRADE.md)",
	"GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP":           "removed in v6.0; renamed to GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_PROTOCOL_PER_IP (docs/UPGRADE.md)",
	"GATEWAY_AGENT_OAUTH_INTROSPECTION_PER_IP":      "removed in v6.0; renamed to GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_INTROSPECTION_PER_IP (docs/UPGRADE.md)",
	"GATEWAY_AGENT_OAUTH_CONSENT_SECONDS":           "removed in v6.0; renamed to GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_CONSENT_SECONDS (docs/UPGRADE.md)",
	"GATEWAY_AGENT_OAUTH_REFRESH_IDLE_SECONDS":      "removed in v6.0; renamed to GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_REFRESH_IDLE_SECONDS (docs/UPGRADE.md)",
	"GATEWAY_AGENT_OAUTH_RESOURCE_CREDENTIALS_JSON": "removed in v6.0; renamed to GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON (docs/UPGRADE.md)",

	// Removed without replacement: the server never opened a gRPC listener or
	// called an email service. The upgrade guide names them so operators know
	// they can delete them.
	"GATEWAY_GRPC_PORT":          "removed, unused; named in docs/UPGRADE.md so operators can delete it",
	"GATEWAY_EMAIL_SERVICE_HOST": "removed, unused; named in docs/UPGRADE.md so operators can delete it",
	"GATEWAY_EMAIL_SERVICE_PORT": "removed, unused; named in docs/UPGRADE.md so operators can delete it",

	// Never released: ADR-0022 records the console's creation settings as
	// first decided, before ADR-0023 moved them into the developer project's
	// config_json (the console section).
	"GATEWAY_CONSOLE_SELF_SERVICE_PROJECTS_ENABLED": "never released; ADR-0022's first decision, now console.self_service_projects (ADR-0023)",
	"GATEWAY_CONSOLE_MAX_PROJECTS_PER_ACCOUNT":      "never released; ADR-0022's first decision, now console.max_projects_per_account (ADR-0023)",

	// Removed in favor of standard OTEL_* environment variables: older
	// historical sections in docs/UPGRADE.md still name them.
	"GATEWAY_OTEL_ENABLED":           "removed; use OTEL_EXPORTER_OTLP_ENDPOINT (docs/UPGRADE.md)",
	"GATEWAY_OTEL_EXPORTER_ENDPOINT": "removed; use OTEL_EXPORTER_OTLP_ENDPOINT / OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
	"GATEWAY_OTEL_EXPORTER_PROTOCOL": "removed; use OTEL_EXPORTER_OTLP_PROTOCOL / OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
	"GATEWAY_OTEL_SAMPLE_RATIO":      "removed; use OTEL_TRACES_SAMPLER and OTEL_TRACES_SAMPLER_ARG",
	"GATEWAY_OTEL_DEPLOYMENT_ENV":    "removed; use OTEL_RESOURCE_ATTRIBUTES (docs/UPGRADE.md)",
	"GATEWAY_OTEL_SERVICE_VERSION":   "removed; use OTEL_RESOURCE_ATTRIBUTES (docs/UPGRADE.md)",
	"GATEWAY_OTEL_LOGS_ENABLED":      "removed; use OTEL_EXPORTER_OTLP_ENDPOINT / OTEL_EXPORTER_OTLP_LOGS_ENDPOINT (docs/UPGRADE.md)",
	"GATEWAY_OTEL_LOGS_ENDPOINT":     "removed; use OTEL_EXPORTER_OTLP_LOGS_ENDPOINT (docs/UPGRADE.md)",

	// (2) Test-harness only: read by internal/repo/postgres/*_test.go and the
	// CI postgres legs, referenced in ops/testing docs (postgres-rls, redesign).
	"GATEWAY_TEST_POSTGRES_DSN": "test-harness env var (read by *_test.go and CI), not a runtime config key",
}

// gatewayTokenRe matches an env-var-shaped GATEWAY_ token (in docs prose or in
// the generated reference). A trailing underscore is captured (it signals a
// glob/wrapped fragment, handled below).
var gatewayTokenRe = regexp.MustCompile(`GATEWAY_[A-Z0-9_]+`)

// eventConstRe extracts the canonical audit event-type strings from the
// `Event... EventType = "..."` constant block in pkg/audit/logger.go.
var eventConstRe = regexp.MustCompile(`EventType\s*=\s*"([a-z0-9_]+)"`)

// docEventRe matches an audit event-type used in a docs example, e.g.
// `"eventType": "login_failure"`, `"event_type": "..."`, or `"event": "..."`.
var docEventRe = regexp.MustCompile(`"(?:eventType|event_type|event)"\s*:\s*"([a-z0-9_]+)"`)

// rpcURLRe matches an RPC referenced via its Connect/gRPC URL path in docs,
// e.g. `IdentityService/ListAuditEvents`. This URL form is an unambiguous RPC
// reference, which keeps the RPC check free of CamelCase false positives.
var rpcURLRe = regexp.MustCompile(`IdentityService/([A-Za-z0-9]+)`)

// protoRPCRe extracts RPC method names from the proto service definition.
var protoRPCRe = regexp.MustCompile(`rpc\s+([A-Za-z0-9]+)\s*\(`)

// repoRoot returns the repository root, derived from this test file's location
// (tests/docs/drift_test.go → three levels up). Using the source path rather
// than the working directory makes the test robust to how `go test` is invoked.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed; cannot locate repo root")
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(thisFile)))
}

// docFile is one collected documentation file plus its text.
type docFile struct {
	relPath string
	text    string
}

// collectDocs walks docs-site/ (.astro) and docs/ (.md, .mdx), returning each
// file's relative path and contents.
func collectDocs(t *testing.T, root string) []docFile {
	t.Helper()
	var out []docFile

	roots := []struct {
		dir  string
		exts map[string]bool
	}{
		{dir: "docs-site", exts: map[string]bool{".astro": true}},
		{dir: "docs", exts: map[string]bool{".md": true, ".mdx": true}},
	}

	for _, r := range roots {
		base := filepath.Join(root, r.dir)
		if _, err := os.Stat(base); err != nil {
			t.Fatalf("expected docs dir %q to exist: %v", r.dir, err)
		}
		err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// Skip dependency / build output trees under the Astro site.
				if d.Name() == "node_modules" || d.Name() == "dist" || d.Name() == ".astro" {
					return filepath.SkipDir
				}
				return nil
			}
			if !r.exts[strings.ToLower(filepath.Ext(path))] {
				return nil
			}
			b, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			rel, _ := filepath.Rel(root, path)
			out = append(out, docFile{relPath: rel, text: string(b)})
			return nil
		})
		if err != nil {
			t.Fatalf("walking %q: %v", r.dir, err)
		}
	}

	if len(out) == 0 {
		t.Fatal("collected zero docs files; extraction is misconfigured")
	}
	return out
}

// readRegistry reads an authoritative source file and returns its text.
func readRegistry(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("reading registry %q: %v", rel, err)
	}
	return string(b)
}

// generatedConfigVar is one row of the generated config reference
// (docs-site/src/data/generated/config.json), the authoritative list of live
// GATEWAY_* keys (and their display categories) emitted by cmd/docsgen.
type generatedConfigVar struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	// Anchor is the URL fragment of the category section, emitted by cmd/docsgen
	// (slugify(Category)). The anchor-resolves guard consumes this directly so
	// the slug logic lives in exactly one place (the generator).
	Anchor string `json:"anchor"`
}

// readGeneratedConfig parses the generated config reference. Using this rather
// than regex-scanning all of config.go keeps the registry precise: only keys
// the generator actually emits count as valid, so a GATEWAY_* token that only
// appears in a config.go comment or error string is not silently accepted.
func readGeneratedConfig(t *testing.T, root string) []generatedConfigVar {
	t.Helper()
	path := filepath.Join(root, "docs-site", "src", "data", "generated", "config.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading generated config reference: %v", err)
	}
	var vars []generatedConfigVar
	if err := json.Unmarshal(b, &vars); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	if len(vars) == 0 {
		t.Fatal("generated config reference is empty; regenerate with `go run ./cmd/docsgen`")
	}
	return vars
}

// isPrefixToken reports whether a GATEWAY_ token is a glob/wrapped fragment
// (it ends with "_"). Such a token is accepted when some real config key has
// it as a prefix — this covers documented families like `GATEWAY_SMS_*` and
// prose that line-wraps a long var name across a newline.
func isPrefixToken(tok string) bool { return strings.HasSuffix(tok, "_") }

func TestDocsGatewayEnvVarsExist(t *testing.T) {
	root := repoRoot(t)

	known := map[string]bool{}
	for _, v := range readGeneratedConfig(t, root) {
		known[v.Name] = true
	}

	hasPrefix := func(prefix string) bool {
		for k := range known {
			if strings.HasPrefix(k, prefix) {
				return true
			}
		}
		return false
	}

	var violations []string
	for _, df := range collectDocs(t, root) {
		seen := map[string]bool{}
		for _, tok := range gatewayTokenRe.FindAllString(df.text, -1) {
			if seen[tok] {
				continue
			}
			seen[tok] = true

			if _, ok := allowedGatewayTokens[tok]; ok {
				continue
			}
			if isPrefixToken(tok) {
				if !hasPrefix(tok) {
					violations = append(violations, df.relPath+": docs reference "+tok+"* but no GATEWAY_ key in config.go starts with it")
				}
				continue
			}
			if !known[tok] {
				violations = append(violations, df.relPath+": docs reference "+tok+" which does not exist in internal/config/config.go")
			}
		}
	}

	reportViolations(t, "GATEWAY_ env var", violations)
}

func TestDocsAuditEventTypesExist(t *testing.T) {
	root := repoRoot(t)
	logger := readRegistry(t, root, filepath.Join("pkg", "audit", "logger.go"))

	known := map[string]bool{}
	for _, m := range eventConstRe.FindAllStringSubmatch(logger, -1) {
		known[m[1]] = true
	}
	if len(known) == 0 {
		t.Fatal("found zero EventType constants in pkg/audit/logger.go; registry extraction is broken")
	}

	var violations []string
	for _, df := range collectDocs(t, root) {
		seen := map[string]bool{}
		for _, m := range docEventRe.FindAllStringSubmatch(df.text, -1) {
			ev := m[1]
			if seen[ev] {
				continue
			}
			seen[ev] = true
			if !known[ev] {
				violations = append(violations, df.relPath+`: docs example uses audit event "`+ev+`" which is not an EventType in pkg/audit/logger.go`)
			}
		}
	}

	reportViolations(t, "audit event type", violations)
}

func TestDocsRPCMethodsExist(t *testing.T) {
	root := repoRoot(t)
	proto := readRegistry(t, root, filepath.Join("proto", "identity", "v1", "identity.proto"))

	known := map[string]bool{}
	for _, m := range protoRPCRe.FindAllStringSubmatch(proto, -1) {
		known[m[1]] = true
	}
	if len(known) == 0 {
		t.Fatal("found zero rpc methods in identity.proto; registry extraction is broken")
	}

	var violations []string
	for _, df := range collectDocs(t, root) {
		seen := map[string]bool{}
		for _, m := range rpcURLRe.FindAllStringSubmatch(df.text, -1) {
			method := m[1]
			if seen[method] {
				continue
			}
			seen[method] = true
			if !known[method] {
				violations = append(violations, df.relPath+": docs reference IdentityService/"+method+" which is not an rpc in proto/identity/v1/identity.proto")
			}
		}
	}

	reportViolations(t, "RPC method", violations)
}

// TestGeneratedConfigDescriptionsNonEmpty asserts that the generated config
// reference (docs-site/src/data/generated/config.json) documents every
// GATEWAY_* env var. An empty description means a Config field in
// internal/config/config.go lost its doc comment; cmd/docsgen also guards
// against this at generation time, and this test guards the committed artifact.
func TestGeneratedConfigDescriptionsNonEmpty(t *testing.T) {
	root := repoRoot(t)

	var violations []string
	for _, v := range readGeneratedConfig(t, root) {
		if strings.TrimSpace(v.Description) == "" {
			violations = append(violations,
				v.Name+": empty description — add a Go doc comment to the matching Config field, then `go run ./cmd/docsgen`")
		}
	}
	reportViolations(t, "config reference empty-description", violations)
}

// configAnchorRefRe matches a deep link into the configuration reference,
// e.g. `configuration#passkeys-webauthn`, capturing the fragment.
var configAnchorRefRe = regexp.MustCompile(`configuration#([a-z0-9-]+)`)

// configPageIDRe matches a literal id attribute written into the configuration
// page's hand-written prose sections (e.g. `<h2 id="wildcard-origin-patterns">`).
var configPageIDRe = regexp.MustCompile(`\bid="([a-z0-9-]+)"`)

// TestDocsConfigurationAnchorsResolve is an anti-drift guard for deep links into
// the configuration reference: every `configuration#<fragment>` referenced
// anywhere in the docs must match an id the configuration page actually emits
// — one per category section, using the generator-emitted `anchor`, or a
// literal id on one of the page's hand-written sections. This catches both a
// renamed category and a hand-edited href that no longer points at a live
// anchor. The category anchor is consumed directly from the generated config so
// the slug rule lives only in cmd/docsgen.
func TestDocsConfigurationAnchorsResolve(t *testing.T) {
	root := repoRoot(t)

	emitted := map[string]bool{}
	for _, v := range readGeneratedConfig(t, root) {
		if strings.TrimSpace(v.Anchor) == "" {
			t.Fatalf("generated config var %q has an empty anchor; regenerate with `go run ./cmd/docsgen`", v.Name)
		}
		emitted[v.Anchor] = true
	}
	if len(emitted) == 0 {
		t.Fatal("derived zero category anchors from the generated config; extraction is broken")
	}
	page, err := os.ReadFile(filepath.Join(root, "docs-site", "src", "pages", "docs", "installation", "configuration.astro"))
	if err != nil {
		t.Fatalf("read configuration page: %v", err)
	}
	for _, m := range configPageIDRe.FindAllSubmatch(page, -1) {
		emitted[string(m[1])] = true
	}

	var violations []string
	totalRefs := 0
	for _, df := range collectDocs(t, root) {
		seen := map[string]bool{}
		for _, m := range configAnchorRefRe.FindAllStringSubmatch(df.text, -1) {
			frag := m[1]
			if seen[frag] {
				continue
			}
			seen[frag] = true
			totalRefs++
			if !emitted[frag] {
				violations = append(violations,
					df.relPath+": link to configuration#"+frag+
						" does not resolve to any anchor emitted by configuration.astro")
			}
		}
	}
	if totalRefs == 0 {
		t.Fatal("found zero configuration#<fragment> references; the extractor is misconfigured")
	}
	reportViolations(t, "configuration anchor", violations)
}

// reportViolations fails the test with every accumulated violation listed,
// sorted for stable output.
func reportViolations(t *testing.T, kind string, violations []string) {
	t.Helper()
	if len(violations) == 0 {
		return
	}
	sort.Strings(violations)
	t.Errorf("docs drift: %d %s reference(s) that do not exist in the implementation:\n  - %s",
		len(violations), kind, strings.Join(violations, "\n  - "))
}

// conflictMarker matches a merge-conflict marker at the start of a line, in
// any of the styles git writes (the middle "|||||||" line is diff3's).
var conflictMarker = regexp.MustCompile(`(?m)^(<{7}|\|{7}|={7}|>{7})(\s|$)`)

// TestDocsHaveNoConflictMarkers fails when a merge was committed half
// resolved: a marker left in a doc is published as prose.
func TestDocsHaveNoConflictMarkers(t *testing.T) {
	root := repoRoot(t)
	var violations []string
	for _, f := range collectDocs(t, root) {
		for _, loc := range conflictMarker.FindAllStringIndex(f.text, -1) {
			line := strings.Count(f.text[:loc[0]], "\n") + 1
			violations = append(violations, f.relPath+":"+strconv.Itoa(line))
		}
	}
	if len(violations) == 0 {
		return
	}
	sort.Strings(violations)
	t.Errorf("docs contain %d merge-conflict marker(s):\n  - %s", len(violations), strings.Join(violations, "\n  - "))
}
