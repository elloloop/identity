package main

import (
	"go/ast"
	"go/format"
	"go/parser"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/elloloop/identity/internal/identity"
)

// TestIsConditionalAntecedent covers both antecedent shapes of a conditional
// requirement (the value-equality "=" form and the "when X is set" state form),
// and crucially the regression that a consequent var phrased as "X is empty"
// WITHOUT a preceding "when" (the OTLP endpoint check) is NOT mistaken for an
// antecedent — and that the antecedent "...when GATEWAY_TOTP_ENCRYPTION_KEY is
// set" is skipped so only GATEWAY_TOTP_RECOVERY_PEPPER stays required.
func TestIsConditionalAntecedent(t *testing.T) {
	tests := []struct {
		name  string
		val   string
		token string
		want  bool
	}{
		{
			"value-equality antecedent",
			"GATEWAY_JWT_KMS_KEYS is required when GATEWAY_JWT_SIGNER=kms_aws",
			"GATEWAY_JWT_SIGNER", true,
		},
		{
			"value-equality consequent stays required",
			"GATEWAY_JWT_KMS_KEYS is required when GATEWAY_JWT_SIGNER=kms_aws",
			"GATEWAY_JWT_KMS_KEYS", false,
		},
		{
			"when-is-set antecedent is skipped",
			"GATEWAY_TOTP_RECOVERY_PEPPER is required when GATEWAY_TOTP_ENCRYPTION_KEY is set",
			"GATEWAY_TOTP_ENCRYPTION_KEY", true,
		},
		{
			"when-is-set consequent stays required",
			"GATEWAY_TOTP_RECOVERY_PEPPER is required when GATEWAY_TOTP_ENCRYPTION_KEY is set",
			"GATEWAY_TOTP_RECOVERY_PEPPER", false,
		},
		{
			"is-empty without when is a genuine requirement, not an antecedent",
			"config: GATEWAY_JWT_KMS_KEYS is empty",
			"GATEWAY_JWT_KMS_KEYS", false,
		},
		{
			"when-is-empty antecedent is skipped",
			"GATEWAY_X is required when GATEWAY_Y is empty",
			"GATEWAY_Y", true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			idx := strings.Index(tc.val, tc.token)
			if idx < 0 {
				t.Fatalf("token %q not found in %q", tc.token, tc.val)
			}
			loc := []int{idx, idx + len(tc.token)}
			if got := isConditionalAntecedent(tc.val, loc); got != tc.want {
				t.Errorf("isConditionalAntecedent(%q, token=%q) = %v, want %v",
					tc.val, tc.token, got, tc.want)
			}
		})
	}
}

func TestSummarize(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		fieldName string
		want      string
	}{
		{"empty", "", "Foo", ""},
		{"strips leading field name and keeps verb", "Foo is the thing.", "Foo", "is the thing."},
		{
			// The old allowlist missed verbs like "denotes"; the literal
			// field-name strip must handle any opening word.
			name: "non-allowlisted verb does not leak field name",
			raw:  "ConnectPort denotes the listener port. Extra detail.", fieldName: "ConnectPort",
			want: "denotes the listener port.",
		},
		{"keeps only first sentence", "Foo is short. Then more prose follows.", "Foo", "is short."},
		{"strips default parenthetical", "Foo is the pool size (default 25).", "Foo", "is the pool size."},
		{"strips inline gateway token", "Foo holds GATEWAY_BAR config.", "Foo", "holds config."},
		{
			name: "e.g. is not a sentence terminator",
			raw:  "Foo is the URL (e.g. https://x.example.com). Second sentence.", fieldName: "Foo",
			want: `is the URL (e.g. https://x.example.com).`,
		},
		{"comma after field name", "Foo, when true, rejects the request.", "Foo", "when true, rejects the request."},
		{"field name not a prefix is untouched", "When set, gates the flow.", "Foo", "When set, gates the flow."},
		{
			// A gateway token written as "GATEWAY_X=value" expresses a condition
			// and must be KEPT intact, not stripped — otherwise the description
			// trails off at "required when".
			name:      "keeps gateway token assignment as a condition",
			raw:       `JWTKMSKeys is a CSV of "kid=keyARN" entries for the "kms_aws" signer; required when GATEWAY_JWT_SIGNER=kms_aws.`,
			fieldName: "JWTKMSKeys",
			want:      `is a CSV of "kid=keyARN" entries for the "kms_aws" signer; required when GATEWAY_JWT_SIGNER=kms_aws.`,
		},
		{
			// A "required in prod" caveat in the SECOND sentence is security
			// relevant and must survive truncation, not be dropped.
			name:      "preserves required-in-prod second-sentence caveat",
			raw:       "TOTPEncryptionKey is the base64-encoded 32-byte AES-256 key that encrypts TOTP secrets at rest. Throwaway dev key if unset; required in prod.",
			fieldName: "TOTPEncryptionKey",
			want:      "is the base64-encoded 32-byte AES-256 key that encrypts TOTP secrets at rest. Throwaway dev key if unset; required in prod.",
		},
		{
			// An ordinary (non-caveat) second sentence is still dropped.
			name:      "drops non-caveat second sentence",
			raw:       "Foo is the issuer name shown in apps. Some extra prose here.",
			fieldName: "Foo",
			want:      "is the issuer name shown in apps.",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := summarize(tc.raw, tc.fieldName); got != tc.want {
				t.Errorf("summarize(%q, %q) = %q, want %q", tc.raw, tc.fieldName, got, tc.want)
			}
		})
	}
}

func TestFirstSentenceEnd(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want int
	}{
		{"simple", "abc. def", 4},
		{"no terminator", "no terminator here", -1},
		{"bang", "Hello! World", 6},
		{"question", "Really? Yes", 7},
		{"eg abbreviation skipped", "see e.g. foo bar", -1},
		{"ie abbreviation skipped then real end", "x i.e. y. z", 9},
		{"trailing period no space", "ends here.", -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := firstSentenceEnd(tc.in); got != tc.want {
				t.Errorf("firstSentenceEnd(%q) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}
}

func TestFirstSentenceWithCaveat(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"no terminator returns whole", "just one clause here", "just one clause here"},
		{"single sentence", "Only one. ", "Only one."},
		{"drops ordinary second sentence", "First one. Second one.", "First one."},
		{
			"keeps required-in-prod caveat",
			"Key encrypts secrets. Required in prod.",
			"Key encrypts secrets. Required in prod.",
		},
		{
			"keeps required-in-production caveat",
			"Dev key if unset. It is required in production.",
			"Dev key if unset. It is required in production.",
		},
		{
			// "not required" alone (no production requirement) is dropped.
			"drops not-required default explanation",
			"Flag gates the flow. The default is false, not required normally.",
			"Flag gates the flow.",
		},
		{
			// "produces" must not be mistaken for the "prod" caveat word.
			"drops sentence mentioning produces",
			"Queue depth for the flusher. Drops happen when it produces fast.",
			"Queue depth for the flusher.",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := firstSentenceWithCaveat(tc.in); got != tc.want {
				t.Errorf("firstSentenceWithCaveat(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSlugify(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"JWT & tokens", "jwt-and-tokens"},
		{"Passkeys / WebAuthn", "passkeys-webauthn"},
		{"Server & ports", "server-and-ports"},
		{"TOTP / 2FA", "totp-2fa"},
		{"Age gating (COPPA)", "age-gating-coppa"},
		{"Other", "other"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			if got := slugify(tc.in); got != tc.want {
				t.Errorf("slugify(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestCategoryFor(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"GATEWAY_OAUTH_GOOGLE_CLIENT_ID", "OAuth"},
		{"GATEWAY_MICROSOFT_TENANT_ID", "OAuth"},
		{"GATEWAY_PROJECT_SECRETS_KEY", "Projects & tenancy"},
		{"GATEWAY_DISABLE_FIRST_ADMIN_BOOTSTRAP", "Projects & tenancy"},
		{"GATEWAY_MANAGED_ACCOUNTS_ENABLED", "Projects & tenancy"},
		{"GATEWAY_MANAGED_HELP_MAX_PER_TENANT", "Projects & tenancy"},
		{"GATEWAY_MANAGED_HELP_MAX_PER_SOURCE", "Projects & tenancy"},
		{"GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS", "JWT & tokens"},
		{"GATEWAY_TENANT_MEMBERS_PAGE_URL", "Email & branding"},
		{"GATEWAY_JWT_SIGNER", "JWT & tokens"},
		{"GATEWAY_METRICS_PORT", "Server & ports"},
		{"GATEWAY_SMS_TWILIO_FROM", "Phone / SMS verification"},
		{"GATEWAY_TRACE_TRUST_ALL_CALLERS", "OpenTelemetry"},
		{"GATEWAY_SWEEPER_BATCH_SIZE", "Sweeper (GC)"},
		{"GATEWAY_CORS_OWNERS_MAY_CHOOSE_HOST_DEFAULT", "HTTP, CORS & cookies"},
		{"GATEWAY_WAT_UNKNOWN", "Other"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			if got := categoryFor(tc.in); got != tc.want {
				t.Errorf("categoryFor(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func mustParseExpr(t *testing.T, src string) ast.Expr {
	t.Helper()
	e, err := parser.ParseExpr(src)
	if err != nil {
		t.Fatalf("ParseExpr(%q): %v", src, err)
	}
	return e
}

func TestEvalConst(t *testing.T) {
	consts := map[string]ast.Expr{
		"DefaultChildMaxAge": mustParseExpr(t, "12"),
	}
	tests := []struct {
		name    string
		src     string
		wantStr string // constant.Value.String(), or "" for nil
	}{
		{"int literal", "42", "42"},
		{"binary add", "2 + 3", "5"},
		{"shift", "1 << 20", "1048576"},
		{"paren", "(7)", "7"},
		{"bool true", "true", "true"},
		{"const reference", "DefaultChildMaxAge", "12"},
		{"unknown ident", "Nope", ""},
		{"type conversion wrapper", "int64(5)", "5"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := evalConst(mustParseExpr(t, tc.src), consts, map[string]bool{})
			got := ""
			if v != nil {
				got = v.String()
			}
			if got != tc.wantStr {
				t.Errorf("evalConst(%q) = %q, want %q", tc.src, got, tc.wantStr)
			}
		})
	}
}

func TestRenderDefault(t *testing.T) {
	consts := map[string]ast.Expr{
		"DefaultChildMaxAge": mustParseExpr(t, "12"),
		"DefaultScore":       mustParseExpr(t, "0.5"),
	}
	tests := []struct {
		name   string
		src    string
		typ    string
		want   string
		wantOK bool
	}{
		{"integer", "900", "integer", "900", true},
		{"integer shift", "1 << 20", "integer", "1048576", true},
		{"boolean true", "true", "boolean", "true", true},
		{"boolean false", "false", "boolean", "false", true},
		{"string", `"hello"`, "string", "hello", true},
		// An empty string is a default like any other, not a missing one.
		{"empty string", `""`, "string", "", true},
		// 0.1 is not exactly representable as float64; it must still render.
		{"number inexact", "0.1", "number", "0.1", true},
		{"number exact", "0.5", "number", "0.5", true},
		{"number from const", "DefaultScore", "number", "0.5", true},
		{"integer from const", "DefaultChildMaxAge", "integer", "12", true},
		// A default computed at run time has no constant value to show.
		{"computed", "defaultFrom(a, b)", "boolean", "", false},
		{"unknown const", "DeclaredElsewhere", "integer", "", false},
		{"wrong type", `"hello"`, "boolean", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := renderDefault(mustParseExpr(t, tc.src), tc.typ, consts)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("renderDefault(%q, %q) = %q, %v, want %q, %v", tc.src, tc.typ, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// writeConfigPackage writes a config package to a temp dir: config.go with
// the given source, and any other files by name.
func writeConfigPackage(t *testing.T, configSrc string, others map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{configFile: configSrc}
	for name, src := range others {
		files[name] = src
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const testConfigSrc = `package config

type Config struct {
	// Port is the port the server listens on.
	Port int
	// Mode selects how the server runs.
	Mode string
	// Limit bounds the work one caller may ask for.
	Limit int
	// Enabled turns the feature on.
	Enabled bool
}

func load() *Config {
	return &Config{
		Port:    envInt("GATEWAY_PORT", 8080),
		Mode:    strings.ToLower(envStr("GATEWAY_MODE", "")),
		Limit:   envInt("GATEWAY_LIMIT", DefaultLimit),
		Enabled: envBool("GATEWAY_ENABLED", enabledByDefault(envStr("GATEWAY_MODE", ""))),
	}
}
`

// parseConfig names the Config field each variable sets, resolves a default
// declared in another file of the package, and marks a default it cannot
// evaluate as computed rather than as the empty value.
func TestParseConfig_FieldsAndDefaults(t *testing.T) {
	dir := writeConfigPackage(t, testConfigSrc, map[string]string{
		"limits.go":      "package config\n\nconst DefaultLimit = 25\n",
		"limits_test.go": "package config\n\nconst DefaultLimit = 99\n",
	})
	vars, err := parseConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]ConfigVar{}
	for _, v := range vars {
		got[v.Name] = v
	}
	want := map[string]ConfigVar{
		"GATEWAY_PORT":    {Field: "Port", Type: "integer", Default: "8080"},
		"GATEWAY_MODE":    {Field: "Mode", Type: "string", Default: ""},
		"GATEWAY_LIMIT":   {Field: "Limit", Type: "integer", Default: "25"},
		"GATEWAY_ENABLED": {Field: "Enabled", Type: "boolean", Default: "", DefaultComputed: true},
	}
	if len(got) != len(want) {
		t.Fatalf("parsed %d variables, want %d: %+v", len(got), len(want), vars)
	}
	for name, w := range want {
		g := got[name]
		if g.Field != w.Field || g.Type != w.Type || g.Default != w.Default || g.DefaultComputed != w.DefaultComputed {
			t.Errorf("%s = field %q type %q default %q computed %v, want field %q type %q default %q computed %v",
				name, g.Field, g.Type, g.Default, g.DefaultComputed, w.Field, w.Type, w.Default, w.DefaultComputed)
		}
	}
}

// The generated Go carries the DO-NOT-EDIT header tools recognise, is
// gofmt-clean, reads each variable from its own Config field, and leaves out
// the fields at their zero value.
func TestRenderServerSettings(t *testing.T) {
	src, err := renderServerSettings([]ConfigVar{
		{Name: "GATEWAY_ENABLED", Field: "Enabled", Type: "boolean", DefaultComputed: true, Description: "turns it on.", Category: "Other"},
		{Name: "GATEWAY_PORT", Field: "Port", Type: "integer", Default: "8080", Required: true, Description: `is the "port".`, Category: "Server & ports"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := string(src)
	if !regexp.MustCompile(`(?m)^// Code generated .* DO NOT EDIT\.$`).MatchString(got) {
		t.Errorf("no generated-code header in:\n%s", got)
	}
	formatted, err := format.Source(src)
	if err != nil || string(formatted) != got {
		t.Errorf("output is not gofmt-clean (err %v):\n%s", err, got)
	}
	for _, want := range []string{
		"package config",
		"var serverSettingSpecs = []serverSettingSpec{",
		`Name:            "GATEWAY_ENABLED",`,
		"Value:           func(c *Config) any { return c.Enabled },",
		"Type:            SettingTypeBoolean,",
		"DefaultComputed: true,",
		"Value:       func(c *Config) any { return c.Port },",
		`Default:     "8080",`,
		"Required:    true,",
		`Description: "is the \"port\".",`,
		`Category:    "Server & ports",`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "Default:") != 1 || strings.Count(got, "Required:") != 1 {
		t.Errorf("a zero Default or Required was written out:\n%s", got)
	}
}

func TestRenderServerSettings_RefusesWhatItCannotRender(t *testing.T) {
	for name, v := range map[string]ConfigVar{
		"unknown type":  {Name: "GATEWAY_X", Field: "X", Type: "duration"},
		"no field":      {Name: "GATEWAY_X", Field: "", Type: "string"},
		"not a field":   {Name: "GATEWAY_X", Field: "X }; panic(1); func() {", Type: "string"},
		"dotted access": {Name: "GATEWAY_X", Field: "Nested.X", Type: "string"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := renderServerSettings([]ConfigVar{v}); err == nil {
				t.Fatal("rendered without error")
			}
		})
	}
}

// The committed server_settings_gen.go is what this generator makes of the
// committed source, so a variable added or documented without regenerating
// fails here as well as in make docs-gen-check.
func TestGeneratedServerSettingsAreCurrent(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	vars, err := loadConfigVars(root)
	if err != nil {
		t.Fatal(err)
	}
	want, err := renderServerSettings(vars)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, serverSettingsPath))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s is stale: run 'make docs-gen' and commit the result", serverSettingsPath)
	}
	for _, v := range vars {
		if v.DefaultComputed && v.Default != "" {
			t.Errorf("%s: a computed default was rendered as %q", v.Name, v.Default)
		}
	}
}

// A description quoted in the generated file is the scan's own output. Read
// back as a boot-time message, it would mark as required every variable a
// description happens to mention beside the word.
func TestScanRequired_SkipsGeneratedServerSettings(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, configDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const body = "package config\n\nvar _ = \"GATEWAY_FROM_GENERATED is required\"\n"
	if err := os.WriteFile(filepath.Join(dir, serverSettingsFile), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	const handWritten = "package config\n\nvar _ = \"GATEWAY_FROM_SOURCE is required\"\n"
	if err := os.WriteFile(filepath.Join(dir, "validate.go"), []byte(handWritten), 0o600); err != nil {
		t.Fatal(err)
	}
	required, err := scanRequired(root)
	if err != nil {
		t.Fatal(err)
	}
	if required["GATEWAY_FROM_GENERATED"] || !required["GATEWAY_FROM_SOURCE"] {
		t.Fatalf("required = %v, want only GATEWAY_FROM_SOURCE", required)
	}
}

// The settings catalog's descriptions name the server variables a project's
// source can fall back to beside words such as "requires". None of those
// variables is required to boot, so none may be marked required.
func TestScanRequired_HostDefaultVariablesAreOptional(t *testing.T) {
	required, err := scanRequired(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"GATEWAY_OAUTH_ALLOWED_RETURN_URLS",
		"GATEWAY_OAUTH_RETURN_URLS_OWNERS_MAY_CHOOSE_HOST_DEFAULT",
		"GATEWAY_TEMPLATEMSG_OWNERS_MAY_CHOOSE_HOST_DEFAULT",
	} {
		if required[name] {
			t.Errorf("%s is marked required", name)
		}
	}
}

func TestGenerateServices_CoversAllProtoRPCsAndHTTPRoutes(t *testing.T) {
	root := filepath.Join("..", "..")
	got, err := generateServices(root, identity.Asks)
	if err != nil {
		t.Fatalf("generateServices: %v", err)
	}
	if len(got.Services) != 1 || got.Services[0].Name != "IdentityService" {
		t.Fatalf("unexpected services: %+v", got.Services)
	}
	if len(got.Services[0].RPCs) < 200 {
		t.Fatalf("expected full RPC catalog, got %d", len(got.Services[0].RPCs))
	}
	if len(got.HTTPRoutes) < 10 {
		t.Fatalf("expected non-proto HTTP routes, got %d", len(got.HTTPRoutes))
	}
	for _, r := range got.Services[0].RPCs {
		if r.Name == "" || r.Auth == "" || r.Group == "" || r.Request == "" || r.Response == "" {
			t.Fatalf("incomplete RPC doc entry: %+v", r)
		}
	}
}

// TestServicesKnowWhoMayCall holds the reference to the table that the server itself asks before each call: every call is
// in it with what its own row asks, and a call without a row stops the generator.
func TestServicesKnowWhoMayCall(t *testing.T) {
	root := filepath.Join("..", "..")
	got, err := generateServices(root, identity.Asks)
	if err != nil {
		t.Fatal(err)
	}
	calls := got.Services[0].RPCs
	if len(calls) != len(identity.Asks) {
		t.Errorf("the reference has %d calls and the table %d", len(calls), len(identity.Asks))
	}
	for _, call := range calls {
		rule := identity.Asks[call.Name]
		who, err := whoMayMake(call.Name, rule)
		if err != nil {
			t.Error(err)
		}
		if call.Asks != string(rule.Ask) || call.Auth != who || call.RunsAs != rule.As {
			t.Errorf("%s is listed as asking %q (%s) and running as %q; its row says %+v", call.Name, call.Asks, call.Auth, call.RunsAs, rule)
		}
	}

	asks := maps.Clone(identity.Asks)
	delete(asks, "StartProof")
	if _, err := generateServices(root, asks); err == nil || !strings.Contains(err.Error(), "StartProof") {
		t.Errorf("a call without a row gave %v", err)
	}
}

func TestClassifyRPCAuth(t *testing.T) {
	for _, c := range []struct {
		rule identity.Rule
		want string
	}{
		{identity.Rule{Ask: identity.AskNothing}, "Anybody. The call is public, or carries its own proof."},
		{identity.Rule{Ask: identity.AskNothing, Ticket: "enrolment"}, "Anybody. The call is public, or carries its own proof. Or an enrolment ticket."},
		{identity.Rule{Ask: identity.AskSession}, "Anybody signed in."},
		{identity.Rule{Ask: identity.AskTenant}, "Anybody with a place in the tenant."},
		{
			identity.Rule{Ask: identity.AskTenant, Role: "admin", Duty: "domains", Recent: true, Staff: true},
			"An admin or owner of the tenant. An admin with duties needs the domains duty. A person needs two steps proved a short while ago. The product's staff may too.",
		},
		{identity.Rule{Ask: identity.AskTenant, Role: "owner", Human: true}, "An owner of the tenant. No non-human identity may."},
		{identity.Rule{Ask: identity.AskItsOwner}, "Whoever owns the non-human identity."},
		{identity.Rule{Ask: identity.AskOwnSpace, NoChild: true}, "Somebody signed in, for their own account. Not an account in a guardian's care."},
		{identity.Rule{Ask: identity.AskOwnSpaceRecent}, "Somebody signed in who proved a way of theirs a short while ago."},
		{identity.Rule{Ask: identity.AskProject, ProjectRole: "owner"}, "The owner of the project."},
		{
			identity.Rule{Ask: identity.AskProject, ProjectRole: "admin", Credential: "directory_reader"},
			"An admin or the owner of the project. Or the project's directory_reader credential.",
		},
		{identity.Rule{Ask: identity.AskOperator}, "The staff who run the server."},
	} {
		got, err := whoMayMake("AnyCall", c.rule)
		if err != nil || got != c.want {
			t.Errorf("%+v is said as %q (%v), want %q", c.rule, got, err, c.want)
		}
	}
	if got, err := whoMayMake("NewCall", identity.Rule{Ask: "somebody"}); err == nil || !strings.Contains(err.Error(), "NewCall") {
		t.Errorf("a kind of asking without words gave %q, %v", got, err)
	}
}

func TestClassifyRPCGroup(t *testing.T) {
	under, older := map[string][]string{}, 0
	for name, rule := range identity.Asks {
		group, err := groupOf(name, rule)
		if err != nil {
			t.Error(err)
			continue
		}
		under[group] = append(under[group], name)
		if rule.As != "" {
			older++
		}
	}
	for _, group := range callGroups {
		if len(under[group.name]) == 0 {
			t.Errorf("no call stands under %q", group.name)
		}
	}
	if older == 0 || len(under[olderCallsGroup]) != older {
		t.Errorf("%d of the %d older calls stand together", len(under[olderCallsGroup]), older)
	}
	if last := callGroups[len(callGroups)-1].name; last != olderCallsGroup {
		t.Errorf("the last heading is %q", last)
	}

	for name, want := range map[string]string{
		"AdminCreateTenant":             staffCallsGroup,
		"CreateProjectNonHumanIdentity": "Non-human identities",
		"GetQrLoginSession":             "Signing in and signing up",
		"ListProjectPrograms":           "Programs that act for a person",
		"SendProjectUserPasswordReset":  "Projects",
		"UpsertProjectConfig":           staffCallsGroup,
	} {
		if got, err := groupOf(name, identity.Asks[name]); err != nil || got != want {
			t.Errorf("%s stands under %q (%v), want %q", name, got, err, want)
		}
	}
	for name, want := range map[string]string{"Frobnicate": "no heading", "EndSurfaceSession": "two headings"} {
		if got, err := groupOf(name, identity.Rule{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s stands under %q (%v), want it to stop the generator: %s", name, got, err, want)
		}
	}
}

func TestTheReferenceHasTheAddressesOfPrograms(t *testing.T) {
	types := filepath.Join("..", "..", "internal", "grant", "types.go")
	routes, err := programRoutes(types)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, route := range routes {
		if route.Surface != "Programs" {
			t.Errorf("%s is listed under %q", route.Path, route.Surface)
		}
		paths = append(paths, route.Path)
	}
	want := []string{
		"/.well-known/oauth-authorization-server", "/oauth/register", "/oauth/authorize", "/oauth/device_authorization",
		"/oauth/token", "/oauth/introspect", "/oauth/revoke", "/oauth/consent", "/oauth/device",
	}
	if strings.Join(paths, " ") != strings.Join(want, " ") {
		t.Errorf("the reference has %v, want %v", paths, want)
	}

	source, err := os.ReadFile(types)
	if err != nil {
		t.Fatal(err)
	}
	without := filepath.Join(t.TempDir(), "types.go")
	if err := os.WriteFile(without, []byte(strings.Replace(string(source), "MetadataPath", "movedPath", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := programRoutes(without); err == nil || !strings.Contains(err.Error(), "MetadataPath") {
		t.Errorf("an address that is gone gave %v", err)
	}
}
