package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	hostconfig "github.com/elloloop/identity/internal/config"
)

func mustCatalog(t *testing.T) *ProjectSettingsCatalog {
	t.Helper()
	catalog, err := projectSettingsCatalog()
	if err != nil {
		t.Fatalf("the project settings catalog does not build: %v", err)
	}
	return catalog
}

// ── Single source of truth: the config's own types ───────────────────────

// Every leaf, section and free-keyed object of ProjectConfig is described,
// and nothing is described that the config does not have. Adding a config
// field fails here until someone says what it is.
func TestProjectSettingsCatalog_DescribesTheConfigExactly(t *testing.T) {
	t.Parallel()
	shape, err := reflectSettings(reflect.TypeFor[ProjectConfig]())
	if err != nil {
		t.Fatal(err)
	}
	settings := projectSettingMetadata()

	var leaves []string
	for _, leaf := range shape.leaves {
		leaves = append(leaves, leaf.path)
		if _, ok := settings[leaf.path]; !ok {
			t.Errorf("config field %q has no entry in projectSettingMetadata", leaf.path)
		}
	}
	for path := range settings {
		if !slices.Contains(leaves, path) {
			t.Errorf("projectSettingMetadata describes %q, which is not a config field", path)
		}
	}
	for _, section := range shape.sections {
		if _, ok := projectSectionDescriptions[section]; !ok {
			t.Errorf("config section %q has no entry in projectSectionDescriptions", section)
		}
	}
	for section := range projectSectionDescriptions {
		if !slices.Contains(shape.sections, section) {
			t.Errorf("projectSectionDescriptions describes %q, which is not a config section", section)
		}
	}
	for _, key := range shape.keys {
		if _, ok := projectSettingKeyMetadata[key]; !ok {
			t.Errorf("the keys of %q have no entry in projectSettingKeyMetadata", key)
		}
	}
	for key := range projectSettingKeyMetadata {
		if !slices.Contains(shape.keys, key) {
			t.Errorf("projectSettingKeyMetadata describes %q, which is not a free-keyed object of the config", key)
		}
	}

	catalog := mustCatalog(t)
	if len(catalog.Settings) != len(shape.leaves) || len(catalog.Sections) != len(shape.sections) {
		t.Fatalf("catalog holds %d settings in %d sections, the config %d in %d",
			len(catalog.Settings), len(catalog.Sections), len(shape.leaves), len(shape.sections))
	}
}

// The reflected paths are the keys encoding/json reads: a config holding
// every setting of the catalog decodes with no unknown field, and a path the
// catalog does not have is refused by the same decoder.
func TestProjectSettingsCatalog_PathsAreTheKeysTheDecoderReads(t *testing.T) {
	t.Parallel()
	for _, s := range mustCatalog(t).Settings {
		config := configWith(t, emptyJSONObject, s, typedValue(s))
		dec := json.NewDecoder(strings.NewReader(config))
		dec.DisallowUnknownFields()
		var cfg ProjectConfig
		if err := dec.Decode(&cfg); err != nil {
			t.Errorf("%s: %s does not decode: %v", s.Path, config, err)
		}
	}
	dec := json.NewDecoder(strings.NewReader(`{"access":{"no_such_setting":true}}`))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ProjectConfig{}); err == nil {
		t.Fatal("a key outside the catalog decoded as a known field")
	}
}

// reflectSettings reads kinds from Go types and paths from json tags.
func TestReflectSettings_Shape(t *testing.T) {
	t.Parallel()
	type inner struct {
		Flag  bool     `json:"flag"`
		Count int64    `json:"count,omitempty"`
		Names []string `json:"names"`
	}
	type config struct {
		Plain    string                      `json:"plain"`
		Optional *bool                       `json:"optional,omitempty"`
		Block    *inner                      `json:"block,omitempty"`
		ByKey    map[string]inner            `json:"by_key"`
		Nested   map[string]map[string]inner `json:"nested"`
	}
	shape, err := reflectSettings(reflect.TypeFor[config]())
	if err != nil {
		t.Fatal(err)
	}
	wantLeaves := []reflectedSetting{
		{"plain", SettingKindString},
		{"optional", SettingKindBoolean},
		{"block.flag", SettingKindBoolean},
		{"block.count", SettingKindInteger},
		{"block.names", SettingKindStringList},
		{"by_key.*.flag", SettingKindBoolean},
		{"by_key.*.count", SettingKindInteger},
		{"by_key.*.names", SettingKindStringList},
		{"nested.*.*.flag", SettingKindBoolean},
		{"nested.*.*.count", SettingKindInteger},
		{"nested.*.*.names", SettingKindStringList},
	}
	if !slices.Equal(shape.leaves, wantLeaves) {
		t.Errorf("leaves = %v, want %v", shape.leaves, wantLeaves)
	}
	if want := []string{"plain", "optional", "block", "by_key", "nested"}; !slices.Equal(shape.sections, want) {
		t.Errorf("sections = %v, want %v", shape.sections, want)
	}
	if want := []string{"by_key.*", "nested.*", "nested.*.*"}; !slices.Equal(shape.keys, want) {
		t.Errorf("keys = %v, want %v", shape.keys, want)
	}
}

// selfDecoding is a config type with its own JSON decoder, which may read
// any shape at all.
type selfDecoding struct {
	Value string `json:"value"`
}

func (s *selfDecoding) UnmarshalJSON([]byte) error { return nil }

// A type whose JSON its Go type cannot vouch for stops the catalog being
// built, instead of being described wrongly.
func TestReflectSettings_RefusesWhatItCannotDescribe(t *testing.T) {
	t.Parallel()
	for name, config := range map[string]any{
		"a type that decodes itself": struct {
			Custom selfDecoding `json:"custom"`
		}{},
		"a pointer to one": struct {
			Custom *selfDecoding `json:"custom"`
		}{},
		"a number with a fraction": struct {
			Ratio float64 `json:"ratio"`
		}{},
		"a list of numbers": struct {
			Ports []int `json:"ports"`
		}{},
		"a map keyed by a number": struct {
			ByID map[int]string `json:"by_id"`
		}{},
		"an untagged field": struct {
			Untagged string
		}{},
		"a field json skips": struct {
			Skipped string `json:"-"`
		}{},
		"an untagged nested field": struct {
			Block struct{ Untagged bool } `json:"block"`
		}{},
		"a value that is not a struct": "",
	} {
		t.Run(name, func(t *testing.T) {
			if shape, err := reflectSettings(reflect.TypeOf(config)); err == nil {
				t.Fatalf("described as %+v", shape)
			}
		})
	}
}

// ProjectOAuthHosts is listed as decoding into the shape its type declares.
// This holds it to that: what its decoder reads is what the default decoder
// would read from the same type, for the provider keys the catalog allows.
func TestProjectOAuthHosts_DecodesAsItsTypeDeclares(t *testing.T) {
	t.Parallel()
	entries := map[string]map[string]ProjectOAuthHostClient{"signin.example.com": {}}
	for _, provider := range oauthProviderKeys {
		entries["signin.example.com"][provider] = ProjectOAuthHostClient{ClientID: "id-" + provider, ClientSecretEnc: "enc-" + provider}
	}
	encoded, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	var custom ProjectOAuthHosts
	if err := json.Unmarshal(encoded, &custom); err != nil {
		t.Fatal(err)
	}
	var declared map[string]map[string]ProjectOAuthHostClient
	if err := json.Unmarshal(encoded, &declared); err != nil {
		t.Fatal(err)
	}
	for host, clients := range declared {
		if !reflect.DeepEqual(map[string]ProjectOAuthHostClient(custom[host]), clients) {
			t.Errorf("host %s: decoder read %+v, the declared type reads %+v", host, custom[host], clients)
		}
	}
	if len(custom) != len(declared) {
		t.Errorf("decoder read %d hosts, the declared type %d", len(custom), len(declared))
	}
}

// The builder refuses a description table that does not match the config,
// in either direction, for settings, sections and keys alike.
func TestBuildProjectSettingsCatalog_RefusesAMismatch(t *testing.T) {
	t.Parallel()
	type config struct {
		Block struct {
			Flag bool `json:"flag"`
		} `json:"block"`
		ByKey map[string]struct {
			Name string `json:"name"`
		} `json:"by_key"`
	}
	sections := map[string]string{"block": "A block.", "by_key": "Things by key."}
	settings := map[string]projectSettingMeta{"block.flag": {description: "A flag."}, "by_key.*.name": {description: "A name."}}
	keys := map[string]projectSettingKeyMeta{"by_key.*": {description: "A key."}}

	if _, err := buildProjectSettingsCatalog(reflect.TypeFor[config](), sections, settings, keys); err != nil {
		t.Fatalf("matching tables: %v", err)
	}

	without := func(m map[string]projectSettingMeta, key string) map[string]projectSettingMeta {
		out := map[string]projectSettingMeta{}
		for k, v := range m {
			if k != key {
				out[k] = v
			}
		}
		return out
	}
	extraSetting := without(settings, "")
	extraSetting["block.gone"] = projectSettingMeta{description: "Removed."}

	for name, tc := range map[string]struct {
		sections map[string]string
		settings map[string]projectSettingMeta
		keys     map[string]projectSettingKeyMeta
	}{
		"a setting nobody described":       {sections, without(settings, "block.flag"), keys},
		"a described setting that is gone": {sections, extraSetting, keys},
		"a section nobody described":       {map[string]string{"block": "A block."}, settings, keys},
		"a described section that is gone": {map[string]string{"block": "A block.", "by_key": "Things.", "gone": "Removed."}, settings, keys},
		"a key set nobody described":       {sections, settings, map[string]projectSettingKeyMeta{}},
		"a described key set that is gone": {sections, settings, map[string]projectSettingKeyMeta{"by_key.*": {}, "gone.*": {}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := buildProjectSettingsCatalog(reflect.TypeFor[config](), tc.sections, tc.settings, tc.keys); err == nil {
				t.Fatal("the catalog was built")
			}
		})
	}
}

// ── What the catalog says, held to what the validators do ────────────────

// sampleKeys stands in for each "*" of a path when a test builds a config.
var sampleKeys = map[string]string{
	"oauth.hosts.*":              "signin.example.com",
	"oauth.hosts.*.*":            oauthProviderGoogle,
	"products.*":                 "acme",
	"jurisdictions.thresholds.*": "IN",
}

// settingContexts gives, by path prefix, the smallest config in which a valid
// value of a setting under that prefix makes a valid config: the sibling
// fields the validators want beside it. The first matching prefix is used.
var settingContexts = []struct{ prefix, config string }{
	{"access.allowed_", `{"access":{"mode":"allowlist"}}`},
	{"access.blocked_domains", `{"access":{"mode":"open"}}`},
	{"access.exempt_emails", `{"access":{"mode":"open","block_public_email_domains":true}}`},
	{"oauth.google.", `{"oauth":{"google":{"client_id":"id","client_secret_enc":"enc"}}}`},
	{"oauth.microsoft.", `{"oauth":{"microsoft":{"client_id":"id","client_secret_enc":"enc"}}}`},
	{"oauth.apple.", `{"oauth":{"apple":{"client_id":"id","team_id":"team","key_id":"key","private_key_enc":"enc"}}}`},
	{"oauth.github.", `{"oauth":{"github":{"client_id":"id","client_secret_enc":"enc"}}}`},
	{"oauth.oidc.", `{"oauth":{"oidc":{"client_id":"id","client_secret_enc":"enc","issuer":"https://idp.example.com"}}}`},
	{"oauth.hosts.", `{"oauth":{"hosts":{"signin.example.com":{"google":{"client_id":"id","client_secret_enc":"enc"}}}}}`},
	{"assurance.ios.", `{"assurance":{"ios":{"team_id":"TEAM","bundle_id":"com.example.app"}}}`},
	{"assurance.android.", `{"assurance":{"android":{"package_name":"com.example.app","cert_sha256_digests":["digest"],"service_account_key_enc":"enc"}}}`},
	{"phone.reassign_after_seconds", `{"phone":{"unique":true}}`},
	{"phone.channels", `{"phone":{"message_template":"sign_in_code"}}`},
	{"phone.whatsapp.source", `{"phone":{"whatsapp":{"phone_number_id":"1","access_token_enc":"enc"}}}`},
	{"email_delivery.", `{"email_delivery":{"smtp":{"host":"smtp.example.com","port":587,"username":"mailer","from":"no-reply@example.com","password_enc":"enc"}}}`},
	{"phone.sms.source", `{"phone":{"sms":{"provider":"twilio","twilio":{"account_sid":"` + testTwilioSID + `","from":"+14155550000","auth_token_enc":"enc"}}}}`},
	{"assurance.web.source", `{"assurance":{"web":{"provider":"turnstile","site_key":"site-key","secret_enc":"enc"}}}`},
	{"assurance.web.score_threshold_percent", `{"assurance":{"web":{"provider":"recaptcha_v3"}}}`},
	{"idv.source", `{"idv":{"provider":"azure","azure":{"endpoint":"https://acme.cognitiveservices.azure.com","key_enc":"enc"}}}`},
	{"return_urls.source", `{"return_urls":{"allowed":["https://app.example.com"]}}`},
	// key_source project needs the key it names.
	{"saml_idp.key_source", `{"saml_idp":{"signing_key_enc":"enc"}}`},
	// Any child_max_age the validators take is below this adult_age.
	{"jurisdictions.thresholds.*.child_max_age", `{"jurisdictions":{"thresholds":{"IN":{"adult_age":200}}}}`},
}

// settingContext is the config a test sets value into for the setting at path.
func settingContext(path string, value any) string {
	// allowlist is the one mode that wants entries; every other refuses them.
	if path == "access.mode" && value == AccessModeAllowlist {
		return `{"access":{"allowed_domains":["example.com"]}}`
	}
	// Implicit TLS is for the one port it is spoken on.
	if path == "email_delivery.smtp.tls_mode" && value == SMTPTLSModeImplicit {
		return `{"email_delivery":{"smtp":{"host":"smtp.example.com","port":465,"username":"mailer","from":"no-reply@example.com","password_enc":"enc"}}}`
	}
	for _, c := range settingContexts {
		if strings.HasPrefix(path, c.prefix) {
			return c.config
		}
	}
	return emptyJSONObject
}

// configWith returns base with the setting s set to value, each "*" of its
// path standing for that key's sampleKeys entry.
func configWith(t *testing.T, base string, s ProjectSetting, value any) string {
	t.Helper()
	var config map[string]any
	if err := json.Unmarshal([]byte(base), &config); err != nil {
		t.Fatalf("%s: context %s: %v", s.Path, base, err)
	}
	segments := strings.Split(s.Path, settingPathSeparator)
	at := config
	for i, segment := range segments {
		if segment == settingPathAnyKey {
			key, ok := sampleKeys[strings.Join(segments[:i+1], settingPathSeparator)]
			if !ok {
				t.Fatalf("%s: sampleKeys has no key for %q", s.Path, strings.Join(segments[:i+1], settingPathSeparator))
			}
			segment = key
		}
		if i == len(segments)-1 {
			at[segment] = value
			break
		}
		next, ok := at[segment].(map[string]any)
		if !ok {
			next = map[string]any{}
			at[segment] = next
		}
		at = next
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// inContext is configWith over the setting's own context.
func inContext(t *testing.T, s ProjectSetting, value any) string {
	t.Helper()
	return configWith(t, settingContext(s.Path, value), s, value)
}

// asValue wraps one string as the setting's value: itself, or a one-element
// list for a list setting.
func asValue(s ProjectSetting, element string) any {
	if s.Kind == SettingKindStringList {
		return []string{element}
	}
	return element
}

// typedValue is a value of the setting's JSON type, valid or not.
func typedValue(s ProjectSetting) any {
	switch s.Kind {
	case SettingKindBoolean:
		return true
	case SettingKindInteger:
		return 1
	case SettingKindStringList:
		return []string{"x"}
	default:
		return "x"
	}
}

// Every value the catalog allows is one the parser takes, and a value
// outside the set is refused.
func TestProjectSettingsCatalog_AllowedValuesAreWhatTheParserTakes(t *testing.T) {
	t.Parallel()
	const outside = "not-an-allowed-value"
	checked := 0
	for _, s := range mustCatalog(t).Settings {
		if len(s.AllowedValues) == 0 {
			continue
		}
		checked++
		for _, allowed := range s.AllowedValues {
			config := inContext(t, s, asValue(s, allowed))
			if _, err := ParseProjectConfig(config); err != nil {
				t.Errorf("%s: allowed value %q refused in %s: %v", s.Path, allowed, config, err)
			}
		}
		if slices.Contains(s.AllowedValues, outside) {
			t.Fatalf("%s: %q is allowed, pick another value for this test", s.Path, outside)
		}
		config := inContext(t, s, asValue(s, outside))
		if _, err := ParseProjectConfig(config); err == nil {
			t.Errorf("%s: %q is outside the allowed values but %s parsed", s.Path, outside, config)
		}
	}
	if checked == 0 {
		t.Fatal("no setting has allowed values")
	}
}

// The provider keys under a callback host are the one closed set of keys.
// Each is read, and a key outside the set is not: the decoder drops it.
func TestProjectSettingsCatalog_AllowedKeysAreWhatTheParserReads(t *testing.T) {
	t.Parallel()
	const host, keyPath, outside = "signin.example.com", "oauth.hosts.*.*", "not-a-provider"
	for path, meta := range projectSettingKeyMetadata {
		if (len(meta.allowedValues) > 0) != (path == keyPath) {
			t.Fatalf("%s: this test covers the allowed keys of %s alone; cover this key set too", path, keyPath)
		}
	}
	parseWith := func(provider string) (ProjectConfig, error) {
		client := map[string]string{"client_id": "id"}
		// Apple's key signs for every client of its team, so its host client
		// takes no secret; every other provider's needs one.
		if provider != oauthProviderApple {
			client["client_secret_enc"] = "enc"
		}
		encoded, err := json.Marshal(map[string]any{"oauth": map[string]any{"hosts": map[string]any{host: map[string]any{provider: client}}}})
		if err != nil {
			t.Fatal(err)
		}
		return ParseProjectConfig(string(encoded))
	}
	for _, provider := range projectSettingKeyMetadata[keyPath].allowedValues {
		cfg, err := parseWith(provider)
		if err != nil {
			t.Errorf("allowed key %q refused: %v", provider, err)
			continue
		}
		if _, read := cfg.OAuth.Hosts[host][provider]; !read {
			t.Errorf("allowed key %q was not read", provider)
		}
	}
	cfg, err := parseWith(outside)
	if err != nil {
		t.Fatalf("a key outside the set stops the config loading: %v", err)
	}
	if len(cfg.OAuth.Hosts[host]) != 0 {
		t.Errorf("a key outside the set was read: %+v", cfg.OAuth.Hosts[host])
	}
}

// A bounded integer takes its bounds and refuses the value just past each.
func TestProjectSettingsCatalog_BoundsAreWhatTheParserEnforces(t *testing.T) {
	t.Parallel()
	checked := 0
	for _, s := range mustCatalog(t).Settings {
		parses := func(v int64) bool {
			_, err := ParseProjectConfig(inContext(t, s, v))
			return err == nil
		}
		if s.Minimum != nil {
			checked++
			if !parses(*s.Minimum) {
				t.Errorf("%s: minimum %d is refused", s.Path, *s.Minimum)
			}
			if parses(*s.Minimum - 1) {
				t.Errorf("%s: %d, below the minimum, is taken", s.Path, *s.Minimum-1)
			}
		}
		if s.Maximum != nil {
			checked++
			if !parses(*s.Maximum) {
				t.Errorf("%s: maximum %d is refused", s.Path, *s.Maximum)
			}
			if parses(*s.Maximum + 1) {
				t.Errorf("%s: %d, above the maximum, is taken", s.Path, *s.Maximum+1)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no setting has a bound")
	}
}

// A string with a length bound takes exactly that many bytes and no more.
func TestProjectSettingsCatalog_MaxLengthIsWhatTheParserEnforces(t *testing.T) {
	t.Parallel()
	checked := 0
	for _, s := range mustCatalog(t).Settings {
		if s.MaxLength == 0 {
			continue
		}
		checked++
		atLimit := valueOfLength(s, int(s.MaxLength))
		if _, err := ParseProjectConfig(inContext(t, s, atLimit)); err != nil {
			t.Errorf("%s: %d bytes refused: %v", s.Path, s.MaxLength, err)
		}
		if _, err := ParseProjectConfig(inContext(t, s, atLimit+"a")); err == nil {
			t.Errorf("%s: %d bytes taken, one over the limit", s.Path, s.MaxLength+1)
		}
	}
	if checked == 0 {
		t.Fatal("no setting has a length bound")
	}
}

// valueOfLength is a value of exactly n bytes that has the shape setting s
// requires: a URL is padded in its path, any other string is all "a".
func valueOfLength(s ProjectSetting, n int) string {
	if s.Format != SettingFormatHTTPSURL {
		return strings.Repeat("a", n)
	}
	const prefix = "https://example.com/"
	return prefix + strings.Repeat("a", n-len(prefix))
}

// formatSamples is, for each format, a value that has the shape and one that
// does not.
var formatSamples = map[SettingFormat]struct{ good, bad string }{
	SettingFormatEmail:       {"human@example.com", "not an email"},
	SettingFormatDomain:      {"example.com", "https://example.com/path"},
	SettingFormatHostname:    {"signin.example.com", "https://signin.example.com/path"},
	SettingFormatOrigin:      {"https://app.example.com", "https://app.example.com/path"},
	SettingFormatURL:         {"http://app.example.com", "app.example.com"},
	SettingFormatHTTPSURL:    {"https://cdn.example.com/logo.png", "http://cdn.example.com/logo.png"},
	SettingFormatCallingCode: {"44", "+44"},
	SettingFormatUUID:        {"11111111-2222-3333-4444-555555555555", "example.com"},
}

// allSettingFormats are the formats a setting can declare.
var allSettingFormats = []SettingFormat{
	SettingFormatEmail, SettingFormatDomain, SettingFormatHostname, SettingFormatOrigin,
	SettingFormatURL, SettingFormatHTTPSURL, SettingFormatCallingCode, SettingFormatUUID,
}

// A format is a shape the write path checks: a value that has it is stored,
// one that does not is refused. Every format is checked on every setting and
// key that declares it, and none is declared by nothing.
func TestProjectSettingsCatalog_FormatsAreWhatTheWritePathEnforces(t *testing.T) {
	t.Parallel()
	used := map[SettingFormat]bool{}
	for _, s := range mustCatalog(t).Settings {
		if s.Format == SettingFormatNone {
			continue
		}
		used[s.Format] = true
		sample, ok := formatSamples[s.Format]
		if !ok {
			t.Fatalf("%s: format %d has no samples", s.Path, s.Format)
		}
		if err := validateProjectConfigWithin("{}", inContext(t, s, asValue(s, sample.good)), HostBounds{}); err != nil {
			t.Errorf("%s: %q refused: %v", s.Path, sample.good, err)
		}
		if err := validateProjectConfigWithin("{}", inContext(t, s, asValue(s, sample.bad)), HostBounds{}); err == nil {
			t.Errorf("%s: %q taken, which does not have the format", s.Path, sample.bad)
		}
	}

	// A key's format is checked by writing a setting under that key.
	for keyPath, meta := range projectSettingKeyMetadata {
		if meta.format == SettingFormatNone {
			continue
		}
		used[meta.format] = true
		sample := formatSamples[meta.format]
		for key, want := range map[string]bool{sample.good: true, sample.bad: false} {
			config := configUnderKey(t, keyPath, key)
			if err := validateProjectConfigWithin("{}", config, HostBounds{}); (err == nil) != want {
				t.Errorf("%s: key %q in %s: err = %v, want accepted = %v", keyPath, key, config, err, want)
			}
		}
	}

	for _, format := range allSettingFormats {
		if !used[format] {
			t.Errorf("format %d is declared by no setting or key", format)
		}
		if _, ok := formatSamples[format]; !ok {
			t.Errorf("format %d has no samples", format)
		}
	}
}

// configUnderKey is a config with one valid entry under key at keyPath.
func configUnderKey(t *testing.T, keyPath, key string) string {
	t.Helper()
	entries := map[string]string{
		"oauth.hosts.*": `{"google":{"client_id":"id","client_secret_enc":"enc"}}`,
	}
	entry, ok := entries[keyPath]
	if !ok {
		t.Fatalf("%s: configUnderKey has no entry to put under this key", keyPath)
	}
	segments := strings.Split(strings.TrimSuffix(keyPath, settingPathSeparator+settingPathAnyKey), settingPathSeparator)
	config := fmt.Sprintf("{%s:%s}", strconv.Quote(key), entry)
	for i := len(segments) - 1; i >= 0; i-- {
		config = fmt.Sprintf("{%s:%s}", strconv.Quote(segments[i]), config)
	}
	return config
}

// consoleAdmissions is the admission methods c admits, in the order the code
// lists them.
func consoleAdmissions(c ProjectConsoleConfig) []string {
	var admitted []string
	for _, method := range ownerAdmissionMethods {
		if c.admits(method) {
			admitted = append(admitted, method)
		}
	}
	return admitted
}

// consoleIntegrations is the integrations c lets owners change.
func consoleIntegrations(c ProjectConsoleConfig) []string {
	return slices.DeleteFunc(slices.Clone(ownerIntegrations), func(integration string) bool {
		return !c.allowsIntegration(integration)
	})
}

// The default the catalog states for a setting is the value the code falls
// back to when the key is absent.
func TestProjectSettingsCatalog_DefaultsAreWhatTheCodeUses(t *testing.T) {
	t.Parallel()
	seconds := func(d time.Duration) string { return strconv.FormatInt(int64(d/time.Second), 10) }
	list := func(values []string) string {
		encoded, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	inForce := map[string]string{
		"accounts.email_signup":                  strconv.Quote(ProjectAccountsConfig{}.emailSignup()),
		"accounts.username_signup":               strconv.Quote(ProjectAccountsConfig{}.usernameSignup()),
		"recovery_emails.max":                    strconv.Itoa(ProjectRecoveryEmailsConfig{}.max()),
		"recovery_emails.reauth_max_age_seconds": seconds(ProjectRecoveryEmailsConfig{}.reauthMaxAge()),
		"recovery_emails.hold_seconds":           seconds(ProjectRecoveryEmailsConfig{}.hold()),
		"phone.channels":                         list(ProjectPhoneConfig{}.channels()),
		"phone.enabled":                          jsonNull,
		"phone.whatsapp.source":                  strconv.Quote(ProjectPhoneWhatsAppConfig{}.source()),
		"email_delivery.source":                  strconv.Quote(ProjectEmailDeliveryConfig{}.source()),
		"email_delivery.smtp.tls_mode":           strconv.Quote(ProjectSMTPConfig{}.tlsMode()),
		"phone.sms.source":                       strconv.Quote(ProjectPhoneSMSConfig{}.source()),
		"assurance.web.source":                   strconv.Quote(ProjectAssuranceWeb{}.source()),
		"assurance.web.score_threshold_percent":  strconv.Itoa(int(ProjectAssuranceWeb{}.scoreThreshold() * percentOfOne)),
		"branding.source":                        strconv.Quote(ProjectBrandingConfig{}.source()),
		"return_urls.source":                     strconv.Quote(ProjectReturnURLsConfig{}.source()),
		"saml_idp.key_source":                    strconv.Quote(IntegrationSourceNone),
		"links.source":                           strconv.Quote(ProjectLinksConfig{}.source()),
		"assurance.ios.env":                      strconv.Quote(assuranceIOSEnvs[0]),
		"idv.required_source":                    strconv.Quote(ProjectIDVConfig{}.requiredSource()),
		"idv.source":                             strconv.Quote(ProjectIDVConfig{}.providerSource(nil, "acme")),

		"non_human_identities.who_may_create":                    strconv.Quote(ProjectNonHumanIdentitiesConfig{}.whoMayCreate()),
		"non_human_identities.max_per_owner":                     strconv.Itoa(ProjectNonHumanIdentitiesConfig{}.maxPerOwner()),
		"non_human_identities.key_max_lifetime_days":             strconv.FormatInt(int64(ProjectNonHumanIdentitiesConfig{}.keyMaxLifetime()/(24*time.Hour)), 10),
		"non_human_identities.self_rotation":                     strconv.FormatBool(ProjectNonHumanIdentitiesConfig{}.selfRotation()),
		"non_human_identities.rotation_overlap_hours":            strconv.FormatInt(int64(ProjectNonHumanIdentitiesConfig{}.rotationOverlap()/time.Hour), 10),
		"non_human_identities.enrollment_reauth_max_age_seconds": seconds(ProjectNonHumanIdentitiesConfig{}.enrollmentReauthMaxAge()),
		"non_human_identities.delegation_reauth_max_age_seconds": seconds(ProjectNonHumanIdentitiesConfig{}.delegationReauthMaxAge()),
		"non_human_identities.access_token_seconds":              seconds(ProjectNonHumanIdentitiesConfig{}.accessTokenLifetime()),
		"non_human_identities.dormant_suspend_days":              strconv.FormatInt(int64(ProjectNonHumanIdentitiesConfig{}.sweepPolicy().Dormant/(24*time.Hour)), 10),
		"non_human_identities.orphan_grace_days":                 strconv.FormatInt(int64(ProjectNonHumanIdentitiesConfig{}.sweepPolicy().OrphanGrace/(24*time.Hour)), 10),

		"oidc_provider.sign_in_max_age_seconds":  seconds(ProjectOIDCProviderConfig{}.signInMaxAge()),
		"oidc_provider.max_access_token_seconds": strconv.FormatInt(ProjectOIDCProviderConfig{}.maxAccessTokenSeconds(), 10),

		"console.max_projects_per_account":         strconv.Itoa(ProjectConsoleConfig{}.maxProjectsPerAccount()),
		"console.reauthentication_max_age_seconds": seconds(ProjectConsoleConfig{}.reauthenticationMaxAge()),
		"console.owner_admission":                  list(consoleAdmissions(ProjectConsoleConfig{})),
		"console.owner_user_actions":               list(ProjectConsoleConfig{}.allowedUserActions()),
		"console.owner_integrations":               list(consoleIntegrations(ProjectConsoleConfig{})),
		"console.owner_editable_settings":          list(ProjectConsoleConfig{}.editableSettings()),

		"console.owner_non_human_identity_actions": list(ProjectConsoleConfig{}.allowedNonHumanIdentityActions()),
	}
	// A project that has opted in to nothing is the policy the code runs for
	// it, read through the same resolver a sign-in uses.
	ordinary := resolveAuthPolicy(&hostconfig.Config{}, &ProjectScope{ProjectID: "acme"})
	for _, v := range hostconfig.PolicyValues() {
		inForce[v.Path] = strconv.FormatInt(ordinary.value(v.Path), 10)
		if v.Kind == hostconfig.PolicySwitch {
			inForce[v.Path] = strconv.Quote(policySwitchName(ordinary.value(v.Path)))
		}
	}
	for _, section := range []string{"login", "sessions", "lifetimes", "cooldowns"} {
		inForce[section+".source"] = strconv.Quote(IntegrationSourceNone)
	}
	for _, s := range mustCatalog(t).Settings {
		want, stated := inForce[s.Path]
		if !stated {
			want = zeroJSON[s.Kind]
		}
		if s.DefaultJSON != want {
			t.Errorf("%s: default_json %s, the code uses %s", s.Path, s.DefaultJSON, want)
		}
		delete(inForce, s.Path)
	}
	for path := range inForce {
		t.Errorf("%s is not a setting of the catalog", path)
	}
}

// ── Member-editable: the catalog and the member write agree ──────────────

// A setting the catalog calls member-editable is one a member's write
// reaches under the default console.owner_editable_settings, and every other
// is refused: member_editable is read from the same list ApplyMemberSettings
// is given.
func TestProjectSettingsCatalog_MemberEditableIsWhatAMemberCanWrite(t *testing.T) {
	t.Parallel()
	editable := 0
	for _, s := range mustCatalog(t).Settings {
		settings := configWith(t, emptyJSONObject, s, typedValue(s))
		_, _, err := ApplyMemberSettings(emptyJSONObject, settings, defaultOwnerEditableSettings)
		if s.MemberEditable {
			editable++
			if err != nil {
				t.Errorf("%s is member-editable but a member's write of %s is refused: %v", s.Path, settings, err)
			}
			continue
		}
		if !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s is the operator's but a member's write of %s gives err = %v", s.Path, settings, err)
		}
	}
	if editable == 0 {
		t.Fatal("no setting is member-editable")
	}
}

// A section is member-editable when any of its settings is, and the sections
// that go back to the operator under a product guardrail are exactly the
// ones a member's write is then refused for.
func TestProjectSettingsCatalog_Sections(t *testing.T) {
	t.Parallel()
	catalog := mustCatalog(t)
	const guarded = `{"products":{"acme":{"minimum_age_band":"teen"}}}`
	for _, section := range catalog.Sections {
		anyEditable, first := false, ProjectSetting{}
		for _, s := range catalog.Settings {
			if s.Section != section.Name {
				continue
			}
			if s.MemberEditable && !anyEditable {
				anyEditable, first = true, s
			}
		}
		if section.MemberEditable != anyEditable {
			t.Errorf("section %s: member_editable %v, but a setting of it is editable: %v", section.Name, section.MemberEditable, anyEditable)
		}
		if strings.TrimSpace(section.Description) == "" {
			t.Errorf("section %s has no description", section.Name)
		}
		if !anyEditable {
			if section.OperatorOnlyWithProductGuardrails {
				t.Errorf("section %s is never member-editable, so a guardrail takes nothing from members", section.Name)
			}
			continue
		}
		_, _, err := ApplyMemberSettings(guarded, configWith(t, emptyJSONObject, first, typedValue(first)), defaultOwnerEditableSettings)
		if refused := errors.Is(err, ErrInvalidArgument); refused != section.OperatorOnlyWithProductGuardrails {
			t.Errorf("section %s: operator_only_with_product_guardrails %v, but under a guardrail a member's write gives err = %v",
				section.Name, section.OperatorOnlyWithProductGuardrails, err)
		}
	}
}

// The sections above the ceiling stay the host's however wide the developer
// project opens owner_editable_settings: no setting of them is written by a
// member even when every section is listed.
func TestProjectSettingsCatalog_CeilingHoldsWhateverTheList(t *testing.T) {
	t.Parallel()
	for _, s := range mustCatalog(t).Settings {
		if _, above := ownerSettingsCeiling[s.Section]; !above {
			continue
		}
		settings := configWith(t, emptyJSONObject, s, typedValue(s))
		if _, _, err := ApplyMemberSettings(emptyJSONObject, settings, projectConfigSections); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s is above the ceiling but a member's write of %s gives err = %v", s.Path, settings, err)
		}
	}
}

// ── Secrets: the catalog and the redacting reads agree ───────────────────

// probeValue is a value for a setting that is valid where the validators
// check it and appears nowhere else in a config: what a read either shows or
// withholds.
func probeValue(s ProjectSetting, n int) string {
	slug := strings.NewReplacer(settingPathSeparator, "-", settingPathAnyKey, "any", "_", "-").Replace(s.Path)
	guid := fmt.Sprintf("00000000-0000-0000-0000-%012d", n)
	switch {
	case len(s.AllowedValues) > 0:
		return s.AllowedValues[len(s.AllowedValues)-1]
	case s.Format == SettingFormatHTTPSURL:
		return "https://" + slug + ".example.com"
	case s.Format == SettingFormatUUID, s.Path == "oauth.microsoft.tenant_id":
		return guid
	case s.Path == "oauth.microsoft.issuer_format":
		return "https://" + slug + ".example.com/%s"
	default:
		return "probe-" + slug
	}
}

// The settings the catalog marks secret are exactly the ones the redacting
// reads withhold: with every oauth and assurance setting stored, each
// non-secret value is in what AdminListProjectOAuthProviders and
// GetProjectAssurance return, and no secret value is.
func TestProjectSettingsCatalog_SecretsAreWhatTheRedactingReadsWithhold(t *testing.T) {
	t.Parallel()
	redactedSections := []string{"oauth", "assurance"}
	catalog := mustCatalog(t)

	config := emptyJSONObject
	probes := map[string]string{}
	for i, s := range catalog.Settings {
		if !slices.Contains(redactedSections, s.Section) {
			if s.Secret && s.SetByRPC != rpcSetProjectSecret && s.SetByRPC != rpcRotateProjectSAMLKey {
				t.Errorf("%s is secret but in a section no redacting read covers; cover it here", s.Path)
			}
			continue
		}
		if s.Kind != SettingKindString && s.Kind != SettingKindStringList {
			if s.Secret {
				t.Fatalf("%s: this test probes strings and string lists only", s.Path)
			}
			continue
		}
		probes[s.Path] = probeValue(s, i)
		config = configWith(t, config, s, asValue(s, probes[s.Path]))
	}
	if _, err := ParseProjectConfig(config); err != nil {
		t.Fatalf("the probe config is not valid: %v\n%s", err, config)
	}

	f := newAdminFixture(policyAdminSecret)
	ctx := context.Background()
	projectID, err := f.svc.AdminCreateProject(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, "Acme", "scope-acme")
	if err != nil {
		t.Fatal(err)
	}
	f.projects.configs[projectID] = config

	providers, hostClients, err := f.svc.AdminListProjectOAuthProviders(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID)
	if err != nil {
		t.Fatal(err)
	}
	assurance, err := f.svc.GetProjectAssurance(ctx, OperatorCredentials{AdminSecret: policyAdminSecret}, projectID)
	if err != nil {
		t.Fatal(err)
	}
	shown, err := json.Marshal([]any{providers, hostClients, assurance})
	if err != nil {
		t.Fatal(err)
	}

	secrets := 0
	for _, s := range catalog.Settings {
		probe, probed := probes[s.Path]
		if !probed {
			continue
		}
		// The web CAPTCHA's plain values are read with the project's
		// settings; GetProjectAssurance lists the app identities. Its secret
		// is probed all the same: no read shows it.
		if strings.HasPrefix(s.Path, "assurance.web.") && !s.Secret {
			continue
		}
		// The probe is compared as it sits in JSON, so that a character JSON
		// escapes is not mistaken for a withheld value.
		quoted, err := json.Marshal(probe)
		if err != nil {
			t.Fatal(err)
		}
		isShown := strings.Contains(string(shown), string(quoted))
		if s.Secret {
			secrets++
		}
		if isShown == s.Secret {
			t.Errorf("%s: secret is %v, but the redacting reads show its value: %v", s.Path, s.Secret, isShown)
		}
	}
	if secrets == 0 {
		t.Fatal("no setting is secret")
	}
}

// ── The catalog's own consistency ────────────────────────────────────────

func TestProjectSettingsCatalog_DescriptorsAreWellFormed(t *testing.T) {
	t.Parallel()
	catalog := mustCatalog(t)
	sections := map[string]bool{}
	for _, section := range catalog.Sections {
		sections[section.Name] = true
	}
	seen := map[string]bool{}
	lastSection := -1
	for _, s := range catalog.Settings {
		if seen[s.Path] {
			t.Errorf("%s is listed twice", s.Path)
		}
		seen[s.Path] = true
		if !sections[s.Section] || !strings.HasPrefix(s.Path, s.Section+settingPathSeparator) {
			t.Errorf("%s: section %q is not its own", s.Path, s.Section)
		}
		at := slices.IndexFunc(catalog.Sections, func(section ProjectSettingsSection) bool { return section.Name == s.Section })
		if at < lastSection {
			t.Errorf("%s: settings are not grouped in the order of the sections", s.Path)
		}
		lastSection = at

		if d := strings.TrimSpace(s.Description); d == "" || !strings.HasSuffix(d, ".") {
			t.Errorf("%s: description %q is not a sentence", s.Path, s.Description)
		}
		isString := s.Kind == SettingKindString || s.Kind == SettingKindStringList
		if !isString && (len(s.AllowedValues) > 0 || s.Format != SettingFormatNone || s.Secret) {
			t.Errorf("%s: allowed values, a format and secret are for strings", s.Path)
		}
		if s.Kind != SettingKindInteger && (s.Minimum != nil || s.Maximum != nil) {
			t.Errorf("%s: bounds are for integers", s.Path)
		}
		if s.Kind != SettingKindString && s.MaxLength != 0 {
			t.Errorf("%s: a length bound is for strings", s.Path)
		}
		if s.Minimum != nil && s.Maximum != nil && *s.Minimum > *s.Maximum {
			t.Errorf("%s: minimum %d is above maximum %d", s.Path, *s.Minimum, *s.Maximum)
		}
		if s.Secret != (s.SetByRPC != "") {
			t.Errorf("%s: secret %v with set_by_rpc %q", s.Path, s.Secret, s.SetByRPC)
		}
		if s.Secret && s.MemberEditable {
			t.Errorf("%s: a secret is member-editable", s.Path)
		}
		if !json.Valid([]byte(s.DefaultJSON)) {
			t.Errorf("%s: default_json %q is not JSON", s.Path, s.DefaultJSON)
		}

		stars := strings.Count(s.Path, settingPathAnyKey)
		if len(s.Keys) != stars {
			t.Errorf("%s: %d keys described for %d '*'", s.Path, len(s.Keys), stars)
		}
		for _, key := range s.Keys {
			if !strings.HasPrefix(s.Path, key.Path+settingPathSeparator) || !strings.HasSuffix(key.Path, settingPathAnyKey) {
				t.Errorf("%s: key path %q is not a prefix of it ending in '*'", s.Path, key.Path)
			}
			if d := strings.TrimSpace(key.Description); d == "" || !strings.HasSuffix(d, ".") {
				t.Errorf("%s: key %s: description %q is not a sentence", s.Path, key.Path, key.Description)
			}
		}
	}
}

// A catalog holds copies of the validators' value lists: writing to what a
// catalog hands out cannot change what the validators accept. The catalog
// written to here is one built for the test, not the one the server shares.
func TestProjectSettingsCatalog_DoesNotShareTheValidatorsLists(t *testing.T) {
	t.Parallel()
	catalog, err := buildProjectSettingsCatalog(reflect.TypeFor[ProjectConfig](), projectSectionDescriptions, projectSettingMetadata(), projectSettingKeyMetadata)
	if err != nil {
		t.Fatal(err)
	}
	modes, providers := slices.Clone(accessModes), slices.Clone(oauthProviderKeys)
	for _, s := range catalog.Settings {
		for i := range s.AllowedValues {
			s.AllowedValues[i] = "changed"
		}
		for _, key := range s.Keys {
			for i := range key.AllowedValues {
				key.AllowedValues[i] = "changed"
			}
		}
	}
	if !slices.Equal(accessModes, modes) || !slices.Equal(oauthProviderKeys, providers) {
		t.Fatalf("writing to a catalog's allowed values changed the validators': %v, %v", accessModes, oauthProviderKeys)
	}
}

func TestAdminDescribeProjectSettings_Authorization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAdminFixture(policyAdminSecret)

	catalog, err := f.svc.AdminDescribeProjectSettings(ctx, asAdmin(policyAdminSecret))
	if err != nil || len(catalog.Settings) == 0 || len(catalog.Sections) == 0 {
		t.Fatalf("the operator gets %+v, err %v", catalog, err)
	}
	for name, caller := range map[string]OperatorCredentials{
		"wrong secret":        asAdmin("wrong"),
		"no secret":           {},
		"tenant operator key": asTenantOperator("ok_public.secret"),
	} {
		if _, err := f.svc.AdminDescribeProjectSettings(ctx, caller); !errors.Is(err, ErrPermissionDenied) {
			t.Errorf("%s: err = %v, want ErrPermissionDenied", name, err)
		}
	}
	disabled := newAdminFixture("")
	if _, err := disabled.svc.AdminDescribeProjectSettings(ctx, asAdmin("anything")); !errors.Is(err, ErrUnimplemented) {
		t.Errorf("no secret configured: err = %v, want ErrUnimplemented", err)
	}
}

// ── The validators the catalog shares its value lists with ───────────────

// The value lists hold exactly these values, in the order the validators'
// errors name them. Each is read by a validator and handed out by the
// catalog, so a change here changes what a stored config must hold.
func TestSettingValueLists(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ got, want []string }{
		"access modes":        {accessModes, []string{"open", "allowlist", "invite", "closed"}},
		"signup modes":        {signupModes, []string{"self", "admin", "off"}},
		"minimum age bands":   {minimumAgeBands, []string{"child", "teen", "adult"}},
		"ios environments":    {assuranceIOSEnvs, []string{"production", "development"}},
		"phone channels":      {phoneChannels, []string{"sms", "message"}},
		"login methods":       {loginMethods, []string{"email_otp", "password", "oauth", "passkey", "sso"}},
		"oauth provider keys": {oauthProviderKeys, []string{"apple", "github", "google", "microsoft", "oidc"}},
	} {
		if !slices.Equal(tc.got, tc.want) {
			t.Errorf("%s = %v, want %v", name, tc.got, tc.want)
		}
	}
	if want := map[string]int{"child": 1, "teen": 2, "adult": 3}; !reflect.DeepEqual(minimumAgeBandRank, want) {
		t.Errorf("minimumAgeBandRank = %v, want %v", minimumAgeBandRank, want)
	}
}

// A refusal names the values the setting takes.
func TestSettingValueLists_RefusalsNameTheValues(t *testing.T) {
	t.Parallel()
	for config, want := range map[string]string{
		`{"access":{"mode":"sometimes"}}`:                                             `access.mode "sometimes" must be one of "open", "allowlist", "invite", "closed"`,
		`{"products":{"acme":{"minimum_age_band":"toddler"}}}`:                        `products.acme.minimum_age_band "toddler" must be one of "child", "teen", "adult"`,
		`{"accounts":{"email_signup":"maybe"}}`:                                       `accounts.email_signup: "maybe" is not one of "self", "admin" or "off"`,
		`{"jurisdictions":{"thresholds":{"IN":{"child_max_age":-1,"adult_age":18}}}}`: `jurisdictions.thresholds.IN.child_max_age=-1 must be >= 0`,
		`{"assurance":{"ios":{"team_id":"T","bundle_id":"b","env":"staging"}}}`:       `assurance.ios.env must be production or development, got "staging"`,
		`{"phone":{"channels":["carrier_pigeon"]}}`:                                   `phone.channels: unknown channel "carrier_pigeon" (want "sms" or "message")`,
	} {
		_, err := ParseProjectConfig(config)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want it to say %q", config, err, want)
		}
	}
	if _, err := normalizeAllowedMethods("password,telepathy"); !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), `unknown login method "telepathy"`) {
		t.Errorf("normalizeAllowedMethods: err = %v", err)
	}
}

// An access mode still decides alone whether allowlist entries belong.
func TestAccessMode_EntriesBelongToAllowlistAlone(t *testing.T) {
	t.Parallel()
	entries := []string{"example.com"}
	for _, mode := range append([]string{""}, accessModes...) {
		withEntries := ProjectAccessConfig{Mode: mode, AllowedDomains: entries}.validate()
		without := ProjectAccessConfig{Mode: mode}.validate()
		if mode == AccessModeAllowlist {
			if withEntries != nil || without == nil {
				t.Errorf("mode %q: with entries err = %v, without err = %v; want entries needed", mode, withEntries, without)
			}
			continue
		}
		if withEntries == nil || without != nil {
			t.Errorf("mode %q: with entries err = %v, without err = %v; want entries refused", mode, withEntries, without)
		}
	}
}
