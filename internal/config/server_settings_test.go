package config

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// secretWords are the words that, in a variable's name, say its value may be
// a secret.
var secretWords = []string{"SECRET", "PASS", "KEY", "TOKEN", "DSN", "PEPPER", "CREDENTIAL", "PRIVATE", "CERT", "JSON"}

// publicDespiteName are the public settings whose name holds a secret word
// and whose value is nonetheless not a secret. Each entry says why; adding
// one is a decision to show that variable's value to every operator.
var publicDespiteName = map[string]string{
	// "PASSKEY" holds both PASS and KEY. These are the WebAuthn relying
	// party: an id, a display name, an origin and the same per host, all of
	// which a browser is shown during every passkey ceremony.
	"GATEWAY_PASSKEY_ORIGIN":          "the origin passkey ceremonies come from",
	"GATEWAY_PASSKEY_RELYING_PARTIES": "a JSON array of {host, rp_id, rp_name, origins}, with no field for a secret",
	"GATEWAY_PASSKEY_RP_ID":           "the relying-party id",
	"GATEWAY_PASSKEY_RP_NAME":         "the relying-party display name",

	// A Turnstile site key is the public half of the pair: its doc comment
	// calls it safe to expose, and the hosted sign-up page serves it. The
	// secret half is GATEWAY_ASSURANCE_TURNSTILE_SECRET.
	"GATEWAY_ASSURANCE_TURNSTILE_SITE_KEY": "the public site key a web page embeds",

	// The key's identifier, not the key (GATEWAY_OAUTH_APPLE_PRIVATE_KEY).
	// AdminListProjectOAuthProviders returns a project's as apple_key_id.
	"GATEWAY_OAUTH_APPLE_KEY_ID": "the id of the Apple key, which a redacting read also shows",

	// The name the generic OIDC provider is registered under, such as
	// "okta": a "provider key" is a lookup key, not a credential.
	"GATEWAY_OAUTH_OIDC_PROVIDER_KEY": "the provider's registry name",

	// The URL of Google's token endpoint, not a token.
	"GATEWAY_OAUTH_GOOGLE_TOKEN_URL": "the address of the token endpoint",

	// Digests of the Android app's signing certificates, which are public:
	// AdminGetProjectAssurance returns a project's as cert_sha256_digests.
	"GATEWAY_ASSURANCE_ANDROID_CERT_SHA256_DIGESTS": "digests of public signing certificates, which a redacting read also shows",
}

func specNamed(t *testing.T, name string) serverSettingSpec {
	t.Helper()
	for _, spec := range serverSettingSpecs {
		if spec.Name == name {
			return spec
		}
	}
	t.Fatalf("no setting named %s", name)
	return serverSettingSpec{}
}

func settingNamed(t *testing.T, settings []ServerSetting, name string) ServerSetting {
	t.Helper()
	for _, s := range settings {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no setting named %s", name)
	return ServerSetting{}
}

// A variable whose name says it may hold a secret is not shown, unless this
// test carries a reasoned exception for it.
func TestPublicServerSettings_NoSecretWordInAName(t *testing.T) {
	for _, name := range publicServerSettings {
		_, excepted := publicDespiteName[name]
		word := ""
		for _, w := range secretWords {
			if strings.Contains(name, w) {
				word = w
				break
			}
		}
		switch {
		case word != "" && !excepted:
			t.Errorf("%s is public but its name holds %q: take it off publicServerSettings, or add it to publicDespiteName with the reason its value is not a secret", name, word)
		case word == "" && excepted:
			t.Errorf("%s has an exception in publicDespiteName but no secret word in its name", name)
		}
	}
	for name, reason := range publicDespiteName {
		if !slices.Contains(publicServerSettings, name) {
			t.Errorf("publicDespiteName excepts %s, which is not public", name)
		}
		if strings.TrimSpace(reason) == "" {
			t.Errorf("publicDespiteName excepts %s without a reason", name)
		}
	}
}

// The public list names real string or number settings, each once. A
// boolean or integer needs no entry, and a stale name would hide that a
// variable was renamed out from under its review.
func TestPublicServerSettings_AreStringOrNumberSettings(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range publicServerSettings {
		if seen[name] {
			t.Errorf("%s is listed twice", name)
		}
		seen[name] = true
		if spec := specNamed(t, name); spec.Type != SettingTypeString && spec.Type != SettingTypeNumber {
			t.Errorf("%s is a %s, which is shown without being listed", name, spec.Type)
		}
	}
}

// The settings that are never shown, by name: the ones a reviewer would
// most regret finding on the public list.
func TestPublicServerSettings_KnownSecretsAreWithheld(t *testing.T) {
	for _, name := range []string{
		"GATEWAY_ADMIN_API_SECRET",
		"GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON",
		"GATEWAY_ASSURANCE_ANDROID_SA_KEY_JSON",
		"GATEWAY_ASSURANCE_RECAPTCHA_SECRET",
		"GATEWAY_ASSURANCE_TURNSTILE_SECRET",
		"GATEWAY_IDV_AZURE_KEY",
		"GATEWAY_JWT_KEYS_FILE",
		"GATEWAY_JWT_KMS_KEYS",
		"GATEWAY_OAUTH_APPLE_PRIVATE_KEY",
		"GATEWAY_OAUTH_GITHUB_CLIENT_SECRET",
		"GATEWAY_OAUTH_GOOGLE_CLIENT_SECRET",
		"GATEWAY_OAUTH_MICROSOFT_CLIENT_SECRET",
		"GATEWAY_OAUTH_OIDC_CLIENT_SECRET",
		"GATEWAY_POSTGRES_DSN",
		"GATEWAY_PROJECT_SECRETS_KEY",
		"GATEWAY_SAML_SIGNING_CERT",
		"GATEWAY_SAML_SIGNING_KEY",
		"GATEWAY_SCIM_BEARER_TOKEN",
		"GATEWAY_SMS_AWS_ACCESS_KEY_ID",
		"GATEWAY_SMS_AWS_SECRET_ACCESS_KEY",
		"GATEWAY_SMS_AZURE_CONNECTION_STRING",
		"GATEWAY_SMS_TWILIO_ACCOUNT_SID",
		"GATEWAY_SMS_TWILIO_AUTH_TOKEN",
		"GATEWAY_SMTP_HOST",
		"GATEWAY_SMTP_PASS",
		"GATEWAY_SMTP_PROVIDERS",
		"GATEWAY_SMTP_USER",
		"GATEWAY_SQLITE_PATH",
		"GATEWAY_TEMPLATEMSG_WHATSAPP_ACCESS_TOKEN",
		"GATEWAY_TOTP_ENCRYPTION_KEY",
		"GATEWAY_TOTP_RECOVERY_PEPPER",
		"GATEWAY_TRUSTED_PROXIES",
		"GATEWAY_WEBHOOK_SUBSCRIPTIONS",
	} {
		specNamed(t, name)
		if slices.Contains(publicServerSettings, name) {
			t.Errorf("%s is on the public list", name)
		}
	}
}

// filledConfig is a Config whose every field holds a value of its own: each
// string a distinct marker, each number a distinct non-zero value, each
// boolean true.
func filledConfig(t *testing.T) *Config {
	t.Helper()
	cfg := &Config{}
	fields := reflect.ValueOf(cfg).Elem()
	for i := range fields.NumField() {
		field, name := fields.Field(i), fields.Type().Field(i).Name
		if !field.CanSet() {
			continue
		}
		switch field.Kind() {
		case reflect.String:
			field.SetString("value-of-" + name)
		case reflect.Bool:
			field.SetBool(true)
		case reflect.Int, reflect.Int64:
			field.SetInt(int64(1000 + i))
		case reflect.Float64:
			field.SetFloat(float64(i) + 0.25)
		}
	}
	return cfg
}

// With every setting holding a value, the response shows exactly the values
// that may be shown, and no value of any other setting appears anywhere in
// it: not in its own entry and not in another's.
func TestServerSettings_OnlyPublicValuesAppear(t *testing.T) {
	cfg := filledConfig(t)
	settings := cfg.ServerSettings()
	if len(settings) != len(serverSettingSpecs) || len(settings) == 0 {
		t.Fatalf("%d settings for %d variables", len(settings), len(serverSettingSpecs))
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	response := string(encoded)

	withheld := 0
	for i, spec := range serverSettingSpecs {
		got := settings[i]
		value := reflect.ValueOf(spec.Value(cfg))
		text, _ := settingValueText(value)
		if !got.IsSet {
			t.Errorf("%s: holds %q but is_set is false", spec.Name, text)
		}
		public := slices.Contains(publicServerSettings, spec.Name)
		switch value.Kind() {
		case reflect.Bool, reflect.Int, reflect.Int64:
			if got.Redacted || got.Value != text {
				t.Errorf("%s: a %s is always shown, got value %q redacted %v", spec.Name, value.Kind(), got.Value, got.Redacted)
			}
		case reflect.String, reflect.Float64:
			if public {
				if got.Redacted || got.Value != text {
					t.Errorf("%s is public: got value %q redacted %v, want %q", spec.Name, got.Value, got.Redacted, text)
				}
				continue
			}
			withheld++
			if !got.Redacted || got.Value != "" {
				t.Errorf("%s is not public: got value %q redacted %v", spec.Name, got.Value, got.Redacted)
			}
			if value.Kind() == reflect.String && strings.Contains(response, text) {
				t.Errorf("%s is not public but its value %q is in the response", spec.Name, text)
			}
		default:
			t.Errorf("%s: its field is a %s, which this test does not know how to judge", spec.Name, value.Kind())
		}
	}
	if withheld == 0 {
		t.Fatal("no setting was withheld")
	}
}

// A public setting is public because its URLs are. One with a user name and
// password in it is withheld whole.
func TestServerSettings_URLCredentialsAreWithheld(t *testing.T) {
	cfg := &Config{
		AppBaseURL:     "https://deploy:hunter2@app.example.com",
		AllowedOrigins: "https://app.example.com,https://ci:hunter2@preview.example.com",
		// An address holds an "@" without being a URL with credentials.
		SMTPFrom:             "no-reply@example.com",
		EmailListUnsubscribe: "<mailto:unsubscribe@example.com>",
		QRLoginBaseURL:       "https://app.example.com",
	}
	settings := cfg.ServerSettings()
	for _, name := range []string{"GATEWAY_APP_BASE_URL", "GATEWAY_ALLOWED_ORIGINS"} {
		if got := settingNamed(t, settings, name); !got.Redacted || got.Value != "" || !got.IsSet {
			t.Errorf("%s: got %+v, want it withheld and set", name, got)
		}
	}
	for name, want := range map[string]string{
		"GATEWAY_SMTP_FROM":              "no-reply@example.com",
		"GATEWAY_EMAIL_LIST_UNSUBSCRIBE": "<mailto:unsubscribe@example.com>",
		"GATEWAY_QR_LOGIN_BASE_URL":      "https://app.example.com",
	} {
		if got := settingNamed(t, settings, name); got.Redacted || got.Value != want {
			t.Errorf("%s: got %+v, want %q shown", name, got, want)
		}
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "hunter2") {
		t.Fatal("a password inside a URL is in the response")
	}
}

// What Load makes of an empty environment is, for every variable, the
// default the generated reference states: nothing differs from its default.
func TestServerSettings_LoadedDefaultsMatchTheStatedDefaults(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_PROJECT_SECRETS_KEY", "")
	computed := 0
	for _, s := range Load().ServerSettings() {
		if s.DefaultComputed {
			computed++
			if s.Default != "" {
				t.Errorf("%s: a computed default is stated as %q", s.Name, s.Default)
			}
			continue
		}
		if s.DiffersFromDefault {
			t.Errorf("%s: unset, the server holds %q (redacted %v), not its stated default %q", s.Name, s.Value, s.Redacted, s.Default)
		}
		if !s.Redacted && !sameSettingValue(s.Type, s.Value, s.Default) {
			t.Errorf("%s: unset, value %q is not the default %q", s.Name, s.Value, s.Default)
		}
	}
	if computed != 1 {
		t.Errorf("%d defaults are computed; GATEWAY_NATIVE_OAUTH_ENABLED was the only one. Describe a new one's default in its doc comment", computed)
	}
}

// The value shown is the one the server holds, not the environment's: a
// host that embeds the server sets Config in code, and Load itself changes
// a value after reading it.
func TestServerSettings_ReadTheConfigNotTheEnvironment(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_JWT_EXPIRY_SECONDS", "111")
	t.Setenv("GATEWAY_JWT_ISSUER", "https://from-the-environment.example.com")
	t.Setenv("GATEWAY_OAUTH_OIDC_PROVIDER_KEY", "  Okta ")

	embedded := &Config{JWTExpirySeconds: 600, JWTIssuer: "https://set-in-code.example.com"}
	settings := embedded.ServerSettings()
	if got := settingNamed(t, settings, "GATEWAY_JWT_EXPIRY_SECONDS"); got.Value != "600" || !got.DiffersFromDefault {
		t.Errorf("expiry: got %+v, want the value set in code", got)
	}
	if got := settingNamed(t, settings, "GATEWAY_JWT_ISSUER"); got.Value != "https://set-in-code.example.com" {
		t.Errorf("issuer: got %+v, want the value set in code", got)
	}

	// Load normalises the provider key, and the setting shows what it holds.
	if got := settingNamed(t, Load().ServerSettings(), "GATEWAY_OAUTH_OIDC_PROVIDER_KEY"); got.Value != "okta" {
		t.Errorf("provider key: got %+v, want the value as loaded", got)
	}
}

// Each variable's reference data is complete, its type is the type of the
// Config field it reads, and the list is in name order.
func TestServerSettingSpecs_AreWellFormed(t *testing.T) {
	cfg := &Config{}
	kinds := map[SettingType][]reflect.Kind{
		SettingTypeString:  {reflect.String},
		SettingTypeInteger: {reflect.Int, reflect.Int64},
		SettingTypeNumber:  {reflect.Float64},
		SettingTypeBoolean: {reflect.Bool},
	}
	names := make([]string, 0, len(serverSettingSpecs))
	for _, spec := range serverSettingSpecs {
		names = append(names, spec.Name)
		if !strings.HasPrefix(spec.Name, "GATEWAY_") || spec.Description == "" || spec.Category == "" {
			t.Errorf("%s: incomplete reference data: %+v", spec.Name, spec)
		}
		if kind := reflect.ValueOf(spec.Value(cfg)).Kind(); !slices.Contains(kinds[spec.Type], kind) {
			t.Errorf("%s: stated as a %s but its Config field is a %s", spec.Name, spec.Type, kind)
		}
	}
	if !slices.IsSorted(names) {
		t.Error("the settings are not in name order")
	}
	if len(slices.Compact(slices.Clone(names))) != len(names) {
		t.Error("a variable is described twice")
	}
}

func TestSettingValueText(t *testing.T) {
	type mode string
	for name, tc := range map[string]struct {
		value any
		text  string
		plain bool
	}{
		"true":            {true, "true", true},
		"false":           {false, "false", true},
		"int":             {900, "900", true},
		"int64":           {int64(1 << 20), "1048576", true},
		"negative":        {-1, "-1", true},
		"unsigned":        {uint16(8080), "8080", true},
		"duration":        {90 * time.Second, "1m30s", true},
		"float":           {0.1, "0.1", false},
		"whole float":     {2.0, "2", false},
		"string":          {"https://id.example.com", "https://id.example.com", false},
		"empty string":    {"", "", false},
		"named string":    {mode("ttl"), "ttl", false},
		"something else":  {[]string{"a"}, "[a]", false},
		"a struct, never": {struct{ Secret string }{"s"}, "{s}", false},
	} {
		text, plain := settingValueText(reflect.ValueOf(tc.value))
		if text != tc.text || plain != tc.plain {
			t.Errorf("%s: got %q plain %v, want %q plain %v", name, text, plain, tc.text, tc.plain)
		}
	}
}

func TestSameSettingValue(t *testing.T) {
	for _, tc := range []struct {
		typ        SettingType
		value, def string
		want       bool
	}{
		{SettingTypeString, "postgres", "postgres", true},
		{SettingTypeString, "sqlite", "postgres", false},
		{SettingTypeString, "", "", true},
		{SettingTypeInteger, "900", "900", true},
		{SettingTypeInteger, "600", "900", false},
		{SettingTypeBoolean, "true", "false", false},
		{SettingTypeNumber, "0.5", "0.5", true},
		{SettingTypeNumber, "0.50", "0.5", true},
		{SettingTypeNumber, "1", "1.0", true},
		{SettingTypeNumber, "0.25", "0.5", false},
		// A number that does not parse is compared as it is written.
		{SettingTypeNumber, "", "0.5", false},
		{SettingTypeNumber, "", "", true},
	} {
		if got := sameSettingValue(tc.typ, tc.value, tc.def); got != tc.want {
			t.Errorf("sameSettingValue(%s, %q, %q) = %v, want %v", tc.typ, tc.value, tc.def, got, tc.want)
		}
	}
}

func TestMayCarryURLCredentials(t *testing.T) {
	for value, want := range map[string]bool{
		"https://user:secret@host.example.com":                  true,
		"https://a.example.com,https://u:p@b.example.com":       true,
		"postgres://identity:pw@db.example.com:5432/identity":   true,
		"https://app.example.com":                               false,
		"no-reply@example.com":                                  false,
		"<mailto:unsubscribe@example.com>":                      false,
		"human@example.com,other@example.com":                   false,
		"":                                                      false,
		"https://app.example.com/path?contact=team@example.com": true,
	} {
		if got := mayCarryURLCredentials(value); got != want {
			t.Errorf("mayCarryURLCredentials(%q) = %v, want %v", value, got, want)
		}
	}
}
