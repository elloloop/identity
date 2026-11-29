package config

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SettingType is the type of a server setting's value: the type of the helper
// Load reads its variable with.
type SettingType string

// The types a GATEWAY_* variable is read as.
const (
	SettingTypeString  SettingType = "string"
	SettingTypeInteger SettingType = "integer"
	SettingTypeNumber  SettingType = "number"
	SettingTypeBoolean SettingType = "boolean"
)

// serverSettingSpec is what cmd/docsgen reads from this package's source
// about one GATEWAY_* variable: the reference data the docs site shows, and
// the Config field the variable sets. serverSettingSpecs
// (server_settings_gen.go) holds one per variable.
type serverSettingSpec struct {
	Name string
	// Value reads the Config field the variable sets.
	Value func(*Config) any
	Type  SettingType
	// Default is the value Load uses when the variable is unset, as text.
	// DefaultComputed marks a default that is not a constant but follows
	// from other settings; Default is then empty.
	Default         string
	DefaultComputed bool
	// Required marks a variable some configuration refuses to boot without.
	Required    bool
	Description string
	Category    string
}

// ServerSetting is one GATEWAY_* setting of a running server: what it is, and
// the value in use.
type ServerSetting struct {
	Name            string
	Type            SettingType
	Default         string
	DefaultComputed bool
	Required        bool
	Description     string
	Category        string
	// Value is the effective value as text, empty when Redacted.
	Value string
	// Redacted reports that Value is withheld because it may be a secret.
	Redacted bool
	// IsSet reports that the effective value is not its type's empty value.
	IsSet bool
	// DiffersFromDefault reports that the effective value is not Default. It
	// is false for a computed default, which there is nothing to compare to.
	DiffersFromDefault bool
}

// publicServerSettings are the string and number settings whose value may be
// shown. It is an allow list: a setting that is absent shows only whether it
// is set, so a variable added later is withheld until someone has read what
// it holds and listed it. Booleans and integers need no entry; they cannot
// hold a secret and are always shown.
//
// A setting belongs here only when its doc comment establishes that its value
// is one of:
//
//   - a selector from a documented set of values;
//   - something the server itself gives out: a token claim, a cookie
//     attribute, a CORS origin, a WebAuthn relying party, an OAuth client id,
//     a URL placed in an email, a QR code or published metadata, email
//     branding;
//   - the default project's policy, whose config_json counterpart
//     GetProjectConfig or a redacting read already returns for every other
//     project;
//   - an identifier that is not a credential and does not locate a backing
//     service: a project, product or storage-scope id, a cloud region, a
//     provider API version, a telemetry label.
//
// It never holds a credential, a key or a digest of one, a connection string,
// the address of a service the server depends on (a host, an endpoint, a file
// path, a network range, a provider account id), or a JSON document that can
// carry any of those.
var publicServerSettings = []string{
	// Selectors.
	"GATEWAY_ASSURANCE_IOS_ENV",
	"GATEWAY_ASSURANCE_WEB_PROVIDER",
	"GATEWAY_COOKIE_SAMESITE",
	"GATEWAY_IDV_PROVIDER",
	"GATEWAY_JWT_SIGNER",
	"GATEWAY_OAUTH_PROMPT",
	"GATEWAY_OTEL_EXPORTER_PROTOCOL",
	"GATEWAY_REPO_DRIVER",
	"GATEWAY_REVOCATION_MODE",
	"GATEWAY_SMS_PROVIDER",
	"GATEWAY_TEMPLATEMSG_PROVIDER",

	// Numbers.
	"GATEWAY_ASSURANCE_RECAPTCHA_SCORE_THRESHOLD",
	"GATEWAY_OTEL_SAMPLE_RATIO",

	// Given out by the server: token claims, cookies, CORS, passkeys.
	"GATEWAY_ALLOWED_ORIGINS",
	"GATEWAY_COOKIE_DOMAIN",
	"GATEWAY_JWT_AUDIENCE",
	"GATEWAY_JWT_ISSUER",
	"GATEWAY_PASSKEY_ORIGIN",
	"GATEWAY_PASSKEY_RELYING_PARTIES",
	"GATEWAY_PASSKEY_RP_ID",
	"GATEWAY_PASSKEY_RP_NAME",
	"GATEWAY_TOTP_ISSUER",
	"GATEWAY_ASSURANCE_TURNSTILE_SITE_KEY",

	// Given out by the server: URLs in emails, QR codes, redirects and SAML
	// metadata.
	"GATEWAY_APP_BASE_URL",
	"GATEWAY_EMAIL_LINK_BASE_URL",
	"GATEWAY_OAUTH_ALLOWED_RETURN_URLS",
	"GATEWAY_QR_LOGIN_BASE_URL",
	"GATEWAY_SAML_ENTITY_ID",
	"GATEWAY_SAML_SLO_URL",
	"GATEWAY_SAML_SSO_URL",
	"GATEWAY_TENANT_INVITATION_PAGE_URL",
	"GATEWAY_TENANT_MEMBERS_PAGE_URL",

	// Given out by the server: what its email and text messages show.
	"GATEWAY_EMAIL_BRAND_FROM",
	"GATEWAY_EMAIL_BRAND_FROM_NAME",
	"GATEWAY_EMAIL_BRAND_LOGO_URL",
	"GATEWAY_EMAIL_BRAND_PRIMARY_COLOR",
	"GATEWAY_EMAIL_BRAND_PRODUCT_NAME",
	"GATEWAY_EMAIL_BRAND_SUPPORT_EMAIL",
	"GATEWAY_EMAIL_LIST_UNSUBSCRIBE",
	"GATEWAY_SMTP_FROM",
	"GATEWAY_SMS_AWS_SENDER_ID",
	"GATEWAY_SMS_AZURE_FROM",
	"GATEWAY_SMS_TWILIO_FROM",

	// The default project's OAuth providers, as AdminListProjectOAuthProviders
	// shows any other project's: client ids and endpoints, never a secret.
	"GATEWAY_MICROSOFT_TENANT_ID",
	"GATEWAY_NATIVE_OAUTH_APPLE_AUDIENCES",
	"GATEWAY_NATIVE_OAUTH_GOOGLE_AUDIENCES",
	"GATEWAY_NATIVE_OAUTH_MICROSOFT_AUDIENCES",
	"GATEWAY_OAUTH_APPLE_CLIENT_ID",
	"GATEWAY_OAUTH_APPLE_KEY_ID",
	"GATEWAY_OAUTH_APPLE_TEAM_ID",
	"GATEWAY_OAUTH_GITHUB_CLIENT_ID",
	"GATEWAY_OAUTH_GOOGLE_AUTHORIZATION_URL",
	"GATEWAY_OAUTH_GOOGLE_CLIENT_ID",
	"GATEWAY_OAUTH_GOOGLE_DISCOVERY_URL",
	"GATEWAY_OAUTH_GOOGLE_ISSUER",
	"GATEWAY_OAUTH_GOOGLE_JWKS_URL",
	"GATEWAY_OAUTH_GOOGLE_TOKEN_URL",
	"GATEWAY_OAUTH_GOOGLE_USERINFO_URL",
	"GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS",
	"GATEWAY_OAUTH_MICROSOFT_CLIENT_ID",
	"GATEWAY_OAUTH_OIDC_CLIENT_ID",
	"GATEWAY_OAUTH_OIDC_DISCOVERY_URL",
	"GATEWAY_OAUTH_OIDC_ISSUER",
	"GATEWAY_OAUTH_OIDC_PROVIDER_KEY",
	"GATEWAY_OAUTH_OIDC_SCOPES",

	// The default project's access, account and assurance policy, as
	// GetProjectConfig and AdminGetProjectAssurance show any other project's.
	"GATEWAY_ASSURANCE_ANDROID_CERT_SHA256_DIGESTS",
	"GATEWAY_ASSURANCE_ANDROID_PACKAGE_NAME",
	"GATEWAY_ASSURANCE_IOS_BUNDLE_ID",
	"GATEWAY_ASSURANCE_IOS_TEAM_ID",
	"GATEWAY_DEFAULT_EMAIL_DOMAIN",
	"GATEWAY_DEFAULT_PROJECT_ACCESS_MODE",
	"GATEWAY_DEFAULT_PROJECT_ALLOWED_DOMAINS",
	"GATEWAY_DEFAULT_PROJECT_ALLOWED_EMAILS",
	"GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS",
	"GATEWAY_DEFAULT_PROJECT_BLOCKED_EMAIL_DOMAINS",
	"GATEWAY_DEFAULT_PROJECT_EMAIL_SIGNUP",
	"GATEWAY_DEFAULT_PROJECT_EXEMPT_EMAILS",
	"GATEWAY_DEFAULT_PROJECT_USERNAME_SIGNUP",
	"GATEWAY_PUBLIC_EMAIL_DOMAINS",

	// Identifiers that are not credentials and locate no backing service.
	"GATEWAY_DEFAULT_PRODUCT",
	"GATEWAY_DEFAULT_PROJECT_ID",
	"GATEWAY_DEFAULT_TENANT_ID",
	"GATEWAY_JWT_KMS_AWS_REGION",
	"GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS",
	"GATEWAY_OTEL_DEPLOYMENT_ENV",
	"GATEWAY_OTEL_SERVICE_VERSION",
	"GATEWAY_SCIM_PROJECT_ID",
	"GATEWAY_SMS_AWS_REGION",
	"GATEWAY_TEMPLATEMSG_WHATSAPP_API_VERSION",
	"GATEWAY_TEMPLATEMSG_WHATSAPP_LANGUAGE",
}

// ServerSettings describes every GATEWAY_* setting with the value c holds for
// it, ordered by name. The values are read from c itself, not from the
// environment: a host that embeds the server builds its Config in code, and
// Load adjusts some values after reading them, so c is the only record of
// what the server is running with.
//
// A value is shown only when it cannot be a secret: every boolean, integer
// and duration, and a string or number on publicServerSettings. Any other
// setting reports only whether it is set and whether it differs from its
// default.
func (c *Config) ServerSettings() []ServerSetting {
	settings := make([]ServerSetting, 0, len(serverSettingSpecs))
	for _, spec := range serverSettingSpecs {
		settings = append(settings, spec.describe(c))
	}
	return settings
}

func (spec serverSettingSpec) describe(c *Config) ServerSetting {
	value := reflect.ValueOf(spec.Value(c))
	text, plain := settingValueText(value)
	setting := ServerSetting{
		Name:               spec.Name,
		Type:               spec.Type,
		Default:            spec.Default,
		DefaultComputed:    spec.DefaultComputed,
		Required:           spec.Required,
		Description:        spec.Description,
		Category:           spec.Category,
		IsSet:              !value.IsZero(),
		DiffersFromDefault: !spec.DefaultComputed && !sameSettingValue(spec.Type, text, spec.Default),
	}
	if plain || (slices.Contains(publicServerSettings, spec.Name) && !mayCarryURLCredentials(text)) {
		setting.Value = text
	} else {
		setting.Redacted = true
	}
	return setting
}

// settingValueText renders a Config field's value as text. plain reports that
// the value's type alone rules out a secret, so it may be shown whatever
// setting it belongs to: a boolean, an integer or a duration.
func settingValueText(v reflect.Value) (text string, plain bool) {
	switch v.Kind() {
	case reflect.Bool:
		return strconv.FormatBool(v.Bool()), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if d, ok := v.Interface().(time.Duration); ok {
			return d.String(), true
		}
		return strconv.FormatInt(v.Int(), 10), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10), true
	case reflect.Float32, reflect.Float64:
		return strconv.FormatFloat(v.Float(), 'f', -1, 64), false
	case reflect.String:
		return v.String(), false
	default:
		return fmt.Sprint(v.Interface()), false
	}
}

// sameSettingValue reports whether a setting's effective value, as text,
// equals its default. Numbers are compared as numbers, so that 0.50 and 0.5
// are the same value.
func sameSettingValue(t SettingType, value, def string) bool {
	if t == SettingTypeNumber {
		v, verr := strconv.ParseFloat(value, 64)
		d, derr := strconv.ParseFloat(def, 64)
		if verr == nil && derr == nil {
			return v == d
		}
	}
	return value == def
}

// mayCarryURLCredentials reports whether value could hold a URL with a user
// name and password in it ("https://user:secret@host"). Such a value is
// withheld even for a public setting: the setting is public because its URLs
// are, and a credential someone put in one is not.
func mayCarryURLCredentials(value string) bool {
	return strings.Contains(value, "://") && strings.Contains(value, "@")
}
