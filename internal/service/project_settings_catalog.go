package service

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/sms"
)

// SettingKind is the JSON type of a project setting's value.
type SettingKind int

// The kinds a ProjectConfig leaf can have.
const (
	SettingKindBoolean SettingKind = iota + 1
	SettingKindInteger
	SettingKindString
	SettingKindStringList
)

// SettingFormat is the shape a string setting must have, where the config
// validators check one. On a string list it is the shape of each element.
type SettingFormat int

// The formats the config validators enforce. SettingFormatNone is a string
// held to no shape beyond what its description says.
const (
	SettingFormatNone SettingFormat = iota
	SettingFormatEmail
	SettingFormatDomain
	SettingFormatHostname
	SettingFormatOrigin
	SettingFormatURL
	SettingFormatHTTPSURL
	SettingFormatCallingCode
	SettingFormatUUID
)

// settingPathSeparator joins the keys of a setting's path, and
// settingPathAnyKey stands in it for a key the project chooses.
const (
	settingPathSeparator = "."
	settingPathAnyKey    = "*"
)

// The RPCs that take a secret in plaintext and store it encrypted. A secret
// setting names the one that sets it.
const (
	rpcSetProjectOAuthProvider   = "AdminSetProjectOAuthProvider"
	rpcSetProjectOAuthHostClient = "AdminSetProjectOAuthHostClient"
	rpcSetProjectAssurance       = "AdminSetProjectAssurance"
)

// ProjectSettingsCatalog describes everything a project's config_json can
// hold: its sections and, for each leaf value, what it is and what it must
// look like.
type ProjectSettingsCatalog struct {
	Sections []ProjectSettingsSection
	Settings []ProjectSetting
}

// ProjectSettingsSection is one top-level key of config_json.
type ProjectSettingsSection struct {
	Name        string
	Description string
	// MemberEditable reports whether the project's members may change at
	// least one setting of the section.
	MemberEditable bool
	// OperatorOnlyWithProductGuardrails reports whether the section goes back
	// to the operator alone while the project has a product age guardrail.
	OperatorOnlyWithProductGuardrails bool
}

// ProjectSettingKey describes the key standing at one "*" of a setting's
// path.
type ProjectSettingKey struct {
	// Path is the setting's path up to and including the "*".
	Path          string
	Description   string
	Format        SettingFormat
	AllowedValues []string
}

// ProjectSetting describes one leaf value of config_json.
type ProjectSetting struct {
	// Path is the value's place in config_json: its keys joined by ".", with
	// "*" for a key the project chooses.
	Path          string
	Section       string
	Kind          SettingKind
	Description   string
	AllowedValues []string
	Minimum       *int64
	Maximum       *int64
	MaxLength     int32
	// DefaultJSON is the value in force when the key is absent, as JSON.
	DefaultJSON string
	Format      SettingFormat
	// Secret marks a write-only value the server stores encrypted; SetByRPC
	// names the RPC that takes its plaintext.
	Secret         bool
	SetByRPC       string
	MemberEditable bool
	// Keys describes each "*" of Path, in order.
	Keys []ProjectSettingKey
}

// AdminDescribeProjectSettings returns the catalog of a project's settings.
// It is the same for every project.
func (s *ControlPlaneAdminService) AdminDescribeProjectSettings(ctx context.Context, caller OperatorCredentials) (*ProjectSettingsCatalog, error) {
	if _, err := s.authorize(ctx, caller, operatorRead); err != nil {
		return nil, err
	}
	return projectSettingsCatalog()
}

// projectSettingsCatalog builds the catalog once. Its structure (which paths
// exist, and their kinds) is read from ProjectConfig's own types, so a field
// added to the config appears here without anyone listing it; what each path
// means comes from projectSettingMetadata. The two must cover the same paths:
// a config field nobody described, or a description of a field that is gone,
// is an error rather than a catalog with a hole in it.
var projectSettingsCatalog = sync.OnceValues(func() (*ProjectSettingsCatalog, error) {
	return buildProjectSettingsCatalog(reflect.TypeFor[ProjectConfig](), projectSectionDescriptions, projectSettingMetadata(), projectSettingKeyMetadata)
})

func buildProjectSettingsCatalog(
	config reflect.Type,
	sections map[string]string,
	settings map[string]projectSettingMeta,
	keys map[string]projectSettingKeyMeta,
) (*ProjectSettingsCatalog, error) {
	shape, err := reflectSettings(config)
	if err != nil {
		return nil, err
	}

	catalog := &ProjectSettingsCatalog{}
	for _, name := range shape.sections {
		description, ok := sections[name]
		if !ok {
			return nil, fmt.Errorf("project settings catalog: section %q has no description", name)
		}
		_, editable := memberEditable(defaultOwnerEditableSettings, name)
		catalog.Sections = append(catalog.Sections, ProjectSettingsSection{
			Name:                              name,
			Description:                       description,
			MemberEditable:                    editable,
			OperatorOnlyWithProductGuardrails: slices.Contains(sectionsUnderProductGuardrails, name),
		})
	}
	if len(sections) != len(shape.sections) {
		return nil, fmt.Errorf("project settings catalog: %d sections are described but the config has %d", len(sections), len(shape.sections))
	}

	for _, key := range shape.keys {
		if _, ok := keys[key]; !ok {
			return nil, fmt.Errorf("project settings catalog: the keys of %q have no description", key)
		}
	}
	if len(keys) != len(shape.keys) {
		return nil, fmt.Errorf("project settings catalog: %d key sets are described but the config has %d", len(keys), len(shape.keys))
	}

	for _, leaf := range shape.leaves {
		meta, ok := settings[leaf.path]
		if !ok {
			return nil, fmt.Errorf("project settings catalog: setting %q has no description", leaf.path)
		}
		catalog.Settings = append(catalog.Settings, describeSetting(leaf, meta, keys))
	}
	if len(settings) != len(shape.leaves) {
		return nil, fmt.Errorf("project settings catalog: %d settings are described but the config has %d", len(settings), len(shape.leaves))
	}
	return catalog, nil
}

func describeSetting(leaf reflectedSetting, meta projectSettingMeta, keys map[string]projectSettingKeyMeta) ProjectSetting {
	segments := strings.Split(leaf.path, settingPathSeparator)
	setting := ProjectSetting{
		Path:           leaf.path,
		Section:        segments[0],
		Kind:           leaf.kind,
		Description:    meta.description,
		AllowedValues:  slices.Clone(meta.allowedValues),
		Minimum:        meta.minimum,
		Maximum:        meta.maximum,
		MaxLength:      meta.maxLength,
		DefaultJSON:    meta.defaultJSON,
		Format:         meta.format,
		Secret:         meta.setByRPC != "",
		SetByRPC:       meta.setByRPC,
		MemberEditable: memberMayEdit(segments),
	}
	if setting.DefaultJSON == "" {
		setting.DefaultJSON = zeroJSON[leaf.kind]
	}
	for i, segment := range segments {
		if segment != settingPathAnyKey {
			continue
		}
		path := strings.Join(segments[:i+1], settingPathSeparator)
		key := keys[path]
		setting.Keys = append(setting.Keys, ProjectSettingKey{
			Path:          path,
			Description:   key.description,
			Format:        key.format,
			AllowedValues: slices.Clone(key.allowedValues),
		})
	}
	return setting
}

// memberMayEdit reports whether the default console.owner_editable_settings
// opens the setting at path to a project's members: its section whole, or the
// section's field the path goes through. The catalog is the same for every
// project, so it describes the default; the developer project's console
// section is what is in force.
func memberMayEdit(path []string) bool {
	fields, editable := memberEditable(defaultOwnerEditableSettings, path[0])
	if !editable {
		return false
	}
	return fields == nil || (len(path) > 1 && slices.Contains(fields, path[1]))
}

// zeroJSON is the JSON of each kind's empty value: the default of a setting
// whose metadata names no other.
var zeroJSON = map[SettingKind]string{
	SettingKindBoolean:    "false",
	SettingKindInteger:    "0",
	SettingKindString:     `""`,
	SettingKindStringList: "[]",
}

// settingsShape is what a config type's own structure says: its top-level
// keys, its leaf values and the objects whose keys a project chooses, each in
// declaration order.
type settingsShape struct {
	sections []string
	leaves   []reflectedSetting
	// keys holds the path of each object with free keys, ending in "*".
	keys []string
}

type reflectedSetting struct {
	path string
	kind SettingKind
}

// reflectSettings reads the shape of a config struct from its json tags.
func reflectSettings(config reflect.Type) (settingsShape, error) {
	var shape settingsShape
	if config.Kind() != reflect.Struct {
		return shape, fmt.Errorf("project settings catalog: %s is not a struct", config)
	}
	for i := range config.NumField() {
		field := config.Field(i)
		name, err := jsonKey(field)
		if err != nil {
			return shape, err
		}
		shape.sections = append(shape.sections, name)
		if err := shape.walk(field.Type, name); err != nil {
			return shape, err
		}
	}
	return shape, nil
}

var jsonUnmarshaler = reflect.TypeFor[json.Unmarshaler]()

// decodesAsDeclared lists the types that decode themselves (UnmarshalJSON)
// into exactly the JSON shape their Go type declares, so reading their type
// describes their JSON. A type with its own decoder can accept any shape at
// all, so one that is not listed here stops the catalog being built until
// someone has read its decoder and either listed it or taught the walk its
// shape.
var decodesAsDeclared = []reflect.Type{
	// A map of callback host to a map of provider key to client, as
	// declared. Its decoder differs from the default only in skipping a
	// provider key it does not know, which projectSettingKeyMetadata says
	// by listing the provider keys as that key's allowed values.
	reflect.TypeFor[ProjectOAuthHosts](),
}

func (s *settingsShape) walk(t reflect.Type, path string) error {
	if reflect.PointerTo(t).Implements(jsonUnmarshaler) && !slices.Contains(decodesAsDeclared, t) {
		return fmt.Errorf("project settings catalog: %s (at %q) decodes itself, so its type does not say what JSON it holds", t, path)
	}
	switch t.Kind() {
	case reflect.Pointer:
		return s.walk(t.Elem(), path)
	case reflect.Struct:
		for i := range t.NumField() {
			field := t.Field(i)
			name, err := jsonKey(field)
			if err != nil {
				return err
			}
			if err := s.walk(field.Type, path+settingPathSeparator+name); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return fmt.Errorf("project settings catalog: %s (at %q) is keyed by %s, not a string", t, path, t.Key())
		}
		anyKey := path + settingPathSeparator + settingPathAnyKey
		s.keys = append(s.keys, anyKey)
		return s.walk(t.Elem(), anyKey)
	case reflect.Slice:
		if t.Elem().Kind() != reflect.String {
			return fmt.Errorf("project settings catalog: %s (at %q) is a list of %s, and only lists of strings have a kind", t, path, t.Elem())
		}
		s.leaves = append(s.leaves, reflectedSetting{path: path, kind: SettingKindStringList})
		return nil
	case reflect.Bool:
		s.leaves = append(s.leaves, reflectedSetting{path: path, kind: SettingKindBoolean})
		return nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		s.leaves = append(s.leaves, reflectedSetting{path: path, kind: SettingKindInteger})
		return nil
	case reflect.String:
		s.leaves = append(s.leaves, reflectedSetting{path: path, kind: SettingKindString})
		return nil
	default:
		return fmt.Errorf("project settings catalog: %s (at %q) has no setting kind", t, path)
	}
}

// jsonKey returns the key encoding/json reads the field from. A config field
// must name one: an untagged or skipped field would be a setting under a key
// nobody chose, or one that cannot be set at all.
func jsonKey(field reflect.StructField) (string, error) {
	name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	if name == "" || name == "-" || !field.IsExported() || field.Anonymous {
		return "", fmt.Errorf("project settings catalog: field %s has no json key of its own", field.Name)
	}
	return name, nil
}

// projectSettingMeta is what the structure of the config cannot say about a
// setting.
type projectSettingMeta struct {
	description string
	// allowedValues is the closed set the validators hold the value (or, for
	// a list, each element) to: always the slice the validator itself reads.
	allowedValues []string
	// minimum and maximum bound an integer, inclusively; nil where the
	// validators set no fixed bound.
	minimum, maximum *int64
	// maxLength bounds a string's bytes; 0 for no fixed bound.
	maxLength int32
	// defaultJSON is the value in force when the key is absent; "" for the
	// kind's empty value.
	defaultJSON string
	format      SettingFormat
	// setByRPC names the RPC that sets a secret, and marks the setting one.
	setByRPC string
}

// projectSettingKeyMeta describes the keys of an object whose keys a project
// chooses.
type projectSettingKeyMeta struct {
	description   string
	format        SettingFormat
	allowedValues []string
}

// sourceTail ends the description of a source setting for a value the server
// configures.
const sourceTail = " A project never uses the server's value unless this says host_default."

// projectSectionDescriptions says what each top-level key of config_json
// governs.
//
// #nosec G101 -- config section names ("passkey" among them) and prose about
// them, not credentials.
var projectSectionDescriptions = map[string]string{
	"guardian":       "What a guardian must prove before acting on a child account. A project can tighten the server's rule, and loosen it only by taking the server's default.",
	"age_gate":       "Whether accounts must give a date of birth, and whether the project collects less personal data from children.",
	"email_delivery": "Whether the project sends email at all.",
	"idv":            "Whether the project's people must pass identity verification before they get a session. No other project's setting, and not the server's unless the project takes it, decides it.",
	"cors":           "The browser origins that may call the project's API. An origin one project allows is never allowed on another.",
	"return_urls":    "The app URLs the project's hosted OAuth, magic links and emailed links may send a browser back to.",
	"branding":       "How the project's emails are branded, and the base of the pages that redeem their links.",
	"links":          "The addresses the project's emails and cross-device login QR code point at.",
	"passkey":        "The WebAuthn relying party the project's passkeys are registered under. A project with none of its own, and not the server's, has no passkeys.",
	"login":          "The sign-in methods open to users no tenant's login policy governs, who may sign up, the password rule and when an account is locked.",
	"sessions":       "How long the project's access and refresh tokens last.",
	"lifetimes":      "How long the links and codes the project sends last, and how many wrong guesses a code takes.",
	"cooldowns":      "How long the project waits between messages to one address.",

	"oauth":                "The OAuth sign-in providers the project offers: its own clients, or the server's where the operator assigned them (source host_default), and their clients on particular callback hosts.",
	"access":               "Who may sign up and sign in. A project with no access mode admits no one.",
	"products":             "Per-product age limits and email branding, for the products that share the project's accounts.",
	"assurance":            "The mobile apps whose hardware attestations the project accepts, its web CAPTCHA, and the endpoints that demand an assurance token.",
	"anonymous":            "Whether the project gives out anonymous sessions.",
	"jurisdictions":        "The ages at which an account counts as a child, a teen or an adult, per market.",
	"accounts":             "Which kinds of account the project has, who creates them, and the domain their addresses are issued on.",
	"tenants":              "Whether users may create tenants of their own, and how many one user may create. Never more than the host allows.",
	"rate_limits":          "How many requests one client address may make to each sign-in and account surface of this project. Counted per project, and never more than the host allows.",
	"invitations":          "How many tenant invitations the project sends, and how soon one address may be invited again. Never more than the host allows.",
	"managed_help":         "How many help-request notices the project's managed accounts may cause. Never more than the host allows.",
	"retention":            "How long the project keeps what it holds about its people, within the range the host allows.",
	"recovery_emails":      "The extra email addresses an account may keep for recovery.",
	"phone":                "How the project verifies phone numbers.",
	"non_human_identities": "The project's non-human identities: who creates them, the keys they sign in with, their tokens, and when they are suspended.",
	"oidc_provider":        "Whether the project is an OpenID Connect provider for the applications registered with it, and the bounds it holds their sign-ins and tokens to. The server's GATEWAY_OIDC_PROVIDER_ENABLED must be on as well.",
	"saml_idp":             "Whether the project is a SAML 2.0 identity provider, and whose key signs for it. Its entityID and endpoints are derived from the project's primary auth domain, never set. The server's GATEWAY_SAML_IDP_ENABLED must be on as well. Operator only: owners cannot change it.",
	"console":              "What the project console lets project owners do. Read from the developer project's config alone (GATEWAY_DEVELOPER_PROJECT_ID); in any other project's config it is validated and has no effect.",
}

// projectSettingKeyMetadata describes each object whose keys a project
// chooses, by its path.
var projectSettingKeyMetadata = map[string]projectSettingKeyMeta{
	"oauth.hosts.*": {
		description: "The host a sign-in's callback URL is on.",
		format:      SettingFormatHostname,
	},
	"oauth.hosts.*.*": {
		description:   "The provider the client is for.",
		allowedValues: oauthProviderKeys,
	},
	"products.*": {
		description: "The product's slug, as a client sends it in the X-Product header. Letter case and surrounding space are ignored.",
	},
	"jurisdictions.thresholds.*": {
		description: "A market code, such as IN or US. Letter case and surrounding space are ignored.",
	},
}

// projectSettingMetadata describes every leaf of ProjectConfig, by its path.
func projectSettingMetadata() map[string]projectSettingMeta {
	meta := map[string]projectSettingMeta{
		"guardian.source": {
			description:   "Whether the project takes the server's GATEWAY_GUARDIAN_STEPUP_ALLOW_NO_PASSWORD, which lets a guardian who has no password act on a child account without proof. host_default takes it: the operator assigns it, and the project's owners can choose it only where the server sets GATEWAY_GUARDIAN_OWNERS_MAY_CHOOSE_HOST_DEFAULT. Anything else: a guardian with no password must prove a passkey." + sourceTail,
			allowedValues: integrationSources,
		},
		"guardian.require_step_up": {
			description: "Makes a guardian who has no password prove a passkey before acting on a child account, even where the project has taken the server's rule that lets such guardians through.",
		},
		"guardian.require_adult_profile": {
			description: "Lets only an active human whose date of birth shows an adult act as a guardian.",
		},
		"age_gate.source": {
			description:   "Whether the project also takes the server's GATEWAY_AGEGATE_REQUIRE_DOB and GATEWAY_MINOR_DATA_MINIMIZATION. host_default takes them: the operator assigns it, and the project's owners can choose it only where the server sets GATEWAY_AGEGATE_OWNERS_MAY_CHOOSE_HOST_DEFAULT. Anything else: only the two settings below apply." + sourceTail,
			allowedValues: integrationSources,
		},
		"age_gate.require_dob": {
			description: "Makes every account give a date of birth before it gets a session. It needs the server's age gate on (GATEWAY_AGEGATE_ENABLED).",
		},
		"age_gate.minor_data_minimization": {
			description: "Stops the project collecting optional personal data, such as a phone number, recovery email or avatar, from accounts the age gate classifies as children. It needs the server's age gate on (GATEWAY_AGEGATE_ENABLED).",
		},
		"email_delivery.disabled": {
			description: "Stops the project sending any email, whatever its source. Every flow that would send one is refused.",
		},
		"email_delivery.source": {
			description:   "Where the project's email is sent through. project: the project's own SMTP server (email_delivery.smtp), whose host, port and from address are required, and whose password is a write-only secret. host_default: the server's own mail relay, if the server has one; the operator assigns it, and the project's owners can choose it only where the server sets GATEWAY_EMAIL_OWNERS_MAY_CHOOSE_HOST_DEFAULT. none: every send is refused. A project never uses the server's relay unless this says host_default.",
			allowedValues: integrationSources,
			defaultJSON:   `"` + IntegrationSourceNone + `"`,
		},
		"email_delivery.smtp.host": {
			description: "The DNS name or IP address of the project's own SMTP server, with no scheme, port, path or credentials. The server resolves it when it connects and refuses an address on a private network (loopback, link-local, metadata) unless the operator allows the range with GATEWAY_OUTBOUND_ALLOW_CIDRS. Read with source project, which needs it.",
		},
		"email_delivery.smtp.port": {
			description: "The port of the project's own SMTP server: 25, 465 (implicit TLS), 587 or 2525. Read with source project, which needs it.",
		},
		"email_delivery.smtp.username": {
			description: "The login name of the project's own SMTP server. Empty sends without logging in. A login name needs its password, a write-only secret. Read with source project.",
			maxLength:   maxSMTPUsernameLen,
		},
		"email_delivery.smtp.tls_mode": {
			description:   "How the connection to the project's own SMTP server is secured: starttls upgrades it (the default), implicit wraps it in TLS from the start and is for port 465. There is no unencrypted mode. Read with source project.",
			allowedValues: smtpTLSModes,
			defaultJSON:   `"` + SMTPTLSModeStartTLS + `"`,
		},
		"email_delivery.smtp.from": {
			description: "The address the project's email is sent from, such as no-reply@example.com. Read with source project, which needs it.",
		},
		"idv.required": {
			description: "Makes the project's people have an approved identity verification before they get a session. In force when idv.required_source is project or empty.",
		},
		"idv.required_source": {
			description:   "Where the requirement comes from. project: idv.required. host_default: the server's " + config.EnvIdvRequired + "; the operator assigns it, and the project's owners can choose it only where the server sets " + config.EnvIdvOwnersMayChooseHostDefault + ". none: no requirement. Empty is project, except in the host's own projects (the default, developer and staff projects) with idv.required unset, which take host_default. An owner of one of those projects who may edit idv can therefore lift the server's requirement for it by storing none or project here. No other project is held to the server's requirement unless this says host_default.",
			allowedValues: integrationSources,
			defaultJSON:   `"` + IntegrationSourceProject + `"`,
		},
		"idv.source": {
			description:   "Whose provider verifies the project's people. project: the project's own (idv.provider, its endpoint and key, all required). host_default: the server's GATEWAY_IDV_PROVIDER, which the server pays for; the operator assigns it, and the project's owners can choose it only where the server sets " + config.EnvIdvProviderOwnersMayChooseHostDefault + ". none: identity verification is refused, and idv.required cannot be set. Empty is none, except in the host's own projects (the default, developer and staff projects), which take host_default. No other project uses the server's provider unless this says host_default. Changing it expires the verifications pending at the provider left.",
			allowedValues: integrationSources,
			defaultJSON:   `"` + IntegrationSourceNone + `"`,
		},
		"idv.provider": {
			description:   "The project's own provider, read with idv.source project, which needs it. azure: Azure AI Face liveness, with idv.azure.endpoint and the key " + ProjectSecretIDVAzureKey + ".",
			allowedValues: idvProjectProviders,
		},
		"idv.azure.endpoint": {
			description: "The endpoint of the project's own Azure AI Face resource: the https origin of an Azure AI services resource, such as https://NAME" + idvAzureEndpointSuffix + ", with no path, port or query, at most 512 bytes. People's selfies are sent here, so only Azure's hosts are taken, and every connection goes through the server's outbound address guard.",
		},
		"cors.source": {
			description:   "Whether the server's GATEWAY_ALLOWED_ORIGINS may call the project's API as well. host_default allows them: the operator assigns it, and the project's owners can choose it only where the server sets GATEWAY_CORS_OWNERS_MAY_CHOOSE_HOST_DEFAULT. Anything else: only allowed_origins may." + sourceTail,
			allowedValues: integrationSources,
		},
		"return_urls.source": {
			description:   "Where the project's return URLs come from. project: return_urls.allowed, which it requires. host_default: the server's " + config.EnvOauthAllowedReturnUrls + ", if the server has one; the operator assigns it, and the project's owners can choose it only where the server sets " + config.EnvOauthReturnUrlsOwnersMayChooseHostDefault + ". none: no return URL is allowed, so the hosted OAuth flow, magic links and emailed links with a return_to are refused. Empty is none, except in the host's own projects (the default, developer and staff projects), which take host_default. No other project returns to the server's URLs unless this says host_default.",
			allowedValues: integrationSources,
			defaultJSON:   `"` + IntegrationSourceNone + `"`,
		},
		"return_urls.allowed": {
			description: "The app URLs the project's sign-ins may return to. Each is an exact https origin, an https path prefix such as https://app.example.com/auth (which admits that path and the paths under it), or a one-label wildcard origin such as https://*.previews.example.com, optionally with a path prefix. http is taken for a loopback host only, and no entry carries userinfo, a query or a fragment. Read with source project. Another project's return URLs are never accepted in this project's flows.",
			format:      SettingFormatHTTPSURL,
		},
		"cors.allowed_origins": {
			description: "Browser origins that may call the project's API with credentials. Each is an exact http(s) origin, an exact origin on an application's own scheme such as app://example-desktop, or a one-label wildcard such as https://*.previews.example.com.",
			format:      SettingFormatOrigin,
		},

		"passkey.source": {
			description:   "Whose relying party the project's passkeys are registered under. host_default: the server's (GATEWAY_PASSKEY_RP_ID and GATEWAY_PASSKEY_ORIGIN, or GATEWAY_PASSKEY_RELYING_PARTIES); the operator assigns it, and the project's owners can choose it only where the server sets GATEWAY_PASSKEY_OWNERS_MAY_CHOOSE_HOST_DEFAULT. Anything else: the project's own rp_id and origin, and a project with neither has no passkeys." + sourceTail,
			allowedValues: integrationSources,
		},
		"passkey.rp_id": {
			description: "The project's own WebAuthn relying-party id: a domain with no scheme, port or path, such as example.com. It is the host of one of the project's verified auth domains or a registrable parent of one, so the project registers passkeys only under a domain it has proven it controls. It goes with origin, and not with source host_default.",
		},
		"passkey.rp_name": {
			description: "The relying-party name a browser shows when a passkey is made. Empty uses rp_id; under source host_default, the server's GATEWAY_PASSKEY_RP_NAME.",
		},
		"passkey.origin": {
			description: "The origin passkey ceremonies must come from, such as https://app.example.com: https, on rp_id or a subdomain of it, and on one of the project's verified auth domains or a subdomain of one. It goes with rp_id, and not with source host_default.",
			format:      SettingFormatURL,
		},

		"login.allowed_methods": {
			description: "A comma-separated list of the sign-in methods open to users no tenant's login policy governs, from " + strings.Join(loginMethods, ", ") + ". Empty allows every method; a name outside that list matches none.",
		},
		"login.require_2fa": {
			description: "Makes those users pass a second factor after a password, an emailed code or an OAuth sign-in.",
		},

		"oauth.google.prompt": {
			description:   "The OAuth prompt the project asks google to show its users: select_account always shows the account chooser, login makes them sign in again, consent shows the consent screen again. Empty sends none for the project's own client and the server's GATEWAY_OAUTH_PROMPT for the server's.",
			allowedValues: oauthPrompts,
		},
		"oauth.google.client_id": {
			description: "The Google OAuth client id of the hosted sign-in flow.",
		},
		"oauth.google.client_secret_enc": {
			description: "The Google client secret, encrypted by the server.",
			setByRPC:    rpcSetProjectOAuthProvider,
		},
		"oauth.google.authorization_url": {
			description: "Overrides Google's authorization endpoint. Empty uses Google's own.",
			format:      SettingFormatHTTPSURL,
		},
		"oauth.google.token_url": {
			description: "Overrides Google's token endpoint. Empty uses Google's own.",
			format:      SettingFormatHTTPSURL,
		},
		"oauth.google.jwks_url": {
			description: "Overrides the endpoint Google's signing keys are read from. Empty uses Google's own.",
			format:      SettingFormatHTTPSURL,
		},
		"oauth.google.issuer": {
			description: "Overrides the issuer expected in Google ID tokens. Empty uses Google's own.",
		},
		"oauth.google.native_audiences": {
			description: "The client ids accepted as the audience of a Google ID token from a native app: the web client id and each iOS or Android one. Empty turns native Google sign-in off for the project.",
		},

		"oauth.microsoft.prompt": {
			description:   "The OAuth prompt the project asks microsoft to show its users: select_account always shows the account chooser, login makes them sign in again, consent shows the consent screen again. Empty sends none for the project's own client and the server's GATEWAY_OAUTH_PROMPT for the server's.",
			allowedValues: oauthPrompts,
		},
		"oauth.microsoft.client_id": {
			description: "The Microsoft (Entra ID) OAuth client id of the hosted sign-in flow.",
		},
		"oauth.microsoft.client_secret_enc": {
			description: "The Microsoft client secret, encrypted by the server.",
			setByRPC:    rpcSetProjectOAuthProvider,
		},
		"oauth.microsoft.tenant_id": {
			description: "Pins sign-in to one Microsoft directory: its tenant GUID, or one of common, organizations and consumers. Empty accepts any directory.",
		},
		"oauth.microsoft.issuer_format": {
			description: "The issuer expected in Microsoft tokens, as a pattern with exactly one %s where the token's tenant id goes. Empty uses Microsoft's own.",
		},
		"oauth.microsoft.allowed_tenants": {
			description: "The Microsoft directories, by tenant GUID, whose users may sign in. Empty imposes no list.",
			format:      SettingFormatUUID,
		},
		"oauth.microsoft.native_audiences": {
			description: "The client ids accepted as the audience of a Microsoft ID token from a native app. Empty turns native Microsoft sign-in off for the project.",
		},

		"oauth.apple.client_id": {
			description: "The Apple Services ID of the hosted sign-in flow.",
		},
		"oauth.apple.team_id": {
			description: "The Apple Developer team id.",
		},
		"oauth.apple.key_id": {
			description: "The id of the Sign in with Apple private key.",
		},
		"oauth.apple.private_key_enc": {
			description: "The Sign in with Apple private key, encrypted by the server.",
			setByRPC:    rpcSetProjectOAuthProvider,
		},
		"oauth.apple.native_audiences": {
			description: "The Services ID and each app bundle id accepted as the audience of an Apple ID token from a native app. Empty turns native Apple sign-in off for the project.",
		},

		"oauth.github.client_id": {
			description: "The GitHub OAuth client id.",
		},
		"oauth.github.client_secret_enc": {
			description: "The GitHub client secret, encrypted by the server.",
			setByRPC:    rpcSetProjectOAuthProvider,
		},
		"oauth.github.authorization_url": {
			description: "Overrides GitHub's authorization endpoint, for a GitHub Enterprise server. Empty uses GitHub's own.",
			format:      SettingFormatHTTPSURL,
		},
		"oauth.github.token_url": {
			description: "Overrides GitHub's token endpoint, for a GitHub Enterprise server. Empty uses GitHub's own.",
			format:      SettingFormatHTTPSURL,
		},
		"oauth.github.user_url": {
			description: "Overrides the endpoint a GitHub user's profile is read from. Empty uses GitHub's own.",
			format:      SettingFormatHTTPSURL,
		},
		"oauth.github.user_mail_url": {
			description: "Overrides the endpoint a GitHub user's email addresses are read from. Empty uses GitHub's own.",
			format:      SettingFormatHTTPSURL,
		},

		"oauth.oidc.client_id": {
			description: "The client id at the project's generic OpenID Connect provider.",
		},
		"oauth.oidc.client_secret_enc": {
			description: "The client secret at that provider, encrypted by the server.",
			setByRPC:    rpcSetProjectOAuthProvider,
		},
		"oauth.oidc.issuer": {
			description: "The provider's issuer URL. Its endpoints are read from the discovery document under it.",
			format:      SettingFormatHTTPSURL,
		},
		"oauth.oidc.discovery_url": {
			description: "The provider's discovery document, when it is not at the issuer's well-known path.",
			format:      SettingFormatHTTPSURL,
		},
		"oauth.oidc.scopes": {
			description: "The scopes asked for, separated by spaces. Empty asks for openid email profile, and openid is always included.",
		},

		"oauth.hosts.*.*.client_id": {
			description: "The provider's client id for sign-ins whose callback is on this host, used in place of the provider's own.",
		},
		"oauth.hosts.*.*.client_secret_enc": {
			description: "The client secret that goes with it, encrypted by the server. Apple takes none: its key signs for every client of its team.",
			setByRPC:    rpcSetProjectOAuthHostClient,
		},

		"access.mode": {
			description:   "Who may sign up and sign in: open admits everyone, allowlist only the listed emails and domains, invite only people who already have an account or an invitation, closed no one. Unset admits no one. Letter case and surrounding space are ignored.",
			allowedValues: accessModes,
		},
		"access.allowed_emails": {
			description: "The addresses admitted in mode allowlist. Only valid in that mode.",
			format:      SettingFormatEmail,
		},
		"access.allowed_domains": {
			description: "The email domains admitted in mode allowlist. Only valid in that mode.",
			format:      SettingFormatDomain,
		},
		"access.block_public_email_domains": {
			description: "Refuses addresses at consumer mailbox providers such as gmail.com, in any mode that admits someone.",
		},
		"access.blocked_domains": {
			description: "The email domains refused whatever the mode admits.",
			format:      SettingFormatDomain,
		},
		"access.exempt_emails": {
			description: "The addresses let through block_public_email_domains and blocked_domains. They admit no one the mode refuses.",
			format:      SettingFormatEmail,
		},
		"access.admit_tenant_invitations": {
			description: "In mode invite, lets a human with a pending tenant invitation create their account once they prove the invited address.",
		},
		"access.admit_domain_join": {
			description: "In mode invite, lets a human create an account when their email domain lets its people join a tenant, once they prove the address.",
		},
		"access.admit_managed_accounts": {
			description: "Lets tenant owners and admins create accounts their tenant manages, on a domain verified for the tenant, where the server has managed accounts on (GATEWAY_MANAGED_ACCOUNTS_ENABLED).",
		},
		"access.admit_managed_accounts_self_service": {
			description: "Extends admit_managed_accounts to tenants their users created themselves. Only valid with admit_managed_accounts.",
		},

		"products.*.minimum_age_band": {
			description:   "The youngest age band the product gives a session to. Empty sets no age limit. Letter case and surrounding space are ignored.",
			allowedValues: minimumAgeBands,
		},

		"assurance.ios.team_id": {
			description: "The Apple Developer team id of the iOS app whose attestations the project accepts.",
		},
		"assurance.ios.bundle_id": {
			description: "The bundle id of that app.",
		},
		"assurance.ios.env": {
			description:   "The App Attest environment the app's keys are generated in. Use development for an app run from Xcode.",
			allowedValues: assuranceIOSEnvs,
			defaultJSON:   strconv.Quote(assuranceIOSEnvs[0]),
		},
		"assurance.android.package_name": {
			description: "The package name of the Android app whose Play Integrity verdicts the project accepts.",
		},
		"assurance.android.cert_sha256_digests": {
			description: "The SHA-256 digests of the app's signing certificates, in unpadded base64url as Play reports them.",
		},
		"assurance.android.service_account_key_enc": {
			description: "The Google service-account key that decodes Play Integrity verdicts, encrypted by the server.",
			setByRPC:    rpcSetProjectAssurance,
		},

		"assurance.web.source": {
			description:   "Where the project's web CAPTCHA comes from. project: the project's own CAPTCHA site (provider, site_key and its secret, all required). host_default: the server's CAPTCHA, if the server has one; the operator assigns it, and the project's owners can choose it only where the server sets GATEWAY_ASSURANCE_WEB_OWNERS_MAY_CHOOSE_HOST_DEFAULT. Choosing project is likewise the operator's unless the server sets GATEWAY_ASSURANCE_WEB_OWNERS_MAY_CHOOSE_OWN, because the enforced endpoints are the host's floor and a CAPTCHA the owner controls can pass any token. none: the project has no web CAPTCHA. A project never uses the server's CAPTCHA unless this says host_default. Has effect only where the server turns assurance on (GATEWAY_ASSURANCE_ENABLED).",
			allowedValues: integrationSources,
			defaultJSON:   `"` + IntegrationSourceNone + `"`,
		},
		"assurance.web.provider": {
			description:   "The project's own CAPTCHA provider. Turnstile is the one the hosted sign-in pages show a widget for. Read only with source project, which needs it.",
			allowedValues: webProviders,
		},
		"assurance.web.site_key": {
			description: "The public site key of the project's own CAPTCHA site, which the sign-in page renders the widget with. It is not a secret. Read only with source project, which needs it.",
			maxLength:   maxWebSiteKeyLen,
		},
		"assurance.web.score_threshold_percent": {
			description: "The lowest reCAPTCHA v3 score, in hundredths, a response may have and still pass. 0 selects the default. Only valid with provider recaptcha_v3.",
			minimum:     bound(0),
			maximum:     bound(percentOfOne),
			defaultJSON: strconv.Itoa(DefaultWebScoreThresholdPercent),
		},
		"assurance.enforce.password_login": {
			description: "Requires an assurance token to sign in with a password. The server's own GATEWAY_ASSURANCE_ENFORCE_PASSWORD_LOGIN is the floor: where the server requires it, every project does, whatever this says. Has effect only where the server turns assurance on.",
		},
		"assurance.enforce.password_signup": {
			description: "Requires an assurance token to create a password account, by email or username, with a tenant invitation or by upgrading an anonymous account. The server's GATEWAY_ASSURANCE_ENFORCE_PASSWORD_SIGNUP is the floor. Has effect only where the server turns assurance on.",
		},
		"assurance.enforce.password_reset": {
			description: "Requires an assurance token to ask for a password reset. The server's GATEWAY_ASSURANCE_ENFORCE_PASSWORD_RESET is the floor. Has effect only where the server turns assurance on.",
		},
		"assurance.enforce.magic_link": {
			description: "Requires an assurance token to ask for a sign-in link by email. The server's GATEWAY_ASSURANCE_ENFORCE_MAGIC_LINK is the floor. Has effect only where the server turns assurance on.",
		},
		"assurance.enforce.email_login_code": {
			description: "Requires an assurance token to ask for a sign-in code by email. The server's GATEWAY_ASSURANCE_ENFORCE_EMAIL_LOGIN_CODE is the floor. Has effect only where the server turns assurance on.",
		},
		"assurance.enforce.passkey_signup": {
			description: "Requires an assurance token to start signing up with a passkey. The server's GATEWAY_ASSURANCE_ENFORCE_PASSKEY_SIGNUP is the floor. Has effect only where the server turns assurance on.",
		},
		"assurance.enforce.anonymous": {
			description: "Requires an assurance token to sign in anonymously. The server's GATEWAY_ANONYMOUS_REQUIRE_ASSURANCE is the floor. Has effect only where the server turns assurance on.",
		},

		"anonymous.enabled": {
			description: "Lets clients sign in anonymously, with an account that has no credential.",
		},

		"jurisdictions.source": {
			description:   "Where an account's age bands come from when the project sets no thresholds. host_default: the server's GATEWAY_AGEGATE_CHILD_MAX_AGE and GATEWAY_AGEGATE_ADULT_AGE; the operator assigns it, and the project's owners can choose it only where the server sets GATEWAY_AGEGATE_OWNERS_MAY_CHOOSE_HOST_DEFAULT. Anything else: a child is 12 or under and an adult 18 or over. Thresholds the project sets always apply instead." + sourceTail,
			allowedValues: integrationSources,
		},
		"jurisdictions.default": {
			description: "The market whose thresholds apply to an account with no market of its own. It names a key of jurisdictions.thresholds.",
		},
		"jurisdictions.thresholds.*.child_max_age": {
			description: "The oldest age, in years, that counts as a child in this market.",
			minimum:     bound(minChildMaxAge),
		},
		"jurisdictions.thresholds.*.adult_age": {
			description: "The age, in years, from which an account is an adult in this market. It is above child_max_age, and the ages between the two are teens.",
			minimum:     bound(minChildMaxAge + 1),
		},

		"accounts.domain": {
			description: "The domain on which the project gives every permanent account an address of its own. Empty gives none.",
			format:      SettingFormatDomain,
		},
		"accounts.email_signup": {
			description:   "Who creates accounts identified by an email address: self (the human signs up), admin (only an admin creates them) or off (nobody does). Letter case and surrounding space are ignored.",
			allowedValues: signupModes,
			defaultJSON:   strconv.Quote(SignupSelf),
		},
		"accounts.username_signup": {
			description:   "Who creates accounts identified by a username: self, admin or off, as for email_signup.",
			allowedValues: signupModes,
			defaultJSON:   strconv.Quote(SignupOff),
		},

		"tenants.self_service": {
			description: "Lets a signed-in user create a tenant they own.",
		},

		"rate_limits.login_per_ip": {
			description: "The most requests one client address may make in the host's window for sign-in attempts, passkey and provider sign-in, second-factor checks, and merging accounts. Counted per project. 0 selects the host's limit; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxProjectRateLimitPerIP),
		},
		"rate_limits.signup_per_ip": {
			description: "The most requests one client address may make in the host's window for sign-up, anonymous sign-in, and creating tenants, projects, managed children and non-human identities. Counted per project. 0 selects the host's limit; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxProjectRateLimitPerIP),
		},
		"rate_limits.reset_per_ip": {
			description: "The most requests one client address may make in the host's window for password reset requests. Counted per project. 0 selects the host's limit; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxProjectRateLimitPerIP),
		},
		"rate_limits.verify_per_ip": {
			description: "The most requests one client address may make in the host's window for email verification requests and invitation lookups. Counted per project. 0 selects the host's limit; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxProjectRateLimitPerIP),
		},
		"rate_limits.passwordless_per_ip": {
			description: "The most requests one client address may make in the host's window for emailed sign-in codes and links, recovery email codes, and admin help requests. Counted per project. 0 selects the host's limit; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxProjectRateLimitPerIP),
		},
		"rate_limits.phone_per_ip": {
			description: "The most requests one client address may make in the host's window for phone verification codes. Counted per project. 0 selects the host's limit; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxProjectRateLimitPerIP),
		},
		"rate_limits.assurance_per_ip": {
			description: "The most requests one client address may make in the host's window for client attestation challenges and tokens. Counted per project. 0 selects the host's limit; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxProjectRateLimitPerIP),
		},
		"rate_limits.idv_per_ip": {
			description: "The most requests one client address may make in the host's window for identity verification sessions. Counted per project. 0 selects the host's limit; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxProjectRateLimitPerIP),
		},
		"rate_limits.invitation_per_ip": {
			description: "The most requests one client address may make in the host's window for tenant invitations and managed-address checks. Counted per project. 0 selects the host's limit; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxProjectRateLimitPerIP),
		},
		"rate_limits.username_taken_per_ip": {
			description: "The most times one client address may be told that a username is taken in the host's window. Counted per project. 0 selects the host's limit; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxProjectRateLimitPerIP),
		},
		"tenants.max_per_user": {
			description: "The most tenants one user may create in each window. 0 selects the host's value; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxSelfServiceTenantsMaxPerUser),
		},
		"tenants.window_seconds": {
			description: "The window, in seconds, tenants.max_per_user counts over. 0 selects the host's window; a value must not be shorter.",
			minimum:     bound(0),
			maximum:     bound(config.MaxSelfServiceTenantsWindowSeconds),
		},
		"invitations.max_per_tenant": {
			description: "The most invitations one tenant may send in each window. 0 selects the host's value; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxTenantInvitationMaxPerTenant),
		},
		"invitations.max_per_inviter": {
			description: "The most invitations one user may send from all their tenants together in each window. 0 selects the host's value; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxTenantInvitationMaxPerInviter),
		},
		"invitations.max_per_recipient": {
			description: "The most invitations one tenant may send one address in each window. 0 selects the host's value; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxTenantInvitationMaxPerRecipient),
		},
		"invitations.window_seconds": {
			description: "The window, in seconds, the invitation caps count over. 0 selects the host's window; a value must not be shorter.",
			minimum:     bound(0),
			maximum:     bound(config.MaxTenantInvitationWindowSeconds),
		},
		"invitations.resend_cooldown_seconds": {
			description: "How long, in seconds, a tenant waits before inviting the same address again. 0 selects the host's wait; a value must not be shorter.",
			minimum:     bound(0),
			maximum:     bound(config.MaxTenantInvitationResendCooldownSeconds),
		},
		"managed_help.max_per_tenant": {
			description: "The most help-request notices one tenant's owners and admins are sent in a day. 0 selects the host's value; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxManagedHelpMaxPerTenant),
		},
		"managed_help.max_per_source": {
			description: "The most notices one client address may cause for one tenant in a day. 0 selects the host's value; a value must not exceed it.",
			minimum:     bound(0),
			maximum:     bound(config.MaxManagedHelpMaxPerSource),
		},
		"retention.account_deletion_grace_days": {
			description: "How many days an account its owner asked to delete is kept, and can be restored, before it is purged. 0 selects the host's value; a value must lie within the range the host allows.",
			minimum:     bound(0),
			maximum:     bound(config.MaxAccountDeletionGraceDays),
		},
		"retention.anonymous_days": {
			description: "How many days an anonymous user is kept after its last activity. 0 selects the host's value; a value must lie within the range the host allows, which starts above the refresh-token lifetime.",
			minimum:     bound(0),
			maximum:     bound(config.MaxAnonymousRetentionDays),
		},
		"retention.export_max_audit_events": {
			description: "The most audit events a data export of one of the project's users includes. 0 selects the host's value; a value must lie within the range the host allows.",
			minimum:     bound(0),
			maximum:     bound(config.MaxExportMaxAuditEvents),
		},

		"recovery_emails.enabled": {
			description: "Lets a signed-in user add recovery email addresses to their account.",
		},
		"recovery_emails.max": {
			description: "How many recovery emails one account may hold. 0 selects the default.",
			minimum:     bound(0),
			maximum:     bound(maxRecoveryEmailsMax),
			defaultJSON: strconv.Itoa(defaultRecoveryEmailsMax),
		},
		"recovery_emails.reauth_max_age_seconds": {
			description: "How recently, in seconds, a user must have signed in to add or remove a recovery email. 0 selects the default.",
			minimum:     bound(0),
			maximum:     bound(maxRecoveryEmailsReauthMaxAgeSeconds),
			defaultJSON: strconv.Itoa(defaultRecoveryEmailsReauthMaxAgeSeconds),
		},
		"recovery_emails.sign_in": {
			description: "Lets a code or link emailed to a recovery email sign in to the account that holds it.",
		},
		"recovery_emails.hold_seconds": {
			description: "How long, in seconds, the recovery hold that such a sign-in starts lasts. Until it ends, that session changes nothing about the account's security. 0 selects the default.",
			minimum:     bound(0),
			maximum:     bound(maxRecoveryHoldSeconds),
			defaultJSON: strconv.Itoa(defaultRecoveryHoldSeconds),
		},

		"non_human_identities.who_may_create": {
			description:   "Who may create a non-human identity: members (any active human of the project, for itself) or admins (a project admin, or the operator). Empty is members.",
			allowedValues: nonHumanIdentityCreators,
			defaultJSON:   strconv.Quote(NonHumanIdentityCreatorsMembers),
		},
		"non_human_identities.max_per_owner": {
			description: "How many non-human identities one human may own. 0 selects the default.",
			minimum:     bound(0),
			maximum:     bound(maxNonHumanIdentitiesMaxPerOwner),
			defaultJSON: strconv.Itoa(defaultNonHumanIdentitiesMaxPerOwner),
		},
		"non_human_identities.key_max_lifetime_days": {
			description: "The longest, in days, a non-human identity's key may live. 0 selects the default.",
			minimum:     bound(0),
			maximum:     bound(maxNonHumanIdentityKeyMaxLifetimeDays),
			defaultJSON: strconv.Itoa(defaultNonHumanIdentityKeyMaxLifetimeDays),
		},
		"non_human_identities.self_rotation": {
			description: "Lets a non-human identity add its next key, once a day, on the word of a key it holds. Absent is true.",
			defaultJSON: "true",
		},
		"non_human_identities.rotation_overlap_hours": {
			description: "How long, in hours, a key keeps working after it signed a rotation. 0 selects the default.",
			minimum:     bound(0),
			maximum:     bound(maxNonHumanIdentityRotationOverlapHours),
			defaultJSON: strconv.Itoa(defaultNonHumanIdentityRotationOverlapHours),
		},
		"non_human_identities.enrollment_reauth_max_age_seconds": {
			description: "How recently, in seconds, a human must have signed in, with a second factor, to add a key to a non-human identity. 0 selects the default; otherwise at least 60.",
			minimum:     bound(0),
			maximum:     bound(maxNonHumanIdentityEnrollmentReauthSeconds),
			defaultJSON: strconv.Itoa(defaultNonHumanIdentityEnrollmentReauthSeconds),
		},
		"non_human_identities.delegation_reauth_max_age_seconds": {
			description: "How recently, in seconds, a human must have signed in to grant, or to decide to grant, delegated access to a non-human identity. 0 selects the default; otherwise at least 60.",
			minimum:     bound(0),
			maximum:     bound(maxNonHumanIdentityDelegationReauthSeconds),
			defaultJSON: strconv.Itoa(defaultNonHumanIdentityDelegationReauthSeconds),
		},
		"non_human_identities.access_token_seconds": {
			description: "How long, in seconds, a non-human identity's access token lasts. It has no refresh token: it renews its session with a new signature. 0 selects the default; otherwise at least 60.",
			minimum:     bound(0),
			maximum:     bound(maxNonHumanIdentityAccessTokenSeconds),
			defaultJSON: strconv.Itoa(defaultNonHumanIdentityAccessTokenSeconds),
		},
		"non_human_identities.dormant_suspend_days": {
			description: "Suspends a non-human identity that has not signed in, renewed or been reactivated for this many days. 0 turns it off; otherwise at least 7. Absent selects the default.",
			minimum:     bound(0),
			maximum:     bound(maxNonHumanIdentityDormantSuspendDays),
			defaultJSON: strconv.Itoa(defaultNonHumanIdentityDormantSuspendDays),
		},
		"non_human_identities.orphan_grace_days": {
			description: "How many days a non-human identity whose owner's account was deleted keeps working before it is suspended, unless it is transferred first. Absent selects the default.",
			minimum:     bound(0),
			maximum:     bound(maxNonHumanIdentityOrphanGraceDays),
			defaultJSON: strconv.Itoa(defaultNonHumanIdentityOrphanGraceDays),
		},
		"non_human_identities.allow_admin_roles": {
			description: "Lets a non-human identity hold the project's admin role or a tenant's admin role. Off, nobody may give it one; on, only a caller who holds that role there may.",
		},

		"oidc_provider.enabled": {
			description: "Makes the project an OpenID Connect provider: it serves discovery, authorization, token, userinfo and end-session on its primary auth domain to the clients registered with it. Off, those endpoints answer not found and no client signs anyone in.",
		},
		"oidc_provider.sign_in_max_age_seconds": {
			description: "How recently, in seconds, a human must have signed in for an application to be signed in to. A request's own max_age can only shorten it. 0 selects the default; otherwise at least 60.",
			minimum:     bound(0),
			maximum:     bound(maxOIDCSignInMaxAgeSeconds),
			defaultJSON: strconv.Itoa(defaultOIDCSignInMaxAgeSeconds),
		},
		"oidc_provider.max_access_token_seconds": {
			description: "The longest, in seconds, a client may set its access tokens to last. An access token is checked against the human's session on every use, so it ends with the session whatever its lifetime. 0 selects the default; otherwise at least 60.",
			minimum:     bound(0),
			maximum:     bound(MaxOIDCAccessTokenSeconds),
			defaultJSON: strconv.Itoa(DefaultOIDCAccessTokenSeconds),
		},

		"saml_idp.enabled": {
			description: "Makes the project a SAML 2.0 identity provider: it serves its metadata on its primary auth domain, under an entityID derived from that domain. Off, the metadata answers not found. The project needs a verified primary auth domain; without one it serves nothing. The default project is not governed by this setting: it serves whenever the server's switch is on. Only the operator sets it.",
		},
		"saml_idp.key_source": {
			description:   "Whose key the project's SAML assertions are signed with. project: a key generated for this project by AdminRotateProjectSAMLKey, published in this project's metadata only; it must exist. host_default: the server's own signing key (GATEWAY_SAML_SIGNING_KEY), which every project on it shares; the operator assigns it. none: the project serves nothing. The default project, the host's own, is on host_default unless this says otherwise. Only the operator sets it.",
			allowedValues: integrationSources,
			defaultJSON:   `"` + IntegrationSourceNone + `"`,
		},
		"phone.enabled": {
			description: "false turns phone verification off for the project where the server has it on. Absent follows the server. true changes nothing: a project cannot verify phones the server has no sender for.",
			defaultJSON: jsonNull,
		},
		"phone.unique": {
			description: "Keeps a verified number on one account of the project at a time.",
		},
		"phone.reassign_after_seconds": {
			description: "How long, in seconds, after its holder verified a number another account that proves it may take it. 0 never moves a number its holder has not released. Only valid with unique.",
			minimum:     bound(0),
			maximum:     bound(maxPhoneReassignAfterSeconds),
		},
		"phone.allowed_calling_codes": {
			description: "The country calling codes a number may have. Empty accepts every code.",
			format:      SettingFormatCallingCode,
		},
		"phone.channels": {
			description:   "The delivery channels, in the order they are tried: sms, and message for a messaging-app template. A channel left out is never used.",
			allowedValues: phoneChannels,
			defaultJSON:   `["` + PhoneChannelSMS + `"]`,
		},
		"phone.message_template": {
			description: "The name of the messaging-app template the message channel sends, as registered with the provider. Needed once channels lists message.",
			maxLength:   maxPhoneMessageTemplateLen,
		},
		"phone.message_language": {
			description: "The language code of that template, such as en_US. Needed once channels lists message and phone.whatsapp.source is project, since a project's own sender never uses the server's language; with host_default a blank one uses the server's.",
			maxLength:   maxPhoneMessageTemplateLen,
		},
		"phone.whatsapp.source": {
			description:   "Whose WhatsApp number the message channel sends from. project: the project's own number (phone_number_id) and access token, both required. host_default: the server's own sender, if the server has one; the operator assigns it, and the project's owners can choose it only where the server sets " + config.EnvTemplatemsgOwnersMayChooseHostDefault + ". none: the message channel is refused. Empty is none, except in the host's own projects (the default, developer and staff projects) when they list the message channel, which take host_default. No other project uses the server's sender unless this says host_default.",
			allowedValues: integrationSources,
			defaultJSON:   `"` + IntegrationSourceNone + `"`,
		},
		"phone.whatsapp.phone_number_id": {
			description: "The id of the project's own WhatsApp Business phone number, as WhatsApp Manager shows it (digits), not the number itself. Read with source project, which needs it.",
		},
		"phone.sms.source": {
			description:   "Whose SMS provider account the sms channel sends from. project: the project's own Twilio, SNS or Azure account (provider, its values and its secret, all required). host_default: the server's own SMS sender, if the server has one; the operator assigns it, and the project's owners can choose it only where the server sets GATEWAY_SMS_OWNERS_MAY_CHOOSE_HOST_DEFAULT. none: the sms channel is refused. A project never uses the server's SMS account unless this says host_default.",
			allowedValues: integrationSources,
			defaultJSON:   `"` + IntegrationSourceNone + `"`,
		},
		"phone.sms.provider": {
			description:   "The project's own SMS provider. Read only with source project, which needs it, and only the block of the provider chosen is used.",
			allowedValues: smsProviders,
		},
		"phone.sms.twilio.account_sid": {
			description: "The SID of the project's own Twilio account: AC and 32 hexadecimal digits.",
		},
		"phone.sms.twilio.from": {
			description: "The number or messaging service the project's Twilio texts come from.",
			maxLength:   sms.MaxSenderLen,
		},
		"phone.sms.sns.region": {
			description: "The AWS region the project's own SNS is called in, such as us-east-1.",
		},
		"phone.sms.sns.access_key_id": {
			description: "The IAM access key id of the project's own AWS account. It names the key and is not a secret.",
		},
		"phone.sms.sns.sender_id": {
			description: "The optional alphanumeric sender id of the project's SNS texts, 1 to 11 letters, digits or hyphens.",
		},
		"phone.sms.azure.from": {
			description: "The number or sender id the project's Azure Communication Services texts come from.",
			maxLength:   sms.MaxSenderLen,
		},
		"phone.whatsapp.code_button": {
			description: "Says the project's template has a one-time-password (copy code) button, as authentication templates do, so each send gives the button the code too. Read with source project.",
		},
	}
	for _, secret := range projectSecretDefs {
		meta[secret.ConfigPath()] = projectSettingMeta{description: secret.Description, setByRPC: secret.SetByRPC()}
	}

	addOAuthSourceSettings(meta)
	addPolicySettings(meta)
	addConsoleSettings(meta)
	const (
		emptyUnset        = "Empty leaves it unset."
		emptyHostDefault  = "Empty leaves it unset, or takes the server's default when branding.source is host_default."
		emptyProjectBrand = "Empty falls back to the project's branding."
		sourceNotAProduct = "A project setting: a product's block refuses it."
		sourceDescription = "Whether the server's branding defaults (the GATEWAY_EMAIL_BRAND_* values, GATEWAY_EMAIL_LIST_UNSUBSCRIBE and GATEWAY_TOTP_ISSUER) fill in the fields the project leaves empty. host_default: they do; the operator assigns it, and the project's owners can choose it only where the server sets " + config.EnvBrandingOwnersMayChooseHostDefault + ". none or project (the default): the project shows only the branding it wrote itself, and nothing of the server's."
	)
	addBrandingSettings(meta, "branding", emptyHostDefault, emptyUnset)
	addBrandingSettings(meta, "products.*.branding", emptyProjectBrand, emptyProjectBrand)
	meta["branding.source"] = projectSettingMeta{
		description:   sourceDescription,
		allowedValues: integrationSources,
		defaultJSON:   `"` + IntegrationSourceNone + `"`,
	}
	meta["products.*.branding.source"] = projectSettingMeta{description: sourceNotAProduct}
	addLinksSettings(meta)
	return meta
}

// addLinksSettings describes the links section.
func addLinksSettings(meta map[string]projectSettingMeta) {
	const (
		reauth = " Only an owner can change it in the console, with a recent sign-in from a session that proved a second factor. It is audited as project_link_base_changed, and is told to the project's owners and to whoever made it."
		unset  = " Empty takes the server's default when links.source is host_default, else it is unset."
	)
	meta["links.source"] = projectSettingMeta{
		description: "Whether the server's link defaults (GATEWAY_APP_BASE_URL, GATEWAY_EMAIL_LINK_BASE_URL, GATEWAY_TENANT_INVITATION_PAGE_URL and GATEWAY_TENANT_MEMBERS_PAGE_URL) fill in the addresses the project leaves empty. host_default: they do; the operator assigns it, and the project's owners can choose it only where the server sets " +
			config.EnvLinksOwnersMayChooseHostDefault + ". none or project (the default): the project's links use only its own addresses and its primary auth domain, and a send that has none is refused rather than pointed at the server's app.",
		allowedValues: integrationSources,
		defaultJSON:   `"` + IntegrationSourceNone + `"`,
	}
	meta["links.app_base_url"] = projectSettingMeta{
		description: "The public address of the project's app. Emailed links to the app (magic link, email change, account setup, tenant invitation) and the cross-device login QR code are built on it. Empty uses the project's primary auth domain, then the server's default when links.source is host_default." + reauth,
		format:      SettingFormatHTTPSURL,
		maxLength:   maxLinkAddressLen,
	}
	meta["links.tenant_invitation_page_url"] = projectSettingMeta{
		description: "The page a tenant-invitation email links to, for an app that accepts invitations somewhere other than /auth/accept-invitation. Empty uses the app address." + unset + reauth,
		format:      SettingFormatHTTPSURL,
		maxLength:   maxLinkAddressLen,
	}
	meta["links.tenant_members_page_url"] = projectSettingMeta{
		description: "The page where a tenant's owners and admins manage its members, for the Open Members button of a help notice. Without one the notice has no button." + unset + reauth,
		format:      SettingFormatHTTPSURL,
		maxLength:   maxLinkAddressLen,
	}
}

// addConsoleSettings describes the console section. Its lists take their
// default only when absent or null; an empty list allows nothing.
func addConsoleSettings(meta map[string]projectSettingMeta) {
	const unsetOrEmpty = " Absent selects the default; an empty list allows nothing."
	meta["console.self_service_projects"] = projectSettingMeta{
		description: "Lets a console account create projects it owns (CreateProject). Who may sign in to the console at all is the developer project's access mode.",
	}
	meta["console.max_projects_per_account"] = projectSettingMeta{
		description: "How many projects one console account may own. 0 selects the default.",
		minimum:     bound(0),
		maximum:     bound(maxConsoleMaxProjectsPerAccount),
		defaultJSON: strconv.Itoa(defaultConsoleMaxProjectsPerAccount),
	}
	meta["console.owner_admission"] = projectSettingMeta{
		description:   "How an operator may make someone the owner of a project they did not create (AdminAppointProjectOwner): invitation mails a single-use set-up link, existing_account appoints a developer account at once, and verified_email gives the project to the first developer account that proves the address." + unsetOrEmpty,
		allowedValues: ownerAdmissionMethods,
		defaultJSON:   jsonList(defaultOwnerAdmission),
	}
	meta["console.owner_user_actions"] = projectSettingMeta{
		description:   "What an owner may do to their projects' users from the console. Reading them needs none of these. delete cannot be undone and is left out by default." + unsetOrEmpty,
		allowedValues: ownerUserActions,
		defaultJSON:   jsonList(defaultOwnerUserActions),
	}
	meta["console.owner_non_human_identity_actions"] = projectSettingMeta{
		description:   "What an owner may do to their projects' non-human identities from the console: create, update, suspend, reactivate, delete and transfer them, add and revoke their public keys, revoke their sessions, cap their role and allowed networks, suspend all of a project's identities at once, and manage the resource servers they are delegated tokens for. Reading them, their keys and their sessions needs none of these. Adding a key also needs a session with a second factor and a recent sign-in. Unset, every project owner gets all of them except delete, which cannot be undone, as soon as the server turns non-human identities on; name the ones to allow to narrow them, or an empty list to allow none. It is a list of its own so a host can let owners manage users and keep their hands off credentials, or the reverse." + unsetOrEmpty,
		allowedValues: nonHumanIdentityActions,
		defaultJSON:   jsonList(defaultNonHumanIdentityActions),
	}
	meta["console.owner_integrations"] = projectSettingMeta{
		description:   "The integrations of their projects owners may change from the console: webhooks (add, delete and re-key webhook subscriptions) and scim (issue and revoke the SCIM token). Reading them needs neither. A change also needs a session with a second factor and a recent sign-in." + unsetOrEmpty,
		allowedValues: ownerIntegrations,
		defaultJSON:   jsonList(ownerIntegrations),
	}
	meta["console.owner_editable_settings"] = projectSettingMeta{
		description:   "The sections of their projects' config owners may edit (UpdateProjectSettings). It can never name oauth or console, and of accounts owners edit only email_signup and username_signup, and of assurance only web and enforce." + unsetOrEmpty,
		allowedValues: ownerEditableChoices(),
		defaultJSON:   jsonList(defaultOwnerEditableSettings),
	}
	meta["console.reauthentication_max_age_seconds"] = projectSettingMeta{
		description: "How recently, in seconds, an owner must have signed in to act on a project's users. Absent selects the default.",
		minimum:     bound(minConsoleReauthMaxAgeSeconds),
		maximum:     bound(maxConsoleReauthMaxAgeSeconds),
		defaultJSON: strconv.Itoa(defaultConsoleReauthMaxAgeSeconds),
	}
}

// jsonList is values as a JSON array.
func jsonList(values []string) string {
	encoded, err := json.Marshal(values)
	if err != nil {
		panic(fmt.Sprintf("project settings catalog: encode %v: %v", values, err))
	}
	return string(encoded)
}

// addBrandingSettings describes the fields a product's branding block and the
// project's share under prefix. Both are held to the same rules
// (ProjectBrandingConfig.validate) and differ only in what an empty field
// falls back to: hostFallback says it for the fields the server has a default
// for, and unsetFallback for the others.
func addBrandingSettings(meta map[string]projectSettingMeta, prefix, hostFallback, unsetFallback string) {
	fallsBack := " " + hostFallback
	unset := " " + unsetFallback
	fields := map[string]projectSettingMeta{
		"product_name": {
			description: "The product name shown in the bodies of the emails sent." + fallsBack,
		},
		"email_from": {
			description: "The From address of the emails sent. It must be a bare address on a domain the project has verified (an auth domain, or a subdomain of one); a write naming any other domain is refused." + fallsBack,
			format:      SettingFormatEmail,
		},
		"email_from_name": {
			description: "The display name shown beside the From address." + fallsBack,
		},
		"logo_url": {
			description: "The logo shown in HTML email." + fallsBack,
			format:      SettingFormatHTTPSURL,
		},
		"primary_color": {
			description: "A CSS colour, such as #1a73e8, that tints HTML email." + fallsBack,
		},
		"support_email": {
			description: "The address people reply to: it is the Reply-To header and is shown in email footers." + fallsBack,
			format:      SettingFormatEmail,
		},
		"list_unsubscribe": {
			description: "The List-Unsubscribe header of the emails sent: up to three <mailto:address> or <https://...> entries, comma separated, in at most " + strconv.Itoa(email.MaxListUnsubscribeLen) + " bytes." + fallsBack,
		},
		"terms_url": {
			description: "The terms of service the emails link to." + unset,
			format:      SettingFormatHTTPSURL,
			maxLength:   maxPageURLLen,
		},
		"privacy_url": {
			description: "The privacy policy the emails link to." + unset,
			format:      SettingFormatHTTPSURL,
			maxLength:   maxPageURLLen,
		},
		"totp_issuer": {
			description: "The issuer authenticator apps show beside the account, for the product a request names or else the project. Empty uses the product name, else Identity." + fallsBack,
			maxLength:   config.MaxTOTPIssuerLen,
		},
		"email_link_base_url": {
			description: "The base URL of the pages that redeem password-reset and email-verification links. http is taken for a loopback host only, and the URL carries no userinfo, query or fragment. Empty falls back to the project's own base, then to the server's (GATEWAY_EMAIL_LINK_BASE_URL) when links.source is host_default, then to the app address. For the developer project's accounts the project console, which redeems their links itself, comes before the app address. Only an owner can change it in the console, with a recent sign-in from a session that proved a second factor. A change is audited as project_link_base_changed and told to the project's owners and to whoever made it.",
			format:      SettingFormatHTTPSURL,
			maxLength:   maxLinkAddressLen,
		},
	}
	for field, m := range fields {
		meta[prefix+settingPathSeparator+field] = m
	}
}

func bound(v int64) *int64 { return &v }
