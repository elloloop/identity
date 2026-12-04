package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/netguard"
)

// ProjectConfig is the typed view of a project's config_json blob. It is the
// single decode target for everything an operator can configure per project
// in the control plane, so callers never reach into a raw map. New
// per-project knobs are added as fields here, not as scattered map lookups.
//
// Unknown keys are tolerated (forward compatibility): a config written by a
// newer server still decodes on an older one, ignoring fields it does not
// understand.
type ProjectConfig struct {
	// Guardian controls fresh reauthentication and known adult admission for child accounts.
	Guardian      ProjectGuardianConfig      `json:"guardian"`
	AgeGate       ProjectAgeGateConfig       `json:"age_gate"`
	EmailDelivery ProjectEmailDeliveryConfig `json:"email_delivery"`

	// IDV holds whether the project's people must pass identity
	// verification. See ProjectIDVConfig.
	IDV ProjectIDVConfig `json:"idv"`

	// CORS holds the project's browser cross-origin policy.
	CORS ProjectCORSConfig `json:"cors"`

	// ReturnURLs holds the app URLs the project's browser flows may return
	// to. See ProjectReturnURLsConfig.
	ReturnURLs ProjectReturnURLsConfig `json:"return_urls"`

	// Branding holds the project's own branding: how its emails look, who
	// they come from, the legal pages they name and the issuer its
	// authenticator apps show. Every field is optional. A field the project
	// leaves empty is empty: it is never filled in from another project's or
	// the server's value. This lets one server brand two products (e.g. a
	// kids app and a B2B app) distinctly.
	Branding ProjectBrandingConfig `json:"branding"`

	// Links holds the addresses the project's emails and cross-device login
	// QR code point at. See ProjectLinksConfig.
	Links ProjectLinksConfig `json:"links"`

	// Passkey holds the project's WebAuthn relying-party identity: its own
	// rp_id and origin, which must sit under one of its verified auth domains,
	// or the server's GATEWAY_PASSKEY_* relying party where its source says
	// host_default. A project with neither has no passkeys.
	Passkey ProjectPasskeyConfig `json:"passkey"`

	// Login holds the project-wide login-method defaults applied to users
	// whose sign-in no tenant governs (the common case for a consumer pool). A
	// tenant's LoginPolicy, when one applies, fully overrides these.
	Login ProjectLoginConfig `json:"login"`

	// OAuth holds the project's own hosted-flow OAuth providers (the
	// Firebase-project model): each project enables and configures its own
	// Google/Microsoft/Apple/GitHub/OIDC providers, isolated from every other
	// project. A provider absent here is simply unavailable for the project,
	// EXCEPT the default project, which additionally inherits the env-configured
	// GATEWAY_OAUTH_* providers. Provider secrets are stored encrypted at rest
	// (see the *_enc fields).
	OAuth ProjectOAuthConfig `json:"oauth"`

	// Access holds the project's authentication access policy — the mode
	// (open/allowlist/invite/closed) that decides who may sign up, log in, and
	// accept invitations. It is DEFAULT-DENY: an empty or unset access block
	// (no mode) FAILS CLOSED and denies all authentication. A project must
	// explicitly set mode:open (or an allowlist/invite mode) to admit users.
	// See ProjectAccessConfig.
	Access ProjectAccessConfig `json:"access"`

	// Products holds the per-product settings for the products this project's
	// account pool signs into, keyed by product slug. Guardrails key on the
	// slug a client sends in the X-Product header: one account authenticates
	// everywhere, but each product's door checks the account's age band before
	// a session is issued for it, and a product absent here is unrestricted.
	// Branding keys on the product a reset or verification request names.
	// See ProjectProductsConfig.
	Products ProjectProductsConfig `json:"products"`
	// Assurance holds the project's client-attestation identity — the mobile
	// app(s) whose hardware attestations this project accepts. A platform
	// absent here is unavailable for the project, EXCEPT the default project,
	// which inherits the env-configured GATEWAY_ASSURANCE_* app identity. The
	// Play service-account key is stored encrypted at rest (see the *_enc
	// field). Orthogonal to Access: assurance authenticates the CLIENT, the
	// access mode governs which USERS may authenticate.
	Assurance ProjectAssuranceConfig `json:"assurance"`

	// Anonymous holds the project's anonymous-sign-in policy: whether the
	// project hands out credential-less sessions at all. Default OFF. Its
	// only key is `enabled` — retention is deployment-wide. Sign-in is
	// orthogonal to Access; the UPGRADE is not (signup semantics). See
	// ProjectAnonymousConfig.
	Anonymous ProjectAnonymousConfig `json:"anonymous"`

	// Jurisdictions holds the project's per-market age thresholds, keyed by
	// jurisdiction/market code (e.g. "IN", "US"). When configured, an
	// account's band derives from the thresholds of its resolved market
	// rather than the deployment-wide GATEWAY_AGEGATE_* pair. See
	// ProjectJurisdictionsConfig.
	Jurisdictions ProjectJurisdictionsConfig `json:"jurisdictions"`

	// Accounts holds the project's account-domain policy: the domain on
	// which every permanent account is issued an account address. Empty
	// issues none. See ProjectAccountsConfig.
	Accounts ProjectAccountsConfig `json:"accounts"`

	// Tenants holds the project's self-service tenant policy: whether a
	// signed-in user may create a tenant they own. Default OFF. See
	// ProjectTenantsConfig.
	Tenants ProjectTenantsConfig `json:"tenants"`

	// RateLimits holds the project's own per-address limit on each
	// customer-facing surface, counted per project, within the host's
	// ceiling. See ProjectRateLimitsConfig.
	RateLimits ProjectRateLimitsConfig `json:"rate_limits"`

	// Invitations holds the project's own caps on the tenant invitations it
	// sends, within the host's ceiling. See ProjectInvitationsConfig.
	Invitations ProjectInvitationsConfig `json:"invitations"`

	// ManagedHelp holds the project's own caps on the help-request notices
	// its managed accounts cause, within the host's ceiling. See
	// ProjectManagedHelpConfig.
	ManagedHelp ProjectManagedHelpConfig `json:"managed_help"`

	// Retention holds how long the project keeps what it holds about its
	// people, within the host's range. See ProjectRetentionConfig.
	Retention ProjectRetentionConfig `json:"retention"`

	// RecoveryEmails holds the project's policy for the additional addresses
	// an account may prove and keep. Default OFF. A control-plane project
	// only: the env-configured default project has no config_json and keeps
	// none. See ProjectRecoveryEmailsConfig.
	RecoveryEmails ProjectRecoveryEmailsConfig `json:"recovery_emails"`

	// Phone holds the project's phone-verification policy: its own switch,
	// whether a number belongs to one account, the countries accepted and
	// the delivery channels. Unset is the deployment's behaviour unchanged.
	// A control-plane project only. See ProjectPhoneConfig.
	Phone ProjectPhoneConfig `json:"phone"`

	// NonHumanIdentities holds the project's policy for its non-human
	// identities: who creates them, their keys, their tokens and when they
	// are suspended. See ProjectNonHumanIdentitiesConfig.
	NonHumanIdentities ProjectNonHumanIdentitiesConfig `json:"non_human_identities"`

	// Sessions, Lifetimes and Cooldowns hold how long the project's tokens,
	// links and codes last and how long it waits between messages to one
	// address, each within the server's bounds. See ProjectSessionsConfig.
	Sessions  ProjectSessionsConfig  `json:"sessions"`
	Lifetimes ProjectLifetimesConfig `json:"lifetimes"`
	Cooldowns ProjectCooldownsConfig `json:"cooldowns"`

	// OIDCProvider holds whether the project is an OpenID Connect provider
	// for its registered relying parties and the bounds it holds them to.
	// See ProjectOIDCProviderConfig.
	OIDCProvider ProjectOIDCProviderConfig `json:"oidc_provider"`

	// SAMLIDP holds whether the project is a SAML 2.0 identity provider. The
	// server's GATEWAY_SAML_IDP_ENABLED must be on as well, and the project's
	// entityID and endpoints are derived from its origin. See
	// ProjectSAMLIDPConfig.
	SAMLIDP ProjectSAMLIDPConfig `json:"saml_idp"`

	// Console holds what the project console lets project owners do: create
	// projects, be appointed owner, act on their projects' users, and which
	// settings they edit. It takes effect only in the developer project's
	// config (GATEWAY_DEVELOPER_PROJECT_ID). See ProjectConsoleConfig.
	Console ProjectConsoleConfig `json:"console"`
}

// ProjectAgeGateConfig is what a project asks of its accounts' age. It changes
// nothing for a sibling project: the server's own values reach a project only
// where its Source says host_default.
type ProjectAgeGateConfig struct {
	// Source says whether the project also takes the server's
	// GATEWAY_AGEGATE_REQUIRE_DOB and GATEWAY_MINOR_DATA_MINIMIZATION. Only
	// host_default does; otherwise the two settings below are all there is.
	Source string `json:"source"`
	// RequireDOB makes every account give a date of birth.
	RequireDOB bool `json:"require_dob"`
	// MinorDataMinimization stops the project collecting optional personal
	// data from accounts the age gate classifies as children.
	MinorDataMinimization bool `json:"minor_data_minimization"`
}

// ProjectGuardianConfig is what a guardian must prove before acting on a child
// account. A project may strengthen the server's rule; only its host_default
// source lets it share the server's looser one.
type ProjectGuardianConfig struct {
	// Source says whether the project takes the server's
	// GATEWAY_GUARDIAN_STEPUP_ALLOW_NO_PASSWORD, which lets a guardian with
	// no password act on a child without proof. Only host_default does;
	// otherwise a guardian with no password must prove a passkey.
	Source string `json:"source"`
	// RequireStepUp disallows the deployment-wide passwordless exception.
	RequireStepUp bool `json:"require_step_up"`
	// RequireAdultProfile requires an active human with a known adult age
	// band.
	RequireAdultProfile bool `json:"require_adult_profile"`
}

// ProjectOAuthConfig is a project's per-provider hosted-flow OAuth
// configuration. Each field is a pointer so "absent" (nil) is distinct from
// "present but empty" — only a present provider is built for the project. The
// keys mirror the login `provider` argument callers pass ("google",
// "microsoft", "apple", "github", "oidc"). Like every other provider, a
// project's GitHub provider is configured here; the env GATEWAY_OAUTH_GITHUB_*
// credentials remain the DEFAULT project's provider only.
type ProjectOAuthConfig struct {
	Google    *ProjectOAuthGoogle    `json:"google,omitempty"`
	Microsoft *ProjectOAuthMicrosoft `json:"microsoft,omitempty"`
	Apple     *ProjectOAuthApple     `json:"apple,omitempty"`
	GitHub    *ProjectOAuthGitHub    `json:"github,omitempty"`
	OIDC      *ProjectOAuthOIDC      `json:"oidc,omitempty"`
	// Hosts holds the per-host client overrides (ADR-0019), keyed by the host
	// a flow's callback URL is on and then by provider key: on that host the
	// provider signs in through this client instead of its base one.
	Hosts ProjectOAuthHosts `json:"hosts,omitempty"`
}

// ProjectOAuthHosts holds a project's host clients (ADR-0019), keyed by the
// callback host they apply on.
type ProjectOAuthHosts map[string]ProjectOAuthHostClients

// ProjectOAuthHostClients is one callback host's clients, keyed by provider.
type ProjectOAuthHostClients map[string]ProjectOAuthHostClient

// UnmarshalJSON decodes each host's clients under the built-in provider keys.
// Any other provider key is skipped unread, as an unknown key under "oauth"
// is, so an entry a newer binary wrote never stops this one loading the
// project. An entry that does not decode is reported by its host, and a
// built-in provider's entry also by its provider, the path validate reports
// a bad entry by.
func (h *ProjectOAuthHosts) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("oauth.hosts: %w", err)
	}
	if raw == nil {
		*h = nil
		return nil
	}
	hosts := make(ProjectOAuthHosts, len(raw))
	for host, value := range raw {
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(value, &entries); err != nil {
			return fmt.Errorf("oauth.hosts[%q]: %w", host, err)
		}
		clients := ProjectOAuthHostClients{}
		for provider, value := range entries {
			if !isOAuthProviderKey(provider) {
				continue
			}
			var client ProjectOAuthHostClient
			if err := json.Unmarshal(value, &client); err != nil {
				return fmt.Errorf("oauth.hosts[%q].%s: %w", host, provider, err)
			}
			clients[provider] = client
		}
		hosts[host] = clients
	}
	*h = hosts
	return nil
}

// ProjectOAuthHostClient is the client a provider uses on one callback host
// (ADR-0019). It replaces only the base provider's client identity: ClientID,
// and for every provider but Apple, whose base key signs for any Services ID of
// its team, the encrypted ClientSecretEnc.
type ProjectOAuthHostClient struct {
	ClientID        string `json:"client_id"`
	ClientSecretEnc string `json:"client_secret_enc,omitempty"`
}

// ProjectOAuthGoogle configures the project's Google provider. ClientID and
// ClientSecretEnc drive the hosted (code-exchange) flow; the URL fields are
// optional overrides that default to the live Google endpoints (used by tests /
// self-hosted proxies). NativeAudiences drives the native (mobile-SDK ID-token)
// flow independently — a project may configure hosted, native, or both.
type ProjectOAuthGoogle struct {
	// Source says whose client signs users in: IntegrationSourceProject (the
	// client below), IntegrationSourceHostDefault (the server's own client, the
	// one every project that chose it shares) or IntegrationSourceNone. Empty
	// is the project's own client when this block configures one, as before
	// sources existed, and otherwise none, except for the default project,
	// which is the host's own and uses the server's client.
	Source string `json:"source,omitempty"`
	// Prompt is the OAuth `prompt` sent on the authorization request, one of
	// oauthPrompts. Empty sends none for the project's own client and the
	// server's GATEWAY_OAUTH_PROMPT for the server's.
	Prompt           string `json:"prompt,omitempty"`
	ClientID         string `json:"client_id"`
	ClientSecretEnc  string `json:"client_secret_enc"`
	AuthorizationURL string `json:"authorization_url,omitempty"`
	TokenURL         string `json:"token_url,omitempty"`
	JWKSURL          string `json:"jwks_url,omitempty"`
	Issuer           string `json:"issuer,omitempty"`
	// NativeAudiences is the accepted native ID-token `aud` allow-list for this
	// project — the web client id plus every per-platform (iOS/Android) OAuth
	// client id a native SDK presents. Empty disables Google native login for
	// the project (unless it is the default project, which falls back to the
	// GATEWAY_NATIVE_OAUTH_GOOGLE_AUDIENCES env seed).
	NativeAudiences []string `json:"native_audiences,omitempty"`
}

// ProjectOAuthMicrosoft configures the project's Microsoft (Azure AD) provider.
// ClientID/ClientSecretEnc drive the hosted flow; NativeAudiences drives the
// native flow; TenantID/IssuerFormat pin the accepted issuer for both. A
// single-tenant project sets TenantID so only its tenant's tokens are accepted;
// leaving it empty keeps the multi-tenant default (issuer derived from the
// token's own `tid`).
type ProjectOAuthMicrosoft struct {
	// Source and Prompt are as on ProjectOAuthGoogle.
	Source          string `json:"source,omitempty"`
	Prompt          string `json:"prompt,omitempty"`
	ClientID        string `json:"client_id"`
	ClientSecretEnc string `json:"client_secret_enc"`
	TenantID        string `json:"tenant_id,omitempty"`
	IssuerFormat    string `json:"issuer_format,omitempty"`
	// AllowedTenants is a multi-tenant allow-list of Azure AD directory (tenant)
	// GUIDs: when non-empty, a Microsoft token whose `tid` is not a member is
	// rejected (hosted + native). It is the several-trusted-tenants counterpart
	// to the single-tenant TenantID pin, and closes the nOAuth account-takeover
	// vector for apps that accept more than one tenant — a token from any tenant
	// NOT on the list can no longer assert a victim's email. Entries must be
	// GUIDs (a domain-form string can never match a token's `tid`). Empty imposes
	// no allow-list.
	AllowedTenants []string `json:"allowed_tenants,omitempty"`
	// NativeAudiences is the accepted native ID-token `aud` allow-list for this
	// project. Empty disables Microsoft native login for the project (unless it
	// is the default project, which falls back to the
	// GATEWAY_NATIVE_OAUTH_MICROSOFT_AUDIENCES env seed).
	NativeAudiences []string `json:"native_audiences,omitempty"`
}

// ProjectOAuthApple configures the project's Apple provider. Apple has no
// client secret; the hosted flow signs a client assertion with a private key,
// stored encrypted at rest as PrivateKeyEnc. NativeAudiences drives the native
// flow independently — a project may configure hosted, native, or both.
type ProjectOAuthApple struct {
	// Source is as on ProjectOAuthGoogle.
	Source        string `json:"source,omitempty"`
	ClientID      string `json:"client_id"`
	TeamID        string `json:"team_id"`
	KeyID         string `json:"key_id"`
	PrivateKeyEnc string `json:"private_key_enc"`
	// NativeAudiences is the accepted native ID-token `aud` allow-list for this
	// project — the Services ID plus every native bundle id. Empty disables
	// Apple native login for the project (unless it is the default project,
	// which falls back to the GATEWAY_NATIVE_OAUTH_APPLE_AUDIENCES env seed).
	NativeAudiences []string `json:"native_audiences,omitempty"`
}

// ProjectOAuthGitHub configures the project's GitHub provider. GitHub OAuth is
// NOT OIDC and has no ID token, so it is HOSTED-ONLY: ClientID and
// ClientSecretEnc drive the code→access_token exchange, after which the provider
// reads the user's profile and primary verified email from the GitHub REST API.
// The URL fields are optional overrides that default to the live GitHub
// endpoints (used by tests / self-hosted GitHub Enterprise proxies).
type ProjectOAuthGitHub struct {
	// Source is as on ProjectOAuthGoogle.
	Source           string `json:"source,omitempty"`
	ClientID         string `json:"client_id"`
	ClientSecretEnc  string `json:"client_secret_enc"`
	AuthorizationURL string `json:"authorization_url,omitempty"`
	TokenURL         string `json:"token_url,omitempty"`
	UserURL          string `json:"user_url,omitempty"`
	UserMailURL      string `json:"user_mail_url,omitempty"`
}

// ProjectOAuthOIDC configures the project's generic OIDC provider, registered
// under the fixed key "oidc". Endpoints are discovered from Issuer's
// well-known document (or DiscoveryURL when set), mirroring the env OIDC
// provider — there are no per-endpoint overrides to keep dead knobs out.
type ProjectOAuthOIDC struct {
	// Source is as on ProjectOAuthGoogle.
	Source          string `json:"source,omitempty"`
	ClientID        string `json:"client_id"`
	ClientSecretEnc string `json:"client_secret_enc"`
	Issuer          string `json:"issuer,omitempty"`
	DiscoveryURL    string `json:"discovery_url,omitempty"`
	// Scopes is a space-separated scope list; "openid" is always ensured by
	// the provider. Empty defaults to "openid email profile".
	Scopes string `json:"scopes,omitempty"`
}

// nativeAudiences returns the project's accepted native ID-token `aud`
// allow-list for a provider key ("google"/"apple"/"microsoft"), or nil when the
// project did not configure native audiences for it. The provider key is
// already lower-cased/trimmed by the caller.
func (c ProjectOAuthConfig) nativeAudiences(provider string) []string {
	switch provider {
	case "google":
		if c.Google != nil {
			return c.Google.NativeAudiences
		}
	case "apple":
		if c.Apple != nil {
			return c.Apple.NativeAudiences
		}
	case "microsoft":
		if c.Microsoft != nil {
			return c.Microsoft.NativeAudiences
		}
	}
	return nil
}

// ProjectBrandingConfig is the branding of a project, or of one of its
// products (products.<slug>.branding, which overrides the project's field by
// field): what its emails look like, who they come from, where their links
// lead, which legal pages they name and the issuer its authenticator apps
// show. All fields are optional.
type ProjectBrandingConfig struct {
	// Source says where the fields below the project leaves empty come from:
	// the project's own values only (IntegrationSourceProject, or none, the
	// default) or, for each field the project leaves empty, the server's
	// default for it (IntegrationSourceHostDefault, which the operator
	// assigns, and owners may choose only where the host lets them). A
	// project never shows the server's brand unless this says host_default.
	// Read from the project's block only: a product's block refuses it.
	Source string `json:"source"`

	// ProductName is the human-facing product name shown in email bodies
	// (e.g. "Acme Kids").
	ProductName string `json:"product_name"`

	// EmailFrom is the bare From address for the mail
	// (e.g. "no-reply@kids.example.com"). Its domain must be one the project
	// has verified (an auth domain, or a subdomain of one): a write that names
	// any other is refused.
	EmailFrom string `json:"email_from"`

	// EmailFromName is the display name shown in the From header
	// (e.g. "Acme Kids").
	EmailFromName string `json:"email_from_name"`

	// LogoURL is an absolute https URL to the product logo, shown in HTML
	// email. Empty omits the logo.
	LogoURL string `json:"logo_url"`

	// PrimaryColor is a CSS colour (e.g. "#1a73e8") used to tint branded
	// HTML email.
	PrimaryColor string `json:"primary_color"`

	// SupportEmail is the address users can reply to / contact. When set it
	// drives the Reply-To header and is shown in email footers. Empty omits
	// Reply-To.
	SupportEmail string `json:"support_email"`

	// ListUnsubscribe is the List-Unsubscribe header value of the mail: one or
	// more <mailto:...> or <https://...> entries, comma separated. Empty omits
	// the header.
	ListUnsubscribe string `json:"list_unsubscribe"`

	// TermsURL and PrivacyURL are the absolute https URLs of the terms of
	// service and the privacy policy. Emails link to each that is set. Empty
	// omits the link.
	TermsURL   string `json:"terms_url"`
	PrivacyURL string `json:"privacy_url"`

	// EmailLinkBaseURL is the base URL of the pages that redeem
	// password-reset and email-verification links (e.g.
	// "https://signin.kids.example.com"): the links become
	// <base>/reset-password?token=... and <base>/verify-email?token=.... Empty
	// falls back (in a product's block, to the project's base first) to the
	// project console for the developer project, which redeems them there
	// when the console is on, else /auth/... on the project's primary auth
	// domain.
	EmailLinkBaseURL string `json:"email_link_base_url"`

	// TOTPIssuer is the issuer authenticator apps show beside the account
	// (an otpauth issuer), for the product a request names (X-Product) or
	// else the project. Empty uses the product name, else the neutral
	// "Identity".
	TOTPIssuer string `json:"totp_issuer"`
}

// ProjectPasskeyConfig is the per-project WebAuthn relying-party identity. A
// project's passkeys are registered under its own relying party, or under the
// host's where its Source says host_default; with neither it has none. The
// host's GATEWAY_PASSKEY_RELYING_PARTIES, which picks a relying party by
// request host, is part of what host_default means (ADR-0020).
type ProjectPasskeyConfig struct {
	// Source says whose relying party the project's passkeys use: its own
	// (RPID and Origin) or the host's (host_default).
	Source string `json:"source"`

	// RPID is the WebAuthn relying-party id (an effective domain, no scheme
	// or port, e.g. "kids.example.com"). It is the host of one of the
	// project's verified auth domains, or a registrable parent of one.
	RPID string `json:"rp_id"`

	// RPName is the human-facing relying-party name. Empty uses RPID.
	RPName string `json:"rp_name"`

	// Origin is the expected WebAuthn origin (scheme+host(+port), e.g.
	// "https://kids.example.com"). Its host is RPID or a subdomain of it, and
	// is itself one of the project's verified auth domains or a subdomain of
	// one.
	Origin string `json:"origin"`
}

// Validate checks the optional branding/passkey blocks are well-formed when
// set. It is invariant-only: every field stays optional (an unset field is
// valid and means "fall back to the global default"); a *set* field that is
// malformed is a configuration error the write path must reject rather than
// persist a value that would later produce a broken email or a passkey that
// silently never validates.
func (c ProjectConfig) Validate() error {
	if err := c.Branding.validate(); err != nil {
		return err
	}
	if err := c.Links.validate(); err != nil {
		return err
	}
	if err := c.Passkey.validate(); err != nil {
		return err
	}
	if err := c.IDV.validate(); err != nil {
		return err
	}
	if err := c.ReturnURLs.validate(); err != nil {
		return err
	}
	if err := c.OAuth.validate(); err != nil {
		return err
	}
	if err := c.Access.validate(); err != nil {
		return err
	}
	if err := c.Products.validate(); err != nil {
		return err
	}
	if err := c.Assurance.validate(); err != nil {
		return err
	}
	if err := c.Anonymous.validate(); err != nil {
		return err
	}
	if err := c.Jurisdictions.validate(); err != nil {
		return err
	}
	for _, check := range []struct{ field, source string }{
		{"age_gate.source", c.AgeGate.Source},
		{"guardian.source", c.Guardian.Source},
		{"cors.source", c.CORS.Source},
	} {
		if err := validateIntegrationSource(check.field, check.source); err != nil {
			return err
		}
	}
	if err := c.Accounts.validate(); err != nil {
		return err
	}
	if err := c.RecoveryEmails.validate(); err != nil {
		return err
	}
	if err := c.Phone.validate(); err != nil {
		return err
	}
	if err := c.EmailDelivery.validate(); err != nil {
		return err
	}
	if err := c.NonHumanIdentities.validate(); err != nil {
		return err
	}
	if err := c.SAMLIDP.validate(); err != nil {
		return err
	}
	if err := c.OIDCProvider.validate(); err != nil {
		return err
	}
	if err := c.validateLimits(); err != nil {
		return err
	}
	if err := c.validatePolicy(nil); err != nil {
		return err
	}
	return c.Console.validate()
}

// validate rejects a present-but-incomplete provider block. A provider block
// may enable the hosted flow (code exchange), the native flow (mobile-SDK
// ID-token verification via native_audiences), or both — independently. The
// rules per block are:
//
//   - hosted credentials, when ANY are present, must be COMPLETE (a half-filled
//     hosted block fails the write rather than silently producing a provider
//     that can never complete a login);
//   - a block with no hosted credentials is valid only if it enables the native
//     flow (native_audiences non-empty); a wholly empty block is a config error.
//
// Absent providers (nil) are valid — they mean "not enabled for this project".
// URL fields are validated when set. Secrets are opaque ciphertext here
// (validated at decrypt time), so only their presence is checked.
func (c ProjectOAuthConfig) validate() error {
	if c.Google != nil {
		if err := c.Google.validate(); err != nil {
			return err
		}
	}
	if c.Microsoft != nil {
		if err := c.Microsoft.validate(); err != nil {
			return err
		}
	}
	if c.Apple != nil {
		if err := c.Apple.validate(); err != nil {
			return err
		}
	}
	if c.GitHub != nil {
		if err := c.GitHub.validate(); err != nil {
			return err
		}
	}
	if c.OIDC != nil {
		if err := c.OIDC.validate(); err != nil {
			return err
		}
	}
	for host, clients := range c.Hosts {
		if normalized, err := normalizeCallbackHost(host); err != nil || normalized != host {
			return fmt.Errorf("oauth.hosts key %q must be a lower-case hostname with no scheme, port or path", host)
		}
		for provider, client := range clients {
			if err := client.validate(provider); err != nil {
				return fmt.Errorf("oauth.hosts[%q].%w", host, err)
			}
		}
	}
	return nil
}

// validate rejects an override that names no client, an unknown provider, a
// missing secret, or an Apple secret (Apple's base key signs for its client).
func (h ProjectOAuthHostClient) validate(provider string) error {
	switch provider {
	case oauthProviderGoogle, oauthProviderMicrosoft, oauthProviderGitHub, oauthProviderOIDC:
		if h.ClientID == "" || h.ClientSecretEnc == "" {
			return fmt.Errorf("%s requires client_id and client_secret_enc", provider)
		}
	case oauthProviderApple:
		if h.ClientID == "" {
			return errors.New("apple requires client_id")
		}
		if h.ClientSecretEnc != "" {
			return errors.New("apple takes no client_secret_enc: its key is the base provider's")
		}
	default:
		return fmt.Errorf("%s is not an oauth provider", provider)
	}
	return nil
}

func (g *ProjectOAuthGoogle) validate() error {
	if err := validateOAuthSource("oauth.google", g.Source, g.Prompt); err != nil {
		return err
	}
	hosted := g.ClientID != "" || g.ClientSecretEnc != ""
	if hosted && (g.ClientID == "" || g.ClientSecretEnc == "") {
		return errors.New("oauth.google requires client_id and client_secret_enc")
	}
	if !hosted && len(g.NativeAudiences) == 0 && !oauthBlockNeedsNoClient(g.Source) {
		return errors.New("oauth.google requires client_id and client_secret_enc, or native_audiences")
	}
	for field, raw := range map[string]string{
		"oauth.google.authorization_url": g.AuthorizationURL,
		"oauth.google.token_url":         g.TokenURL,
		"oauth.google.jwks_url":          g.JWKSURL,
	} {
		if raw != "" {
			if err := netguard.ValidateHTTPSURL(raw, field); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *ProjectOAuthMicrosoft) validate() error {
	if err := validateOAuthSource("oauth.microsoft", m.Source, m.Prompt); err != nil {
		return err
	}
	hosted := m.ClientID != "" || m.ClientSecretEnc != ""
	if hosted && (m.ClientID == "" || m.ClientSecretEnc == "") {
		return errors.New("oauth.microsoft requires client_id and client_secret_enc")
	}
	if !hosted && len(m.NativeAudiences) == 0 && !oauthBlockNeedsNoClient(m.Source) {
		return errors.New("oauth.microsoft requires client_id and client_secret_enc, or native_audiences")
	}
	// The issuer is built with fmt.Sprintf(IssuerFormat, tid), so the format
	// must carry exactly one %s verb. A format with zero or extra verbs would
	// render a malformed issuer (…%!(EXTRA…) / %!s(MISSING)) that no real
	// token could ever match, silently failing every login — reject it at
	// author time. Both the write path and resolution enforce this.
	if m.IssuerFormat != "" {
		if err := validateSingleStringVerb(m.IssuerFormat, "oauth.microsoft.issuer_format"); err != nil {
			return err
		}
	}
	// tenant_id pins verification (tid == tenant_id) for a concrete GUID, so a
	// domain-form pin would reject every login. Accept empty (no pin), a meta
	// value (multi-tenant), or a GUID; reject anything else at author time.
	if !config.ValidMicrosoftTenantPin(m.TenantID) {
		return fmt.Errorf("oauth.microsoft.tenant_id %q must be an Azure AD directory (tenant) GUID, "+
			"a meta value (common/organizations/consumers), or empty (a verified-domain string can never match a token's tid)",
			m.TenantID)
	}
	for _, t := range m.AllowedTenants {
		if !config.ValidMicrosoftTenant(t) {
			return fmt.Errorf("oauth.microsoft.allowed_tenants entry %q must be an Azure AD directory (tenant) GUID "+
				"(a verified-domain string can never match a token's tid)", t)
		}
	}
	return nil
}

func (a *ProjectOAuthApple) validate() error {
	if err := validateOAuthSource("oauth.apple", a.Source, ""); err != nil {
		return err
	}
	hosted := a.ClientID != "" || a.TeamID != "" || a.KeyID != "" || a.PrivateKeyEnc != ""
	if hosted && (a.ClientID == "" || a.TeamID == "" || a.KeyID == "" || a.PrivateKeyEnc == "") {
		return errors.New("oauth.apple requires client_id, team_id, key_id, and private_key_enc")
	}
	if !hosted && len(a.NativeAudiences) == 0 && !oauthBlockNeedsNoClient(a.Source) {
		return errors.New("oauth.apple requires client_id, team_id, key_id, and private_key_enc, or native_audiences")
	}
	return nil
}

func (g *ProjectOAuthGitHub) validate() error {
	if err := validateOAuthSource("oauth.github", g.Source, ""); err != nil {
		return err
	}
	// GitHub is hosted-only (no native ID-token flow), so both credentials are
	// required unless the block names no client of its own (source host_default
	// or none): there is no native_audiences alternative that would make a
	// credential-less block valid.
	hosted := g.ClientID != "" || g.ClientSecretEnc != ""
	if (hosted || !oauthBlockNeedsNoClient(g.Source)) && (g.ClientID == "" || g.ClientSecretEnc == "") {
		return errors.New("oauth.github requires client_id and client_secret_enc")
	}
	for field, raw := range map[string]string{
		"oauth.github.authorization_url": g.AuthorizationURL,
		"oauth.github.token_url":         g.TokenURL,
		"oauth.github.user_url":          g.UserURL,
		"oauth.github.user_mail_url":     g.UserMailURL,
	} {
		if raw != "" {
			if err := netguard.ValidateHTTPSURL(raw, field); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *ProjectOAuthOIDC) validate() error {
	if err := validateOAuthSource("oauth.oidc", o.Source, ""); err != nil {
		return err
	}
	hosted := o.ClientID != "" || o.ClientSecretEnc != "" || o.Issuer != "" || o.DiscoveryURL != ""
	if !hosted && oauthBlockNeedsNoClient(o.Source) {
		return nil
	}
	if o.ClientID == "" || o.ClientSecretEnc == "" {
		return errors.New("oauth.oidc requires client_id and client_secret_enc")
	}
	if o.Issuer == "" && o.DiscoveryURL == "" {
		return errors.New("oauth.oidc requires issuer or discovery_url")
	}
	if o.Issuer != "" {
		if err := netguard.ValidateHTTPSURL(o.Issuer, "oauth.oidc.issuer"); err != nil {
			return err
		}
	}
	if o.DiscoveryURL != "" {
		if err := netguard.ValidateHTTPSURL(o.DiscoveryURL, "oauth.oidc.discovery_url"); err != nil {
			return err
		}
	}
	return nil
}

// source is the project's source for the server's branding defaults: none
// when it chose none.
func (b ProjectBrandingConfig) source() string {
	if b.Source == "" {
		return IntegrationSourceNone
	}
	return b.Source
}

func (b ProjectBrandingConfig) validate() error {
	if err := validateIntegrationSource("branding.source", b.Source); err != nil {
		return err
	}
	if b.EmailFrom != "" {
		if _, err := mail.ParseAddress(b.EmailFrom); err != nil {
			return fmt.Errorf("branding.email_from %q is not a valid address: %w", b.EmailFrom, err)
		}
	}
	if b.SupportEmail != "" {
		if _, err := mail.ParseAddress(b.SupportEmail); err != nil {
			return fmt.Errorf("branding.support_email %q is not a valid address: %w", b.SupportEmail, err)
		}
	}
	if b.LogoURL != "" {
		if err := netguard.ValidateHTTPSURL(b.LogoURL, "branding.logo_url"); err != nil {
			return err
		}
	}
	for _, page := range []struct{ field, value string }{
		{"branding.terms_url", b.TermsURL},
		{"branding.privacy_url", b.PrivacyURL},
	} {
		if err := validatePageURL(page.value, page.field); err != nil {
			return err
		}
	}
	if err := email.ValidateListUnsubscribe(b.ListUnsubscribe); err != nil {
		return fmt.Errorf("branding.list_unsubscribe: %w", err)
	}
	if err := validateLinkAddress("branding.email_link_base_url", b.EmailLinkBaseURL); err != nil {
		return err
	}
	if err := config.ValidateTOTPIssuer(b.TOTPIssuer); err != nil {
		return fmt.Errorf("branding.totp_issuer: %w", err)
	}
	return nil
}

// maxPageURLLen bounds a legal page's URL (branding.terms_url, privacy_url).
const maxPageURLLen = 2048

// validatePageURL holds an optional URL a user is sent to, such as a terms
// page, to an absolute https URL with no userinfo, no spaces and no control
// characters. Empty is valid.
func validatePageURL(raw, field string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > maxPageURLLen {
		return fmt.Errorf("%s must be at most %d bytes", field, maxPageURLLen)
	}
	if err := netguard.ValidateHTTPSURL(raw, field); err != nil {
		return err
	}
	if u, err := url.Parse(raw); err != nil || u.User != nil || strings.ContainsFunc(raw, unicode.IsSpace) || strings.ContainsFunc(raw, unicode.IsControl) {
		return fmt.Errorf("%s must not carry userinfo, spaces or control characters", field)
	}
	return nil
}

func (p ProjectPasskeyConfig) validate() error {
	if err := validateIntegrationSource("passkey.source", p.Source); err != nil {
		return err
	}
	if p.RPID != "" {
		// An RP-ID is a bare effective domain: no scheme, no port, no path.
		if strings.ContainsAny(p.RPID, "/:") {
			return fmt.Errorf("passkey.rp_id %q must be a bare domain (no scheme, port, or path)", p.RPID)
		}
	}
	if p.Origin != "" {
		if err := validateHTTPURL(p.Origin, "passkey.origin"); err != nil {
			return err
		}
	}
	return nil
}

// validateSingleStringVerb rejects a fmt format string that does not contain
// exactly one %s verb (and no other verb). A literal percent (%%) is allowed.
func validateSingleStringVerb(format, field string) error {
	stripped := strings.ReplaceAll(format, "%%", "")
	if strings.Count(stripped, "%s") != 1 || strings.Count(stripped, "%") != 1 {
		return fmt.Errorf("%s %q must contain exactly one %%s verb", field, format)
	}
	return nil
}

func validateHTTPURL(raw, field string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s %q is not a valid URL: %w", field, raw, err)
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("%s %q must be an absolute http(s):// origin", field, raw)
	}
	return nil
}

// ProjectLoginConfig is the project-wide login-method default, layered UNDER
// any tenant LoginPolicy (tenant overrides project overrides global). It lets
// an operator constrain authentication for an ENTIRE project — e.g. a kids
// pool that disables passkeys/OAuth/SSO — for users whose email domain no
// tenant that governs sign-in (governsSignIn) has verified, who would
// otherwise get no restriction at all.
//
// The zero value is "no project-wide restriction", so an existing project
// with empty config_json behaves exactly as before.
type ProjectLoginConfig struct {
	// AllowedMethods is a comma-separated allow-list of login method tokens
	// (see service LoginMethod*). Empty means no project-wide restriction.
	AllowedMethods string `json:"allowed_methods"`
	// Require2FA forces a second factor after the primary method for every
	// user in the project who is not governed by a tenant policy.
	Require2FA bool `json:"require_2fa"`
	// Source is where a value of this section the project leaves unset
	// comes from: none (or project) the compiled default, host_default the
	// server's own value. It governs the switches, the password rule and the
	// lockout below, not allowed_methods or require_2fa.
	Source string `json:"source"`
	// RequireVerifiedEmail is on or off: whether an account with an
	// unproven address gets no session. Unset follows Source.
	RequireVerifiedEmail string `json:"require_verified_email"`
	// PasswordSignup, PasskeySignup, PasswordlessSignup and PasswordReset
	// are on or off: whether people may create a password account, sign up
	// with a passkey, be created by a verified code or link, or reset their
	// own password. Unset follows Source.
	PasswordSignup     string `json:"password_signup"`
	PasskeySignup      string `json:"passkey_signup"`
	PasswordlessSignup string `json:"passwordless_signup"`
	PasswordReset      string `json:"password_reset"`
	// PasswordMinLength is the shortest password the project accepts, from
	// the compiled minimum to bcrypt's longest. 0 selects the default. A
	// tenant's own policy can only raise it.
	PasswordMinLength int `json:"password_min_length"`
	// LockoutMaxFailedAttempts is the consecutive failed password sign-ins
	// that lock an account, and LockoutSeconds how long it stays locked. 0
	// selects the default.
	LockoutMaxFailedAttempts int `json:"lockout_max_failed_attempts"`
	LockoutSeconds           int `json:"lockout_seconds"`
}

// Access modes an operator selects per project via config_json `access.mode`
// (and, for the env-configured default project, via
// GATEWAY_DEFAULT_PROJECT_ACCESS_MODE). The mode is REQUIRED to authenticate:
// an unset/empty/unrecognized mode denies (see enforceProjectAccess). This is
// the deliberate default-DENY posture — the inverse of an opt-in allowlist —
// so a project (or a whole deployment) that has not been explicitly opened
// cannot authenticate anyone.
const (
	// AccessModeOpen permits everyone — signup and login are unrestricted.
	// This reproduces the pre-access-control behavior; a consumer product
	// that wants open self-signup sets this explicitly.
	AccessModeOpen = "open"
	// AccessModeAllowlist permits only a user whose canonical email is in
	// AllowedEmails OR whose domain is in AllowedDomains — for BOTH signup and
	// login (and invitation acceptance). Requires at least one entry.
	AccessModeAllowlist = "allowlist"
	// AccessModeInvite denies self-signup but permits login for an already
	// provisioned user and permits admin-issued invitation acceptance — genuine
	// per-project invite-only, independent of the deployment-global signup
	// toggles. AllowedEmails/AllowedDomains are unused (rejected if supplied).
	AccessModeInvite = "invite"
	// AccessModeClosed denies everyone — signup, login, and invitation
	// acceptance all fail. The explicit "this project is sealed" mode.
	AccessModeClosed = "closed"
)

// accessModes are the modes access.mode takes, in the order they are
// documented.
var accessModes = []string{AccessModeOpen, AccessModeAllowlist, AccessModeInvite, AccessModeClosed}

// ProjectAccessConfig is the per-project authentication access policy, parsed
// from config_json `access` (or, for the default project, assembled from env).
// Its Mode selects one of the four behaviors above; AllowedEmails/AllowedDomains
// apply only to AccessModeAllowlist.
//
// Fail direction — DEFAULT-DENY. Unlike the login-method policy
// (login_policy_enforce.go), which fails OPEN so a misconfiguration never locks
// a tenant out, access control exists to gate membership, so an unset/empty/
// unrecognized mode DENIES (enforceProjectAccess), and a malformed access block
// is rejected by ParseProjectConfig — which makes the project resolver refuse
// the project entirely rather than silently resolve it open.
type ProjectAccessConfig struct {
	// Mode is one of AccessMode{Open,Allowlist,Invite,Closed}. Empty/unset or
	// unrecognized is treated as deny-all at enforcement time.
	Mode string `json:"mode"`

	// AllowedEmails is the explicit per-address allowlist for AccessModeAllowlist.
	// Entries are validated as well-formed emails and canonicalized
	// (emailaddr.Canonicalize) at parse time, so a listed alice.smith+tag@gmail.com
	// matches a login as alicesmith@gmail.com.
	AllowedEmails []string `json:"allowed_emails"`

	// AllowedDomains is the allowlist of email domains (the part after '@') for
	// AccessModeAllowlist. Entries are canonicalized (emailaddr.CanonicalizeDomain —
	// lower-cased, IDN-punycoded, googlemail.com folded to gmail.com) at parse
	// time. A user whose email domain is listed is permitted even when their
	// exact address is absent from AllowedEmails.
	AllowedDomains []string `json:"allowed_domains"`

	// ── Deny layer ──────────────────────────────────────────────────────────
	//
	// The two fields below express "everyone the mode admits, EXCEPT these",
	// which no mode can state on its own: "open but not consumer mailboxes"
	// would otherwise force an operator to enumerate every corporate domain
	// they will ever hire from. They are therefore a separate layer rather
	// than a fifth AccessMode, and they compose with EVERY mode — an allowlist
	// project can refuse a listed domain's consumer sibling, an invite project
	// can refuse a personal address on the invitation.
	//
	// The layer is a pure SUBTRACTION and can only ever refuse: it is
	// evaluated after the mode has already admitted the address, so no
	// combination of these fields lets anyone in. That ordering is what keeps
	// the two halves independently readable — the mode answers "who may
	// enter", the deny layer answers "who is turned away regardless".

	// BlockPublicEmailDomains refuses addresses at public / consumer mailbox
	// providers — gmail.com, outlook.com, yahoo.com, icloud.com, proton.me,
	// and the rest of config.IsPublicEmailDomain's set. It is the "work email
	// only" switch: one boolean instead of a hand-maintained list that goes
	// stale differently in every deployment. Valid with every mode.
	//
	// It deliberately consults the SAME set that decides whether a verified
	// address may auto-form a Tenant (internal/config/email_domains.go),
	// including the operator's GATEWAY_PUBLIC_EMAIL_DOMAINS additions. Both
	// questions are the one fact "is this a consumer mailbox provider", and a
	// second copy of that list would drift — an operator who declared a
	// domain consumer-grade for tenant formation would be astonished to find
	// it still admitted by a work-email-only project.
	BlockPublicEmailDomains bool `json:"block_public_email_domains"`

	// BlockedDomains refuses these specific email domains on top of whatever
	// BlockPublicEmailDomains covers — a competitor's domain, a disposable
	// -address provider, a subsidiary being wound down. Entries are
	// canonicalized at parse time. Valid with every mode.
	BlockedDomains []string `json:"blocked_domains"`

	// ExemptEmails passes the deny layer for these exact addresses — the
	// named-individual escape hatch for the contractor on gmail.com that a
	// work-email-only project still has to let in.
	//
	// It exempts from the DENY LAYER ONLY; it is not a second allowlist and
	// cannot admit anyone the mode itself refuses (an exempt address on a
	// closed project is still refused). Keeping it distinct from AllowedEmails
	// is deliberate: one field, one meaning. Overloading AllowedEmails to
	// serve both roles would make "is gmail.com in allowed_domains an
	// allowlist entry or a block exemption?" a question an operator has to ask
	// — and answer differently per mode.
	//
	// Entries are canonicalized at parse time, and only valid when a deny
	// layer is actually configured (otherwise they are inert — validate
	// rejects them).
	ExemptEmails []string `json:"exempt_emails"`

	// AdmitTenantInvitations lets an invite project create the account a
	// pending invitation names, once its owner proves the address (an OAuth
	// provider that verified it, or a redeemed emailed code or link). Which
	// invitations qualify is OpenInvitationReader's contract. Valid with mode
	// invite only; off by default.
	AdmitTenantInvitations bool `json:"admit_tenant_invitations"`

	// AdmitDomainJoin lets an invite project create the account of an address
	// whose domain lets its people join a tenant (joinableDomainFor), once
	// its owner proves the address as for AdmitTenantInvitations. The account
	// joins no tenant until it calls JoinTenantByDomain. Valid with mode
	// invite only; off by default.
	AdmitDomainJoin bool `json:"admit_domain_join"`

	// AdmitManagedAccounts lets the project's tenant owners and admins create
	// accounts their tenant manages, on a domain verified for the tenant
	// (ManagedSetupStore), where the server enables them
	// (GATEWAY_MANAGED_ACCOUNTS_ENABLED). Valid with every mode; off by
	// default.
	AdmitManagedAccounts bool `json:"admit_managed_accounts"`

	// AdmitManagedAccountsSelfService extends AdmitManagedAccounts to tenants
	// made through self-service CreateTenant. Valid only with
	// AdmitManagedAccounts; off by default.
	AdmitManagedAccountsSelfService bool `json:"admit_managed_accounts_self_service"`
}

// hasDenyLayer reports whether any deny rule is configured. It is what makes
// ExemptEmails meaningful — with no deny layer there is nothing to be exempt
// from, so validate rejects exemptions rather than accept a field that does
// nothing.
func (a ProjectAccessConfig) hasDenyLayer() bool {
	return a.BlockPublicEmailDomains || len(a.BlockedDomains) > 0
}

// denies reports whether the deny layer refuses this address. Its parameter is
// a canonicalEmail so the "caller MUST pass an already-canonicalized address"
// precondition is enforced by the compiler — entries and the public-provider
// set are canonicalized, so a raw address would spuriously miss.
//
// An address with no parseable domain is NOT denied here: a malformed address
// is the format validator's to refuse, and silently folding "invalid" into
// "blocked" would report the wrong reason for the refusal.
// cfg supplies the public-provider set (built-in plus the operator's
// GATEWAY_PUBLIC_EMAIL_DOMAINS additions) and is REQUIRED. It is not
// nil-tolerant on purpose: silently treating an unavailable provider set as
// "block_public_email_domains is off" would turn a configured refusal into a
// no-op at request time, which is the one direction this function must never
// fail in. A nil cfg is a construction bug and panics like every other cfg use
// in the package.
func (a ProjectAccessConfig) denies(cfg *config.Config, email canonicalEmail) bool {
	if !a.hasDenyLayer() {
		return false
	}
	canonical := string(email)
	for _, e := range a.ExemptEmails {
		if e == canonical {
			return false
		}
	}
	domain := emailDomain(canonical)
	if domain == "" {
		return false
	}
	if a.BlockPublicEmailDomains && cfg.IsPublicEmailDomain(domain) {
		return true
	}
	for _, d := range a.BlockedDomains {
		if d == domain {
			return true
		}
	}
	return false
}

// NewDefaultProjectAccess builds the env-configured default project's access
// policy from deployment config. It is the ONE place the GATEWAY_DEFAULT_PROJECT_*
// variables map onto ProjectAccessConfig.
//
// Callers differ in how they handle a bad policy — one fails the boot, another
// warns and falls back to deny-all — but the MAPPING itself must exist once.
// The value reaches more than one enforcement path, so a field added to one
// copy of the mapping and not another would let those paths enforce different
// policies on the same deployment, silently and with nothing to catch it. That
// is the same hazard NewProjectAccessConfig avoids by not taking a parallel
// "spec" struct; a second copy of the field list is the same mistake one level up.
func NewDefaultProjectAccess(cfg *config.Config) (ProjectAccessConfig, error) {
	return NewProjectAccessConfig(ProjectAccessConfig{
		Mode:                            cfg.DefaultProjectAccessMode,
		AllowedEmails:                   cfg.DefaultProjectAllowedEmailList(),
		AllowedDomains:                  cfg.DefaultProjectAllowedDomainList(),
		BlockPublicEmailDomains:         cfg.DefaultProjectBlockPublicEmailDomains,
		BlockedDomains:                  cfg.DefaultProjectBlockedEmailDomainList(),
		ExemptEmails:                    cfg.DefaultProjectExemptEmailList(),
		AdmitTenantInvitations:          cfg.DefaultProjectAdmitTenantInvitations,
		AdmitDomainJoin:                 cfg.DefaultProjectAdmitDomainJoin,
		AdmitManagedAccounts:            cfg.DefaultProjectAdmitManagedAccounts,
		AdmitManagedAccountsSelfService: cfg.DefaultProjectAdmitManagedAccountsSelfService,
	})
}

// NewProjectAccessConfig validates and canonicalizes a policy assembled from
// parts (the env-configured default project) rather than decoded from a
// config_json blob, applying the SAME validation and canonicalization as the
// config_json path so both are gated by identical rules. A malformed policy is
// returned as an error — never silently downgraded to open.
//
// It takes a ProjectAccessConfig rather than a parallel "spec" struct: the two
// would carry identical fields, and a second shape for the same policy is one
// more place for a newly added field to be forgotten.
func NewProjectAccessConfig(a ProjectAccessConfig) (ProjectAccessConfig, error) {
	if err := a.validate(); err != nil {
		return ProjectAccessConfig{}, err
	}
	return a.canonicalized(), nil
}

// mode normalizes the raw mode (trim + lower-case) so comparisons against the
// AccessMode* constants hold regardless of config casing or whitespace.
func (a ProjectAccessConfig) mode() string {
	return strings.TrimSpace(strings.ToLower(a.Mode))
}

// validate rejects a malformed access block so it fails the whole config parse
// (and thus project resolution) rather than degrading to an open project. The
// rules encode the mode matrix: allowlist REQUIRES at least one entry (use
// "closed" for deny-all); every other mode REJECTS allowlist entries (they would
// be inert — fail loud); an unrecognized non-empty mode is rejected. An empty
// mode with no entries is a valid config that denies at enforcement time (the
// default-DENY posture for a project with no access block).
func (a ProjectAccessConfig) validate() error {
	hasEntries := len(a.AllowedEmails) > 0 || len(a.AllowedDomains) > 0
	switch mode := a.mode(); {
	case mode != "" && !slices.Contains(accessModes, mode):
		return fmt.Errorf("access.mode %q must be one of %s", a.Mode, quotedList(accessModes))
	case mode == AccessModeAllowlist:
		if !hasEntries {
			return fmt.Errorf("access: mode %q requires at least one allowed_emails or allowed_domains entry (use mode %q to deny all)", AccessModeAllowlist, AccessModeClosed)
		}
		if err := a.validateEntries(); err != nil {
			return err
		}
	case hasEntries:
		return fmt.Errorf("access: allowed_emails/allowed_domains are only valid with mode %q (mode is %q)", AccessModeAllowlist, a.Mode)
	}
	if a.AdmitTenantInvitations && a.mode() != AccessModeInvite {
		return fmt.Errorf("access: admit_tenant_invitations is only valid with mode %q (mode is %q)", AccessModeInvite, a.Mode)
	}
	if a.AdmitDomainJoin && a.mode() != AccessModeInvite {
		return fmt.Errorf("access: admit_domain_join is only valid with mode %q (mode is %q)", AccessModeInvite, a.Mode)
	}
	if a.AdmitManagedAccountsSelfService && !a.AdmitManagedAccounts {
		return errors.New("access: admit_managed_accounts_self_service is only valid with admit_managed_accounts")
	}
	return a.validateDenyLayer()
}

// validateDenyLayer rejects a deny layer that cannot do what it appears to.
// The rules are the same "fail loud rather than serve an inert field" posture
// validate() takes for the allowlist: a configured field that has no effect is
// a misconfiguration an operator wants to hear about at boot, not discover
// when the wrong human gets in.
func (a ProjectAccessConfig) validateDenyLayer() error {
	// A deny layer only ever subtracts, so on a mode that admits nobody —
	// explicit "closed" or unset, which modeAdmits treats identically under
	// default-DENY — there is nothing to subtract from and the fields are inert.
	if a.hasDenyLayer() {
		if m := a.mode(); m == AccessModeClosed || m == "" {
			return fmt.Errorf("access: block_public_email_domains/blocked_domains are inert with mode %q, which already denies everyone", m)
		}
	}
	if len(a.ExemptEmails) > 0 && !a.hasDenyLayer() {
		return errors.New("access: exempt_emails requires block_public_email_domains or blocked_domains — with no deny layer there is nothing to be exempt from")
	}
	if err := validateDomainEntries("access.blocked_domains", a.BlockedDomains); err != nil {
		return err
	}
	return validateEmailEntries("access.exempt_emails", a.ExemptEmails)
}

// validateEntries rejects malformed allowlist entries up front, routing emails
// through the same validateEmailFormat gate as every email-bearing RPC so the
// allowlist can never admit an address the system would otherwise reject.
func (a ProjectAccessConfig) validateEntries() error {
	if err := validateEmailEntries("access.allowed_emails", a.AllowedEmails); err != nil {
		return err
	}
	return validateDomainEntries("access.allowed_domains", a.AllowedDomains)
}

// validateEmailEntries applies the one rule for "what makes a configured email
// entry valid" — routed through the same validateEmailFormat gate as every
// email-bearing RPC, so a list can never admit an address the system would
// otherwise reject. Shared by the allowlist and the deny layer's exemptions:
// a rule tightened for one and not the other is a divergence nothing catches.
func validateEmailEntries(field string, entries []string) error {
	for _, raw := range entries {
		e := strings.TrimSpace(raw)
		if e == "" {
			return fmt.Errorf("%s entries must not be empty", field)
		}
		if err := validateEmailFormat(strings.ToLower(e)); err != nil {
			return fmt.Errorf("%s entry %q is not a valid email: %w", field, raw, err)
		}
	}
	return nil
}

// validateDomainEntries applies the one rule for "what makes a configured
// domain entry valid", shared by allowed_domains and blocked_domains.
//
// The decisive check is the last one: an entry must survive emailaddr.CanonicalizeDomain
// UNCHANGED. Matching compares a config entry against an address's canonical
// domain, so an entry that canonicalization cannot normalize into that form can
// never equal anything — "*.rival.example", ".rival.example", "rival..example"
// and "rival.example.." all pass a naive @/dot check and then silently match no
// one. That is inert configuration, which this package refuses on principle,
// and for a DENY entry it is worse than inert: an allowlist entry that matches
// nothing fails closed, a blocked_domains entry that matches nothing fails
// OPEN — the operator sees the rule in their config and believes it is holding.
func validateDomainEntries(field string, entries []string) error {
	for _, raw := range entries {
		d := strings.TrimSpace(raw)
		if d == "" {
			return fmt.Errorf("%s entries must not be empty", field)
		}
		if strings.Contains(d, "@") {
			return fmt.Errorf("%s entry %q must be a bare domain, not an email address", field, raw)
		}
		if !strings.Contains(d, ".") {
			return fmt.Errorf("%s entry %q must be a domain containing a dot", field, raw)
		}
		if !isBareDomainName(emailaddr.CanonicalizeDomain(d)) {
			return fmt.Errorf(
				"%s entry %q is not a bare domain name — it cannot match any address and would silently do nothing "+
					"(no wildcards, leading/doubled dots, scheme or path)", field, raw,
			)
		}
	}
	return nil
}

// canonicalized returns a copy whose mode is normalized and whose emails and
// domains are canonicalized to the same form a login email is compared against,
// so allowlist matching is like-against-like. Applied once at parse time
// (ParseProjectConfig) so every downstream copy carries canonical values.
func (a ProjectAccessConfig) canonicalized() ProjectAccessConfig {
	out := ProjectAccessConfig{Mode: a.mode()}
	if len(a.AllowedEmails) > 0 {
		out.AllowedEmails = make([]string, 0, len(a.AllowedEmails))
		for _, e := range a.AllowedEmails {
			out.AllowedEmails = append(out.AllowedEmails, emailaddr.Canonicalize(e))
		}
	}
	if len(a.AllowedDomains) > 0 {
		out.AllowedDomains = canonicalizeDomains(a.AllowedDomains)
	}
	out.BlockPublicEmailDomains = a.BlockPublicEmailDomains
	out.AdmitTenantInvitations = a.AdmitTenantInvitations
	out.AdmitDomainJoin = a.AdmitDomainJoin
	out.AdmitManagedAccounts = a.AdmitManagedAccounts
	out.AdmitManagedAccountsSelfService = a.AdmitManagedAccountsSelfService
	if len(a.BlockedDomains) > 0 {
		out.BlockedDomains = canonicalizeDomains(a.BlockedDomains)
	}
	if len(a.ExemptEmails) > 0 {
		out.ExemptEmails = make([]string, 0, len(a.ExemptEmails))
		for _, e := range a.ExemptEmails {
			out.ExemptEmails = append(out.ExemptEmails, emailaddr.Canonicalize(e))
		}
	}
	return out
}

// isBareDomainName reports whether d, ALREADY canonicalized (lower case, an IDN
// in punycode), is a bare domain name: dot-separated LDH labels, at least two
// of them, none empty or over 63 characters, none starting or ending with a
// hyphen, 253 characters in all. An email domain entry and a callback host are
// both held to it.
//
// A domain entry is checked against its canonical form rather than the raw
// entry because emailaddr.CanonicalizeDomain punycodes IDN labels — "café.example"
// is a legitimate entry whose canonical form is ASCII. It also means an entry
// idna could not convert (emailaddr.CanonicalizeDomain returns such input
// unchanged) is caught here rather than stored as a rule that matches nothing.
func isBareDomainName(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
			default:
				return false
			}
		}
	}
	return true
}

// canonicalizeDomains canonicalizes a domain list into a new slice, leaving the
// input untouched. Both the allowlist and the deny layer need exactly this, and
// a domain list that is canonicalized in one place and not the other is a
// silent matching failure.
func canonicalizeDomains(in []string) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		out = append(out, emailaddr.CanonicalizeDomain(d))
	}
	return out
}

// permits reports whether email is on the allowlist. Its parameter is a
// canonicalEmail, so the "caller MUST pass an already-canonicalized address"
// precondition (entries are canonicalized at parse time, so a raw address would
// spuriously miss) is now enforced by the compiler rather than a comment. Only
// consulted for AccessModeAllowlist.
func (a ProjectAccessConfig) permits(email canonicalEmail) bool {
	canonical := string(email)
	for _, e := range a.AllowedEmails {
		if e == canonical {
			return true
		}
	}
	domain := emailDomain(canonical)
	if domain == "" {
		return false
	}
	for _, d := range a.AllowedDomains {
		if d == domain {
			return true
		}
	}
	return false
}

// Minimum age bands an operator may set on a product via config_json
// `products.<slug>.minimum_age_band`. They are the lower-cased spellings of the
// agegate.Band* classifications a user's date of birth derives into, so config
// reads as prose ("hold is teen and up") while the comparison stays a single
// ordering.
const (
	// MinimumAgeBandChild admits every account with a known band — the CHILD
	// band is already the lowest. It exists so an operator can state "no
	// restriction" explicitly rather than by omission.
	MinimumAgeBandChild = "child"
	// MinimumAgeBandTeen refuses CHILD accounts; TEEN and ADULT pass.
	MinimumAgeBandTeen = "teen"
	// MinimumAgeBandAdult refuses CHILD and TEEN accounts; only ADULT passes.
	MinimumAgeBandAdult = "adult"
)

// ProjectProductConfig is one product's guardrail policy and email branding.
type ProjectProductConfig struct {
	// MinimumAgeBand is the lowest age band this product issues a session for,
	// one of MinimumAgeBand{Child,Teen,Adult}. Empty means the product imposes
	// no age restriction.
	MinimumAgeBand string `json:"minimum_age_band"`

	// Branding overrides the project's branding block, field by field, on the
	// emails a request names this product for (their `product` field). An
	// empty field falls back to the project's branding.
	Branding ProjectBrandingConfig `json:"branding"`
}

// ProjectProductsConfig maps a product slug to that product's guardrail policy
// (looked up by the X-Product header) and email branding (looked up by the
// product a reset or verification request names). The guardrail is the
// enforcement half of "one account, many products": the account pool is
// shared, so a product's audience rating has to be enforced at the door rather
// than assumed from store listing copy.
//
// Fail direction — FAIL OPEN, the opposite of ProjectAccessConfig. An absent
// products block, an absent slug, and an absent minimum_age_band all mean "no
// age restriction", so adding the feature changes no existing deployment's
// behavior and a product is gated only once an operator says so. What DOES fail
// loudly is a malformed policy: an unrecognized band string is rejected by
// ParseProjectConfig, which makes the project resolver refuse the project rather
// than serve a typo as "unrestricted".
type ProjectProductsConfig map[string]ProjectProductConfig

// minimumAgeBandRank orders the bands for the "is this account old enough"
// comparison. Rank 0 is "no constraint / unknown" and always passes, which is
// what makes both an unconfigured product and an account with no derived band
// (agegate.BandUnknown) fall through the gate.
var minimumAgeBandRank = rankInOrder(minimumAgeBands)

// minimumAgeBands are the bands products.<slug>.minimum_age_band takes,
// youngest first: the order minimumAgeBandRank ranks them in.
var minimumAgeBands = []string{MinimumAgeBandChild, MinimumAgeBandTeen, MinimumAgeBandAdult}

// rankInOrder ranks values by their place in the list, from 1, so that 0
// stays the rank of a value that is not in it.
func rankInOrder(values []string) map[string]int {
	rank := make(map[string]int, len(values))
	for i, v := range values {
		rank[v] = i + 1
	}
	return rank
}

// quotedList renders values as a comma-separated list of quoted strings, for
// an error that names the values a setting takes.
func quotedList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = strconv.Quote(v)
	}
	return strings.Join(quoted, ", ")
}

// validate rejects a malformed products block so the whole config parse fails
// (and with it project resolution) rather than silently ignoring a policy the
// operator believes is in force. A blank slug is rejected because it can never
// match a header; an unrecognized band is rejected because "chid" would
// otherwise read as "unrestricted" — exactly the guardrail the operator asked
// for, silently absent. A product's branding is held to the project branding
// block's rules.
func (p ProjectProductsConfig) validate() error {
	for slug, product := range p {
		if strings.TrimSpace(slug) == "" {
			return errors.New("products: product slugs must not be empty")
		}
		if product.Branding.Source != "" {
			return fmt.Errorf("products.%s.branding.source is the project's setting, not a product's", slug)
		}
		if err := product.Branding.validate(); err != nil {
			return fmt.Errorf("products.%s.%w", slug, err)
		}
		band := normalizeProductSlug(product.MinimumAgeBand)
		if band == "" {
			continue
		}
		if _, ok := minimumAgeBandRank[band]; !ok {
			return fmt.Errorf("products.%s.minimum_age_band %q must be one of %s",
				slug, product.MinimumAgeBand, quotedList(minimumAgeBands))
		}
	}
	return nil
}

// canonicalized returns a copy whose slugs and bands are normalized to the form
// the guard compares against, applied once at parse time so no lookup has to
// re-normalize on the auth hot path.
func (p ProjectProductsConfig) canonicalized() ProjectProductsConfig {
	if len(p) == 0 {
		return nil
	}
	out := make(ProjectProductsConfig, len(p))
	for slug, product := range p {
		out[normalizeProductSlug(slug)] = ProjectProductConfig{
			MinimumAgeBand: normalizeProductSlug(product.MinimumAgeBand),
			Branding:       product.Branding,
		}
	}
	return out
}

// minimumAgeBand returns the minimum band configured for slug, or "" when the
// product is unconfigured or imposes no restriction. slug must already be
// normalized (the product middleware does it once per request).
func (p ProjectProductsConfig) minimumAgeBand(slug string) string {
	return p[slug].MinimumAgeBand
}

// normalizeProductSlug trims and lower-cases a slug or band string so config
// authored as "Product-B" / " TEEN " matches a header sent as "product-b" / a
// band constant. Shared by slugs and bands because both are case-insensitive
// identifiers with the same normalization rule.
func normalizeProductSlug(raw string) string {
	return strings.TrimSpace(strings.ToLower(raw))
}

// JurisdictionThresholds is one market's age-gate boundary pair: an account
// whose age is <= ChildMaxAge classifies CHILD, >= AdultAge classifies ADULT,
// and between the two TEEN — the same semantics as the deployment-wide
// GATEWAY_AGEGATE_CHILD_MAX_AGE / GATEWAY_AGEGATE_ADULT_AGE pair it overrides
// for accounts resolved to this jurisdiction.
type JurisdictionThresholds struct {
	ChildMaxAge int `json:"child_max_age"`
	AdultAge    int `json:"adult_age"`
}

// minChildMaxAge is the lowest child_max_age a jurisdiction may set. An
// adult_age must be above its child_max_age, so its own floor is one higher.
const minChildMaxAge = 0

// ProjectJurisdictionsConfig maps a jurisdiction/market code (e.g. "IN",
// "US") to the age thresholds that jurisdiction's law implies. It exists
// because the child-protection ceiling is jurisdiction-specific — COPPA's
// under-13 in the US, the DPDP Act's under-18 in India — so a single
// deployment-wide pair cannot classify one account pool correctly across
// markets.
//
// Fail direction — FAIL CLOSED at author time. A malformed block (a threshold
// pair violating 0 <= child_max_age < adult_age, a default naming no
// configured threshold, a blank code) is rejected by ParseProjectConfig,
// which makes the project resolver refuse the project rather than classify
// children under thresholds the operator never intended. At classification
// time an account whose market cannot be resolved (unset, or naming no
// configured threshold) falls to the STRICTEST configured ceiling, never to
// the most permissive.
type ProjectJurisdictionsConfig struct {
	// Source says where an account's age bands come from when the project
	// configures no thresholds of its own: the server's
	// GATEWAY_AGEGATE_CHILD_MAX_AGE and GATEWAY_AGEGATE_ADULT_AGE
	// (host_default), or the compiled-in pair, 12 and 18, which is what a
	// project that chose nothing gets. Thresholds the project configures
	// always apply in place of both.
	Source string `json:"source"`
	// Default names the threshold key applied to accounts with no stored
	// market. When set it must be a key of Thresholds.
	Default string `json:"default"`
	// Thresholds maps a jurisdiction code to its boundary pair. Codes are
	// canonicalized (trimmed, upper-cased) at parse time.
	Thresholds map[string]JurisdictionThresholds `json:"thresholds"`
}

// normalizeJurisdictionCode canonicalizes a jurisdiction/market code so
// config authored as " in " matches an account stored as "IN". Codes are
// case-insensitive identifiers; upper-case is the stored form.
func normalizeJurisdictionCode(raw string) string {
	return strings.ToUpper(strings.TrimSpace(raw))
}

// configured reports whether the project declares any per-jurisdiction
// thresholds at all. An unconfigured block leaves the bands to Source.
func (j ProjectJurisdictionsConfig) configured() bool {
	return len(j.Thresholds) > 0
}

// thresholdFor returns the thresholds configured for code, which may arrive
// in any casing/whitespace form (it is normalized here so the classification
// path never compares a raw stored market against canonical keys).
func (j ProjectJurisdictionsConfig) thresholdFor(code string) (JurisdictionThresholds, bool) {
	t, ok := j.Thresholds[normalizeJurisdictionCode(code)]
	return t, ok
}

// strictest returns the most protective thresholds this block can express: a
// SYNTHETIC worst case, not one of the configured jurisdictions. The highest
// child ceiling and the highest adult age are taken independently, because
// they protect against different things — a high child_max_age widens who
// counts as a COPPA-protected child, a high adult_age narrows who escapes
// minor status — and no single configured pair is guaranteed to be the
// maximum of both.
//
// It backs two fallbacks, and both must fail CLOSED: an account whose market
// resolves to nothing configured, and the unreachable case of a stored pair
// that cannot build a determiner. Picking a real entry (as an
// earliest-wins tie-break would) can be strictly more permissive on one
// boundary than another entry, which is the drift these fallbacks exist to
// prevent.
func (j ProjectJurisdictionsConfig) strictest() (JurisdictionThresholds, bool) {
	var best JurisdictionThresholds
	found := false
	for _, t := range j.Thresholds {
		if !found {
			best = t
			found = true
			continue
		}
		if t.ChildMaxAge > best.ChildMaxAge {
			best.ChildMaxAge = t.ChildMaxAge
		}
		if t.AdultAge > best.AdultAge {
			best.AdultAge = t.AdultAge
		}
	}
	return best, found
}

// validate rejects a malformed jurisdictions block so the whole config parse
// fails (and with it project resolution) rather than classifying children
// under a typo'd or half-written policy. A wholly absent block is valid (the
// deployment-wide env thresholds apply); a present block must be complete:
// every entry satisfies the same invariant config.validateAgeGate enforces,
// and a default must name a configured threshold.
func (j ProjectJurisdictionsConfig) validate() error {
	if err := validateIntegrationSource("jurisdictions.source", j.Source); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(j.Thresholds))
	for code, t := range j.Thresholds {
		norm := normalizeJurisdictionCode(code)
		if norm == "" {
			return errors.New("jurisdictions.thresholds: jurisdiction codes must not be empty")
		}
		if _, dup := seen[norm]; dup {
			return fmt.Errorf("jurisdictions.thresholds: %q duplicates another entry after normalization", code)
		}
		seen[norm] = struct{}{}
		if t.ChildMaxAge < minChildMaxAge {
			return fmt.Errorf("jurisdictions.thresholds.%s.child_max_age=%d must be >= %d", code, t.ChildMaxAge, minChildMaxAge)
		}
		if t.AdultAge <= t.ChildMaxAge {
			return fmt.Errorf("jurisdictions.thresholds.%s.adult_age=%d must be greater than child_max_age=%d",
				code, t.AdultAge, t.ChildMaxAge)
		}
	}
	// The default is compared against NORMALIZED keys: validation runs before
	// canonicalization, so the raw map may still carry " in "-style keys.
	if d := normalizeJurisdictionCode(j.Default); d != "" {
		if _, ok := seen[d]; !ok {
			return fmt.Errorf("jurisdictions.default %q must name a key of jurisdictions.thresholds", j.Default)
		}
	}
	return nil
}

// canonicalized returns a copy whose default and threshold keys are
// normalized to the canonical code form, applied once at parse time so no
// lookup has to re-normalize config on the auth path.
func (j ProjectJurisdictionsConfig) canonicalized() ProjectJurisdictionsConfig {
	out := ProjectJurisdictionsConfig{Source: j.Source, Default: normalizeJurisdictionCode(j.Default)}
	if len(j.Thresholds) > 0 {
		out.Thresholds = make(map[string]JurisdictionThresholds, len(j.Thresholds))
		for code, t := range j.Thresholds {
			out.Thresholds[normalizeJurisdictionCode(code)] = t
		}
	}
	return out
}

// ProjectCORSConfig is the per-project CORS policy. A browser origin is
// admitted on a project's requests only if the project lists it in
// AllowedOrigins, or if its Source says host_default and the server's
// GATEWAY_ALLOWED_ORIGINS lists it. Each entry must be a bare
// scheme+host(+port) origin (no path/query/fragment, lower-case http:// or
// https:// scheme), an exact origin on an application's own scheme
// (app://example-desktop) or a one-label wildcard pattern
// (https://*.parent.example); ProjectCORSConfig.Allowlist validates them,
// refusing a bad entry on the admin write path and failing the project's own
// allow-list closed at resolution.
type ProjectCORSConfig struct {
	// Source says whether the server's GATEWAY_ALLOWED_ORIGINS is admitted
	// on the project's requests as well. Only host_default does.
	Source         string   `json:"source"`
	AllowedOrigins []string `json:"allowed_origins"`
}

// Allowlist validates the project's origins under the same rule as the global
// GATEWAY_ALLOWED_ORIGINS list (origin.ValidateAllowedOrigins in credentials
// mode, since the CORS middleware always allows credentials) and returns the
// allow-list the middleware matches against; the zero allow-list when none is
// configured. It is deliberately not part of ProjectConfig.Validate: CORS is a
// browser-only concern, so a stored entry that fails it must not break the
// project's native login, SCIM or other admin writes. The admin whole-config
// write refuses it (UpsertProjectConfig) and the resolver fails the project's
// own CORS allow-list closed.
func (c ProjectCORSConfig) Allowlist() (origin.Allowlist, error) {
	if len(c.AllowedOrigins) == 0 {
		return origin.Allowlist{}, nil
	}
	a, err := origin.ValidateAllowedOrigins(c.AllowedOrigins, true)
	if err != nil {
		return origin.Allowlist{}, fmt.Errorf("cors.allowed_origins: %w", err)
	}
	return a, nil
}

// ParseProjectConfig decodes a project's config_json into the typed
// ProjectConfig. An empty or all-whitespace blob is the zero config (no
// per-project overrides) — the same meaning the store gives "" by normalising
// it to "{}". A malformed blob is a configuration error the caller must
// surface, never silently swallow; so is anything after the config value,
// which a check reading the whole text (checkNewHostKeys) would otherwise see
// differently from this parse.
func ParseProjectConfig(configJSON string) (ProjectConfig, error) {
	var cfg ProjectConfig
	if strings.TrimSpace(configJSON) == "" {
		return cfg, nil
	}
	dec := json.NewDecoder(strings.NewReader(configJSON))
	if err := dec.Decode(&cfg); err != nil {
		return ProjectConfig{}, fmt.Errorf("parse project config: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ProjectConfig{}, errors.New("parse project config: data after the config value")
	}
	if err := cfg.Validate(); err != nil {
		return ProjectConfig{}, fmt.Errorf("parse project config: %w", err)
	}
	// Normalize the access allowlist to canonical comparison form AFTER
	// validation, so every downstream copy of the config (resolver scope, native
	// login, admin reads) matches a canonicalized login email like-against-like.
	cfg.Access = cfg.Access.canonicalized()
	// Same reason for the product slugs and their minimum bands: the guard
	// compares against the slug an X-Product header carried, normalized once here.
	cfg.Products = cfg.Products.canonicalized()
	// And for jurisdiction codes: a stored market and the config keys it is
	// looked up against must share one canonical form.
	cfg.Jurisdictions = cfg.Jurisdictions.canonicalized()
	// And for the account domain: every address issued on it shares one
	// spelling.
	cfg.Accounts = cfg.Accounts.canonicalized()
	return cfg, nil
}
