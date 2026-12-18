// Package config loads the identity service configuration from
// environment variables with the GATEWAY_ prefix.
//
// This is the Go port of backend/api_gateway/config.py. It uses
// os.Getenv with typed defaults — no external config library needed.
// Sensitive values (secrets, encryption keys, client secrets) are
// never logged.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// RevocationMode names the two refresh-token revocation models the
// service supports. See the Config.RevocationMode comment for the
// semantics; the two-mode contract is in docs/IDENTITY.md decision
// log §6.
type RevocationMode string

const (
	// RevocationModeTTL keeps the existing zero-cost hot path.
	// DeleteRefreshTokensForUser deletes refresh tokens; in-flight
	// access tokens stay valid until natural JWT expiry. The default.
	RevocationModeTTL RevocationMode = "ttl"

	// RevocationModeSession mints access tokens with an `sid` claim
	// referencing a Session row. The verification middleware reads
	// that row (via an in-process cache) and rejects the request when
	// the session is revoked.
	RevocationModeSession RevocationMode = "session"

	// RevocationModeTTLAccessTokenCap is the maximum access-token TTL
	// (seconds) compatible with the `ttl` revocation model. A deployer
	// who needs a longer-lived access token must switch to
	// `RevocationModeSession`, where cache TTL bounds the revocation
	// latency.
	RevocationModeTTLAccessTokenCap = 900

	// MaxManagedAccountsSessionCacheTTLSeconds bounds how long another
	// replica may keep serving a session a managed-account suspension,
	// removal or reset revoked, from its in-process session cache.
	MaxManagedAccountsSessionCacheTTLSeconds = 60
)

// Web-assurance provider names accepted in GATEWAY_ASSURANCE_WEB_PROVIDER.
// They mirror the assurance.Provider* constants; config validates against
// these without importing pkg/assurance (config has no dependencies on the
// service tree).
const (
	AssuranceWebProviderTurnstile   = "turnstile"
	AssuranceWebProviderRecaptchaV3 = "recaptcha_v3"

	// MaxWebSiteKeyLen bounds a CAPTCHA site key. Providers' are about forty
	// characters; the cap keeps the sign-in page small.
	MaxWebSiteKeyLen = 128

	// DefaultAssuranceRecaptchaScoreThreshold is the reCAPTCHA v3 score below
	// which a response is rejected when no threshold is configured.
	DefaultAssuranceRecaptchaScoreThreshold = 0.5

	// MaxAssuranceTokenTTLSeconds caps the assurance-token lifetime (24h). An
	// assurance token carries no session and cannot be revoked, so an
	// unbounded TTL would be a permanent bearer credential.
	MaxAssuranceTokenTTLSeconds = 86400

	// MaxAssuranceChallengeTTLSeconds caps how long an attestation challenge
	// stays redeemable (1h). A challenge is a one-shot nonce; a long window
	// only widens the replay surface and the unreclaimed-row window.
	MaxAssuranceChallengeTTLSeconds = 3600

	// DefaultAssuranceDeviceRetentionDays is how long an attested device row
	// is kept after its last refresh. It must be MUCH longer than the token
	// TTL: the device row is what makes refresh (and the duplicate-key_id
	// replay guard) work, and Apple's attestKey may be called only once per
	// generated key, so a client that persists its Secure Enclave key cannot
	// simply re-attest. 90 days keeps a returning user's device while still
	// reaping devices that are genuinely gone.
	DefaultAssuranceDeviceRetentionDays = 90

	// DefaultAssuranceWebTokenTTLSeconds is the web arm's token lifetime (5
	// minutes). It is deliberately far shorter than the mobile default: a
	// captcha solve is a one-off human signal, and the token it buys is
	// reusable and transferable, so a long window turns one solve into an
	// hour of bot traffic.
	DefaultAssuranceWebTokenTTLSeconds = 300

	// MaxAssuranceDeviceRetentionDays caps the retention window at ~27
	// years. Beyond ~106752 days the nanosecond duration used to compute the
	// cutoff overflows int64 and INVERTS it, which would make the sweep
	// delete live devices instead of stale ones.
	MaxAssuranceDeviceRetentionDays = 10000

	// DefaultAnonymousRetentionDays is how long an anonymous user is kept
	// after its last activity. 30 days matches Firebase's anonymous
	// auto-cleanup window. An anonymous account holds no credential, so once
	// it stops refreshing it is unreachable forever — retention only decides
	// how long the unreachable row lingers. It must comfortably exceed the
	// refresh-token lifetime, or a user who is still able to come back gets
	// reaped while their refresh token is live.
	DefaultAnonymousRetentionDays = 30

	// secondsPerDay converts the refresh lifetime to whole days so the
	// raise in Load and the invariant in validateAnonymous derive the
	// boundary from one constant.
	secondsPerDay = 86400

	// MaxAnonymousRetentionDays caps the window for the same reason
	// MaxAssuranceDeviceRetentionDays does: past ~106752 days the nanosecond
	// cutoff duration overflows int64 and INVERTS, turning the sweep into a
	// deleter of live accounts.
	MaxAnonymousRetentionDays = 10000

	// DefaultRateLimitDirectoryPerIP is the per-IP cap per window on the
	// directory/tenant surfaces listed by RateLimitDirectoryPerIP
	// when none is configured or the configured value is zero, whether it came
	// from the environment or a Config built in code: those surfaces are never
	// unthrottled.
	DefaultRateLimitDirectoryPerIP = 120

	// DefaultRateLimitNonHumanIdentityPerIP is the per-IP cap per window on
	// each call of the non-human identity surface when none is configured
	// or the configured value is zero: the sign-in, renewal and rotation an
	// assertion authenticates, and the controls.
	DefaultRateLimitNonHumanIdentityPerIP = 120

	// DefaultRateLimitNonHumanIdentityPerIdentity is how many sign-ins,
	// renewals and rotations one non-human identity may make per window
	// when none is configured or the configured value is zero. A renewal
	// every few minutes needs a handful; the rest bounds a stolen key.
	DefaultRateLimitNonHumanIdentityPerIdentity = 30

	// DefaultRateLimitManagedChildAuthPerIP budgets per-operation checks from
	// shared backend egress separately from account-directory enumeration.
	DefaultRateLimitManagedChildAuthPerIP = 1200

	// DefaultRateLimitAccountClassificationPerIP bounds backend standing checks.
	DefaultRateLimitAccountClassificationPerIP = 1200
	// DefaultRateLimitPhoneMatchPerTenant is the cap per window on the
	// MatchTenantMemberPhones calls one directory_reader credential makes
	// against one tenant (RateLimitPhoneMatchPerTenant) when none is
	// configured or the configured value is zero: the match is never
	// unthrottled.
	DefaultRateLimitPhoneMatchPerTenant = 60
	// DefaultRateLimitManagedAddressCheckPerTenant is the cap per window on
	// the addresses CheckManagedAddresses looks up for one tenant
	// (RateLimitManagedAddressCheckPerTenant) when none is configured or the
	// configured value is zero: the check is never unthrottled.
	DefaultRateLimitManagedAddressCheckPerTenant = 1000

	// DefaultRateLimitSCIMPerIP is the per-IP cap per window on requests
	// under /scim/v2/ when GATEWAY_RATE_LIMIT_SCIM_PER_IP is unset.
	DefaultRateLimitSCIMPerIP = 300

	// DefaultRateLimitSAMLMetadataPerIP is the per-IP cap per window on the
	// public SAML metadata document when
	// GATEWAY_RATE_LIMIT_SAML_METADATA_PER_IP is unset. Service providers
	// fetch it rarely, so the cap is far below any login budget.
	DefaultRateLimitSAMLMetadataPerIP = 120

	// DefaultRateLimitQrPollPerIP is the per-IP cap per window on PollQrLogin
	// when GATEWAY_RATE_LIMIT_QR_POLL_PER_IP is unset: a device polling every
	// half second, or two behind one address polling every second, stays
	// within it.
	DefaultRateLimitQrPollPerIP = 120

	// DefaultAgeGateChildMaxAge is the conventional COPPA child boundary:
	// users 12 and under (i.e. under 13) are in the protected CHILD band.
	DefaultAgeGateChildMaxAge = 12
	// DefaultAgeGateAdultAge is the age at or above which a user is an adult;
	// below it (and above child-max) they are a TEEN minor.
	DefaultAgeGateAdultAge = 18

	// DefaultPasskeyRPID and DefaultPasskeyOrigin are the development
	// relying party a server uses when GATEWAY_PASSKEY_RP_ID and
	// GATEWAY_PASSKEY_ORIGIN are unset; neither is a relying party an
	// operator chose.
	DefaultPasskeyRPID = "localhost"
	// #nosec G101 -- a development origin, not a credential; the name says passkey.
	DefaultPasskeyOrigin = "http://localhost:9002"
)

// DefaultPostgresConnTimeoutMs is the default per-acquire Postgres connection
// timeout (milliseconds) when GATEWAY_POSTGRES_CONN_TIMEOUT_MS is unset. It
// mirrors pgrepo.DefaultConnTimeout (5s) so the boundary default matches the
// driver's own zero-value fallback.
const DefaultPostgresConnTimeoutMs = 5000

// DefaultExportMaxAuditEvents is the default cap on how many of the caller's
// own audit events a self-service data export includes (newest first). It
// bounds the export's audit scan when GATEWAY_EXPORT_MAX_AUDIT_EVENTS is unset;
// it mirrors service.DefaultExportMaxAuditEvents (the service-side safety
// clamp) so the boundary default matches the service's own fallback.
const DefaultExportMaxAuditEvents = 1000

// DefaultSelfServiceTenantsMaxPerUser is how many tenants one user may create
// through CreateTenant in each window when
// GATEWAY_SELF_SERVICE_TENANTS_MAX_PER_USER is unset or 0.
const DefaultSelfServiceTenantsMaxPerUser = 10

// MaxSelfServiceTenantsMaxPerUser is the largest
// GATEWAY_SELF_SERVICE_TENANTS_MAX_PER_USER accepted. Each tenant is a row
// set an operator may have to clean up, so the cap stays far below anything
// a human creates by hand.
const MaxSelfServiceTenantsMaxPerUser = 1000

// DefaultSelfServiceTenantsWindowSeconds is the window the per-user creation
// limit counts over when GATEWAY_SELF_SERVICE_TENANTS_WINDOW_SECONDS is unset
// or 0 (one day).
const DefaultSelfServiceTenantsWindowSeconds = 86400

// MaxSelfServiceTenantsWindowSeconds is the longest window accepted (30
// days).
const MaxSelfServiceTenantsWindowSeconds = 30 * 86400

// DefaultStaffReauthMaxAgeSeconds is how old a platform admin's sign-in may
// be for a change when GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS is unset or 0.
const DefaultStaffReauthMaxAgeSeconds = 900

// MinStaffReauthMaxAgeSeconds and MaxStaffReauthMaxAgeSeconds bound
// GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS: long enough to finish a change after
// signing in, short enough that a stolen token cannot make one for long.
const (
	MinStaffReauthMaxAgeSeconds = 60
	MaxStaffReauthMaxAgeSeconds = 3600
)

// DefaultTenantInvitationMaxPerTenant is how many invitations one tenant may
// send in each window when GATEWAY_TENANT_INVITATION_MAX_PER_TENANT is unset
// or 0.
const DefaultTenantInvitationMaxPerTenant = 100

// MaxTenantInvitationMaxPerTenant is the largest
// GATEWAY_TENANT_INVITATION_MAX_PER_TENANT accepted. Every invitation is an
// email sent from the deployment's sender, so the cap stays bounded even for a
// tenant onboarding a large organisation.
const MaxTenantInvitationMaxPerTenant = 100000

// DefaultTenantInvitationWindowSeconds is the window the per-tenant invitation
// limit counts over when GATEWAY_TENANT_INVITATION_WINDOW_SECONDS is unset or
// 0 (one day).
const DefaultTenantInvitationWindowSeconds = 86400

// MaxTenantInvitationWindowSeconds is the longest window accepted (30 days).
const MaxTenantInvitationWindowSeconds = 30 * 86400

// DefaultTenantInvitationResendCooldownSeconds is how long a tenant must wait
// before inviting the same address again when
// GATEWAY_TENANT_INVITATION_RESEND_COOLDOWN_SECONDS is unset or 0.
const DefaultTenantInvitationResendCooldownSeconds = 300

// MaxTenantInvitationResendCooldownSeconds is the longest resend cooldown
// accepted (one day).
const MaxTenantInvitationResendCooldownSeconds = 86400

// DefaultTenantInvitationMaxPerInviter is how many invitations one user may
// send from all their tenants together in each invitation window when
// GATEWAY_TENANT_INVITATION_MAX_PER_INVITER is unset or 0: the per-tenant
// default, so creating more tenants sends no more email.
const DefaultTenantInvitationMaxPerInviter = 100

// MaxTenantInvitationMaxPerInviter is the largest
// GATEWAY_TENANT_INVITATION_MAX_PER_INVITER accepted.
const MaxTenantInvitationMaxPerInviter = 100000

// DefaultTenantInvitationMaxPerRecipient is how many invitations one tenant
// may send one address in each invitation window when
// GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT is unset or 0.
const DefaultTenantInvitationMaxPerRecipient = 10

// MaxTenantInvitationMaxPerRecipient is the largest
// GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT accepted.
const MaxTenantInvitationMaxPerRecipient = 1000

// DefaultManagedAccessTokenExpirySeconds is the lifetime of an access token
// issued to an account a tenant manages when
// GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS is unset or 0.
const DefaultManagedAccessTokenExpirySeconds = 60

// MaxManagedAccessTokenExpirySeconds is the largest
// GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS accepted where managed accounts
// are enabled: services that verify access tokens themselves see a
// suspension, removal or reset only when the token expires.
const MaxManagedAccessTokenExpirySeconds = 60

// DefaultManagedHelpMaxPerTenant is how many help-request notices one tenant's
// owners and admins are sent about its managed accounts in a day when
// GATEWAY_MANAGED_HELP_MAX_PER_TENANT is unset or 0.
const DefaultManagedHelpMaxPerTenant = 20

// MaxManagedHelpMaxPerTenant is the largest GATEWAY_MANAGED_HELP_MAX_PER_TENANT
// accepted.
const MaxManagedHelpMaxPerTenant = 1000

// DefaultManagedHelpMaxPerSource is how many of those notices one source may
// cause for one tenant in a day when GATEWAY_MANAGED_HELP_MAX_PER_SOURCE is
// unset or 0.
const DefaultManagedHelpMaxPerSource = 3

// MaxManagedHelpMaxPerSource is the largest GATEWAY_MANAGED_HELP_MAX_PER_SOURCE
// accepted.
const MaxManagedHelpMaxPerSource = 1000

// DefaultTenantDomainAttemptsMaxPerTenant is how many domain registrations
// and verifications one tenant may make in each window when
// GATEWAY_TENANT_DOMAIN_ATTEMPTS_MAX_PER_TENANT is unset or 0.
const DefaultTenantDomainAttemptsMaxPerTenant = 100

// MaxTenantDomainAttemptsMaxPerTenant is the largest
// GATEWAY_TENANT_DOMAIN_ATTEMPTS_MAX_PER_TENANT accepted. Each verification
// looks up a DNS name the tenant chose, so the cap stays bounded.
const MaxTenantDomainAttemptsMaxPerTenant = 10000

// DefaultTenantDomainAttemptsWindowSeconds is the window the per-tenant
// domain-attempt cap counts over when
// GATEWAY_TENANT_DOMAIN_ATTEMPTS_WINDOW_SECONDS is unset or 0 (one day).
const DefaultTenantDomainAttemptsWindowSeconds = 86400

// MaxTenantDomainAttemptsWindowSeconds is the longest window accepted (30
// days).
const MaxTenantDomainAttemptsWindowSeconds = 30 * 86400

// DefaultTenantStatusCacheTTLSeconds is how long the access-token check may
// serve a selected tenant's status from its in-process cache when
// GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS is unset.
const DefaultTenantStatusCacheTTLSeconds = 30

// MaxTenantStatusCacheTTLSeconds is the longest tenant-status cache TTL
// accepted: suspending a tenant ends its tokens within it.
const MaxTenantStatusCacheTTLSeconds = 300

// DefaultAuditRetentionDays is the default audit-log retention window in days
// (730 = 24 months). Audit events record security-relevant actions together
// with the caller's IP address and user-agent, so retaining them forever holds
// personal data with no storage limit; the background sweeper deletes events
// older than this window (GDPR Art 5(1)(e) storage limitation). 24 months is
// long enough for accountability and incident forensics yet bounded, so the
// trail cannot grow without end. GATEWAY_AUDIT_RETENTION_DAYS=0 (or negative)
// disables the sweep, preserving the pre-retention behaviour of keeping the
// trail indefinitely — the explicit opt-out for a legal hold or a longer
// statutory retention obligation.
const DefaultAuditRetentionDays = 730

// The defaults of the windows, lifetimes and lockout a Config built in code
// leaves at zero, and the ones GATEWAY_* variables left unset get. A zero
// never means "no limit" or "expires at once": the getters below answer the
// default for it, and Validate refuses a negative value.
const (
	DefaultRateLimitWindowSeconds        = 60
	DefaultRateLimitHostWideFactor       = 4
	DefaultJWTExpirySeconds              = 900
	DefaultRefreshExpirySeconds          = 604800
	DefaultPasswordResetExpirySeconds    = 900
	DefaultLoginChallengeExpirySeconds   = 300
	DefaultPasskeyChallengeExpirySeconds = 300
	DefaultQRLoginExpirySeconds          = 300
	DefaultLoginMaxFailedAttempts        = 5
	DefaultLoginLockoutSeconds           = 900
	DefaultHTTPMaxBodyBytes              = 1 << 20
)

// DefaultProjectIDFallback is the project id used when none is configured.
// It is the env-loader default for GATEWAY_DEFAULT_PROJECT_ID and the value
// app.New normalizes an empty DefaultProjectID to, so a directly-constructed
// Config (tests, embedding callers) never reaches the repo boundary with an
// empty project shard id. The single source of truth for this literal.
const DefaultProjectIDFallback = "default"

// DefaultProductFallback is the product slug attributed to a request that
// sends no X-Product header. It is the env-loader default for
// GATEWAY_DEFAULT_PRODUCT and the single source of truth for this literal.
// Deployments should set GATEWAY_DEFAULT_PRODUCT to their primary app's slug.
const DefaultProductFallback = "default"

// Config holds all identity service configuration.
type Config struct {
	// Server & ports.

	// ConnectPort is the Connect-RPC HTTP listener port — the main public RPC surface.
	ConnectPort int
	// MetricsPort is the port serving the Prometheus /metrics endpoint.
	MetricsPort int
	// LogLevel is the least severe level the identity command logs, on its
	// output and its OTLP log export alike: debug, info, warn or error.
	LogLevel string

	// RepoDriver selects the persistence driver — which Repository / DB
	// implementation the binary wires up: "postgres" (default, the primary
	// datastore), "sqlite" (embedded single-node), or "memory" (in-process,
	// for local dev and tests). Driven by GATEWAY_REPO_DRIVER.
	RepoDriver string

	// DefaultTenantID is the storage-scope (shard) id the default project maps
	// onto — the data-plane tenant zero-config requests are pinned to; distinct
	// from DefaultProjectID. Driven by GATEWAY_DEFAULT_TENANT_ID.
	DefaultTenantID string

	// DefaultProjectID is the id of the control-plane Project the service
	// seeds on boot (postgres driver) and pins zero-config requests to. It
	// is a logical control-plane entity that MAPS ONTO the storage scope
	// DefaultTenantID — the two are distinct values and must not be
	// conflated. Driven by GATEWAY_DEFAULT_PROJECT_ID (default "default").
	// Only the postgres driver has a control plane; the memory driver ignores it.
	DefaultProjectID string

	// DefaultProduct is the product slug attributed to a request that sends no
	// X-Product header — a client that predates the header. It names one of the
	// apps in the resolved project's `products` policy, so a legacy client is
	// gated as the deployment's primary app rather than as no product at all.
	// Set it to the slug an untagged client actually is. Driven by
	// GATEWAY_DEFAULT_PRODUCT (default "default"); set it empty to leave
	// untagged requests unrestricted.
	DefaultProduct string

	// AdminAPISecret is the shared secret that authenticates the
	// control-plane admin RPCs (AdminCreateProject and friends), which a
	// PLATFORM operator uses to provision projects/tenants out-of-band.
	// These RPCs are NOT user-authenticated: a caller proves it is the
	// operator by presenting this exact value in the
	// middleware.AdminAPISecretHeader header, compared in constant time.
	//
	// Empty (the default) DISABLES the admin RPCs — they return
	// CodeUnimplemented — so a deployer who never sets it cannot have them
	// reached. The one exception is the tenant operations a tenant_operator
	// project credential authorizes (app.TenantOperatorProcedures): called
	// with a credential and no secret, they check it, admitting a live one
	// and refusing any other, so emptying the secret does not shut them off;
	// revoking the credentials (AdminRevokeProjectCredential, which also
	// takes this secret) does. Only this secret can mint such a credential.
	// Driven by GATEWAY_ADMIN_API_SECRET. Only the postgres driver has a
	// control plane; the memory driver ignores it.
	//
	// TODO(redesign): the shared secret is the shipped mechanism. Future
	// work hardens this with mTLS client-certificate auth and an optional
	// internal-only listener port bound away from the public RPC surface.
	AdminAPISecret string

	// StaffProjectID names the staff project (ADR-0023): the project whose
	// accounts may be granted platform admin, after which every operator RPC
	// accepts their access token as it accepts AdminAPISecret. When set, the
	// server creates the project at boot if no project has this id, with
	// sign-up by invitation only, so a host may also point it at a project it
	// already has. Empty (the default) leaves platform admins off. Needs the
	// postgres driver and GATEWAY_REVOCATION_MODE=session, since a platform
	// admin's every call reads its session. Driven by GATEWAY_STAFF_PROJECT_ID.
	StaffProjectID string
	// StaffReauthMaxAgeSeconds bounds how old a platform admin's sign-in may
	// be for a change: 0 selects the default, 900; otherwise 60 to 3600. A
	// read has no such bound. Driven by GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS.
	StaffReauthMaxAgeSeconds int

	// DisableFirstAdminBootstrap closes the CreateFirstPlatformAdmin RPC, the
	// admin secret's bootstrap of the staff project's first platform admin
	// (ADR-0023), entirely: it is refused with FAILED_PRECONDITION whether or
	// not any platform admin exists, for operators who make the first one
	// another way (AdminGrantPlatformAdmin on an existing staff account, with
	// the admin secret). It does NOT gate the other admin RPCs. Driven by
	// GATEWAY_DISABLE_FIRST_ADMIN_BOOTSTRAP.
	DisableFirstAdminBootstrap bool

	// ProjectSecretsKey is the base64-encoded 32-byte AES-256 key that
	// encrypts per-project secrets at rest — currently the hosted-flow OAuth
	// provider secrets (client secrets, Apple private keys) stored in a
	// project's config_json. It is REQUIRED whenever the postgres control
	// plane is enabled (GATEWAY_REPO_DRIVER=postgres), because a non-default
	// project can only store provider credentials encrypted with this key;
	// Validate enforces that. Drivers without a control plane (memory, sqlite)
	// pin every request to the default project, which draws its OAuth
	// providers from the GATEWAY_OAUTH_* env vars, so the key is not required
	// there. Driven by GATEWAY_PROJECT_SECRETS_KEY.
	ProjectSecretsKey string

	// DefaultProjectAuthDomains is a comma-separated list of serving
	// hostnames seeded onto the default project at boot (postgres driver),
	// so the Host→project resolver maps these branded hostnames to the
	// default project. The FIRST entry is the primary auth-domain (used to
	// build branded links and cookie domains); the rest are additional
	// serving hosts. All are seeded VERIFIED — they are deployer-owned (a
	// customer-supplied custom domain goes through DNS verification
	// instead). Empty disables seeding. Driven by
	// GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS.
	DefaultProjectAuthDomains string

	// DefaultProjectAccessMode is the authentication access mode for the
	// env-configured default project, which has no config_json to carry an
	// `access` block: one of "open", "allowlist", "invite", or "closed" (see
	// service.AccessMode*). It DEFAULTS to "closed" (deny-all) so a deployment
	// that upgrades and sets nothing fails closed; a consumer product with open
	// self-signup sets GATEWAY_DEFAULT_PROJECT_ACCESS_MODE=open.
	// The project-resolution middleware stamps this onto the default-project
	// scope so the access guard sees a mode on every request. Driven by
	// GATEWAY_DEFAULT_PROJECT_ACCESS_MODE.
	DefaultProjectAccessMode string

	// DefaultProjectEmailSignup says who creates the default project's email
	// accounts: "self" (empty means this), "admin" or "off" (see
	// service.Signup*). It stands in for `accounts.email_signup`, since the
	// default project has no config_json. Driven by
	// GATEWAY_DEFAULT_PROJECT_EMAIL_SIGNUP.
	DefaultProjectEmailSignup string

	// DefaultProjectUsernameSignup says who creates the default project's
	// username accounts: "off" (empty means this), "self" or "admin". It
	// stands in for `accounts.username_signup`. Driven by
	// GATEWAY_DEFAULT_PROJECT_USERNAME_SIGNUP.
	DefaultProjectUsernameSignup string

	// DefaultProjectAllowedEmails is the comma-separated email allowlist applied
	// to the default project when DefaultProjectAccessMode is "allowlist"
	// (ignored for open/invite/closed). Driven by
	// GATEWAY_DEFAULT_PROJECT_ALLOWED_EMAILS.
	DefaultProjectAllowedEmails string

	// DefaultProjectAllowedDomains is the comma-separated email-domain allowlist
	// applied to the default project when DefaultProjectAccessMode is "allowlist"
	// (ignored for open/invite/closed). Driven by
	// GATEWAY_DEFAULT_PROJECT_ALLOWED_DOMAINS.
	DefaultProjectAllowedDomains string

	// DefaultProjectBlockPublicEmailDomains refuses addresses at public /
	// consumer mailbox providers on the default project — the "work email
	// only" switch. Set via GATEWAY_DEFAULT_PROJECT_BLOCK_PUBLIC_EMAIL_DOMAINS.
	// It composes with any access mode: the mode decides who may enter, this
	// subtracts from that set, and it consults the same provider set as
	// IsPublicEmailDomain (including GATEWAY_PUBLIC_EMAIL_DOMAINS).
	//
	// REQUIRES GATEWAY_DEFAULT_PROJECT_ACCESS_MODE to be open, allowlist or
	// invite. A deny layer subtracts from what the mode admits, so on the
	// default mode (closed) it is inert and the server refuses to boot rather
	// than run a rule that can never fire.
	DefaultProjectBlockPublicEmailDomains bool

	// DefaultProjectAdmitTenantInvitations lets the default project, on access
	// mode invite, create the account a pending tenant invitation names once
	// its owner proves the address. Set via
	// GATEWAY_DEFAULT_PROJECT_ADMIT_TENANT_INVITATIONS; off by default. It
	// REQUIRES GATEWAY_DEFAULT_PROJECT_ACCESS_MODE=invite and the postgres
	// driver, which alone keeps tenant invitations; the server refuses to boot
	// otherwise.
	DefaultProjectAdmitTenantInvitations bool

	// DefaultProjectAdmitDomainJoin lets the default project, on access mode
	// invite, create the account of an address whose domain an operator-made
	// tenant has verified and opened to joining, once its owner proves the
	// address. Set via GATEWAY_DEFAULT_PROJECT_ADMIT_DOMAIN_JOIN; off by
	// default. It REQUIRES GATEWAY_DEFAULT_PROJECT_ACCESS_MODE=invite and the
	// postgres driver, which alone keeps tenant domains; the server refuses to
	// boot otherwise.
	DefaultProjectAdmitDomainJoin bool

	// DefaultProjectAdmitManagedAccounts lets the default project's tenant
	// owners and admins create accounts their tenant manages, where the
	// server enables them (GATEWAY_MANAGED_ACCOUNTS_ENABLED); it is the
	// default project's access.admit_managed_accounts. Set via
	// GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS; off by default. It
	// REQUIRES the postgres driver, which alone keeps tenants; the server
	// refuses to boot otherwise.
	DefaultProjectAdmitManagedAccounts bool

	// DefaultProjectAdmitManagedAccountsSelfService extends
	// DefaultProjectAdmitManagedAccounts to tenants made through self-service
	// CreateTenant: the default project's
	// access.admit_managed_accounts_self_service. Set via
	// GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS_SELF_SERVICE; off by
	// default. It REQUIRES GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS; the
	// server refuses to boot otherwise.
	DefaultProjectAdmitManagedAccountsSelfService bool

	// DefaultProjectBlockedEmailDomains is the comma-separated list of extra
	// email domains refused on the default project, in addition to the
	// consumer mailbox providers the public-domain switch already covers. Set via
	// GATEWAY_DEFAULT_PROJECT_BLOCKED_EMAIL_DOMAINS. Requires an access mode
	// that admits someone (open, allowlist or invite) — see above.
	DefaultProjectBlockedEmailDomains string

	// DefaultProjectExemptEmails is the comma-separated list of addresses that
	// pass the default project's deny layer — the named-individual escape
	// hatch. Set via GATEWAY_DEFAULT_PROJECT_EXEMPT_EMAILS. Requires one of the
	// two variables above to be set: with no deny layer there is nothing to be
	// exempt from, and the server refuses to boot rather than run an inert list.
	DefaultProjectExemptEmails string

	// RequireVerifiedAuthDomain governs whether an UNVERIFIED custom
	// auth-domain marked is_primary may become a project's primary
	// auth-domain — the host that drives branded link URLs (magic links,
	// invitations) and cookie domains. When true (the safe default), the
	// primary-auth-domain selection requires verified_at_ms > 0, so only a
	// DNS-verified host can drive branded links, matching the verified-only
	// Host→project resolver and the proto contract on is_primary. identity
	// is a library/OSS server, so whether to trust an unverified is_primary
	// host is the deployer's policy: set this false to opt in. Driven by
	// GATEWAY_REQUIRE_VERIFIED_AUTH_DOMAIN, default true.
	RequireVerifiedAuthDomain bool

	// JWT (RS256). Two signer backends ship in-tree (file, kms_aws); adding a
	// new one (GCP KMS, HashiCorp Vault, hardware HSM, …) is a matter of
	// implementing pkg/jwt.Signer in a sibling package.

	// JWTSigner selects the JWT signing backend: "file" (default, RS256 keys
	// read from JWTKeysFile, reloaded on SIGHUP) or "kms_aws" (AWS KMS).
	JWTSigner string
	// JWTKeysFile is the path to the RS256 key document read by the "file"
	// signer; empty auto-generates a throwaway dev key at startup (local dev /
	// CI only — emits a warning log).
	JWTKeysFile string
	// JWTKMSKeys is a CSV of "kid=keyARN" entries for the "kms_aws" signer;
	// required when GATEWAY_JWT_SIGNER=kms_aws.
	JWTKMSKeys string
	// JWTKMSAWSRegion is the AWS region for the "kms_aws" signer.
	JWTKMSAWSRegion string
	// JWTExpirySeconds is the access-token (JWT) lifetime in seconds, where
	// zero selects the default and a negative value is refused at boot. It is
	// capped at 900 (RevocationModeTTLAccessTokenCap) under revocation mode
	// "ttl". Read it through JWTExpiry.
	JWTExpirySeconds int

	// JWTAudience, when non-empty, is stamped on minted access tokens as the
	// "aud" claim and enforced by the verifier on every request.
	JWTAudience string
	// JWTRequireAudience, when true, also rejects tokens that carry no "aud"
	// claim; the false default lets a deploy roll out the mint-side change
	// first, wait for in-flight tokens to expire, then flip to required.
	JWTRequireAudience bool
	// JWTIssuer, when non-empty, is stamped on every minted token as the
	// "iss" claim, so a verifier can pin the issuer.
	JWTIssuer string
	// JWTProjectAudience, when true, adds the minting project's id to every
	// token's "aud" claim, beside the configured audience when set. All projects sign
	// with the deployment's keys, so a signature alone does not say which
	// project a token belongs to; a verifier that serves one project can
	// then require that project as its audience with a standard aud check.
	JWTProjectAudience bool

	// RefreshExpirySeconds is the refresh-token lifetime in seconds, where zero
	// selects the default (7 days) and a negative value is refused at boot.
	// Read it through RefreshExpiry.
	RefreshExpirySeconds int

	// RevocationMode selects how a DeleteRefreshTokensForUser propagates to
	// in-flight access tokens — "ttl" (default) or "session".
	//
	//   "ttl"     (default) — refresh tokens are deleted; already-minted
	//             access tokens stay valid until natural JWT expiry. Zero
	//             hot-path cost. Hard startup assertion:
	//             `JWTExpirySeconds <= 900` so a deployer cannot raise the
	//             access-token lifetime without explicitly switching modes.
	//   "session" — opt-in. Access tokens carry an `sid` claim referencing
	//             a Session row; the verification middleware reads that
	//             row (via an in-process cache, configurable below) and
	//             rejects the request when `revoked_at_ms != 0`.
	//             DeleteRefreshTokensForUser additionally triggers
	//             RevokeSessionsForUser so the existing replay-detection
	//             code path also kills the access tokens.
	//
	// See docs/IDENTITY.md decision log §6 for the two-mode contract.
	RevocationMode RevocationMode

	// SessionCacheTTLSeconds bounds how long a session-state read from the
	// in-process cache may serve "active" before being re-read from the
	// repository. 0 = strict mode: every authenticated request reads the
	// row. Effective only when RevocationMode == RevocationModeSession.
	SessionCacheTTLSeconds int

	// ProjectResolutionCacheTTLSeconds bounds how long a per-request
	// project resolution (credential-key→project and Host→project) may be
	// served from the in-process cache before being re-read from the
	// control-plane store. Project resolution runs ahead of the rate
	// limiter and on every CORS preflight, so caching it removes 2-3
	// uncached DB queries from the hot path. Kept short so a suspended
	// project, a revoked credential, an auth domain that was unverified or
	// removed (which bounds a project's own passkey relying party), or a
	// changed project setting is never served stale beyond the TTL. Each
	// replica keeps its own cache and nothing invalidates it earlier.
	// 0 = disabled: every request resolves against the store. It also bounds
	// how long a project's own web CAPTCHA verifier, which holds its
	// decrypted secret, is kept in memory.
	ProjectResolutionCacheTTLSeconds int

	// ProjectResolutionCacheMaxEntries bounds the number of distinct
	// resolution keys (credential ids + hostnames) held in the cache,
	// evicting the least-recently-used entry past the bound so the cache
	// cannot grow unbounded under hostile or high-cardinality traffic. It
	// also bounds the number of projects' own web CAPTCHA verifiers kept.
	ProjectResolutionCacheMaxEntries int

	// OAuth providers. Identity does the code exchange itself (see pkg/oauth);
	// a provider is enabled only when BOTH its ID and secret are non-empty.

	// GoogleClientID is the Google OAuth client ID.
	GoogleClientID string
	// GoogleClientSecret is the Google OAuth client secret.
	GoogleClientSecret string
	// GoogleAuthorizationURL overrides the Google OAuth authorization endpoint; empty = the real Google endpoint. For self-hosted proxies and end-to-end tests against a mock OIDC provider.
	GoogleAuthorizationURL string
	// GoogleTokenURL overrides the Google OAuth token endpoint; empty = the real Google endpoint.
	GoogleTokenURL string
	// GoogleJWKSURL overrides the Google OIDC JWKS (public keys) endpoint; empty = the real Google endpoint.
	GoogleJWKSURL string
	// GoogleDiscoveryURL overrides the Google OIDC discovery document URL; empty = the real Google endpoint. When set, the authorization / token / JWKS / userinfo endpoints are resolved from this document.
	GoogleDiscoveryURL string
	// GoogleUserinfoURL overrides the Google OIDC userinfo endpoint; empty = the real Google endpoint.
	GoogleUserinfoURL string
	// GoogleIssuer overrides the expected Google OIDC token issuer; empty = the real Google issuer.
	GoogleIssuer string
	// MicrosoftClientID is the Microsoft / Entra ID OAuth client ID.
	MicrosoftClientID string
	// MicrosoftClientSecret is the Microsoft / Entra ID OAuth client secret.
	MicrosoftClientSecret string
	// MicrosoftTenantID is the Microsoft directory (tenant) id, or "common" for multi-tenant.
	MicrosoftTenantID string
	// MicrosoftAllowedTenants is the DEFAULT PROJECT's comma-separated allow-list
	// of accepted Azure AD directory (tenant) GUIDs for Microsoft sign-in
	// (hosted + native). When set, a Microsoft token whose `tid` is not a member
	// is rejected; it is the multi-tenant counterpart to the single-tenant
	// GATEWAY_MICROSOFT_TENANT_ID pin and closes the nOAuth account-takeover
	// vector for apps that trust several tenants. Non-default projects carry
	// their own allow-list in config_json (oauth.microsoft.allowed_tenants).
	MicrosoftAllowedTenants string
	// GitHubClientID is the GitHub OAuth client ID.
	GitHubClientID string
	// GitHubClientSecret is the GitHub OAuth client secret.
	GitHubClientSecret string
	// AppleClientID is the Apple Service ID used as the OAuth client ID.
	AppleClientID string
	// AppleTeamID is the Apple Developer Team ID.
	AppleTeamID string
	// AppleKeyID is the Apple private-key (Key) ID.
	AppleKeyID string
	// ApplePrivateKey is the Apple Sign in private key (PEM or base64).
	ApplePrivateKey string

	// OIDCEnabled turns on the generic, config-driven OIDC provider so an
	// operator can register an arbitrary standards-compliant IdP (Okta,
	// Auth0, Keycloak, a self-hosted issuer) without a code release.
	OIDCEnabled bool
	// OIDCProviderKey is the registry key the generic OIDC provider is
	// registered under and reported as Identity.Provider (e.g. "okta").
	OIDCProviderKey string
	// OIDCIssuer is the generic OIDC provider's issuer URL; the discovery,
	// authorization, token, JWKS, and userinfo endpoints are resolved from
	// <issuer>/.well-known/openid-configuration unless OIDCDiscoveryURL is set.
	OIDCIssuer string
	// OIDCDiscoveryURL overrides the generic OIDC provider's discovery
	// document URL; empty = derived from OIDCIssuer.
	OIDCDiscoveryURL string
	// OIDCClientID is the generic OIDC provider's OAuth client ID.
	OIDCClientID string
	// OIDCClientSecret is the generic OIDC provider's OAuth client secret.
	OIDCClientSecret string
	// OIDCScopes overrides the space-separated OAuth scopes requested from
	// the generic OIDC provider; empty = "openid email profile" ("openid"
	// is always ensured).
	OIDCScopes string

	// OAuthAllowedReturnURLs is the host's default return-URL allowlist: the
	// app URLs (exact origins, path prefixes, or one-label wildcard origins
	// such as https://*.previews.example.app) the hosted OAuth flow, magic
	// links and emailed links may send a browser back to (the return_to of
	// GET /oauth/start/{provider} and of the link requests). Each project has
	// its own list (return_urls in its config); this one is used only by the
	// host's own projects (the default, developer and staff projects) while
	// their return_urls.source is unset, and by the projects whose
	// return_urls.source is host_default. A return_to must match an entry's
	// origin and, for path entries, its path or one of its descendants. Validation is fail-closed: a return_to that matches no
	// entry is rejected with 400.
	//
	// A wildcard entry, https://*.parent.example (optionally with a path
	// prefix), matches exactly one DNS label, and the scheme (https only), parent and
	// port are fixed. A malformed wildcard entry, or one whose parent is a
	// public suffix, fails startup; a malformed exact entry admits nothing
	// and is logged as ignored. A pattern admits every host under its parent,
	// so use one only for a parent whose every subdomain the operator
	// controls.
	//
	// Identity's own code page, /auth/code, is enabled only by an entry that
	// names it exactly, on each scheme and host it should show codes on; an
	// origin, prefix or wildcard entry that covers it does not enable it.
	//
	// The hosted flow's routes (GET /oauth/start, GET/POST /oauth/callback
	// and GET /auth/code) are served when this is set or the server has a
	// control plane, and refuse a request whose project allows no return URL.
	// With neither they return 404. The headless BeginOAuthLogin /
	// OAuthLogin RPCs are unaffected. Driven by
	// GATEWAY_OAUTH_ALLOWED_RETURN_URLS.
	OAuthAllowedReturnURLs string
	// OAuthReturnURLsOwnersMayChooseHostDefault lets a project's owners and
	// admins choose the host's return URLs above for their project in the
	// console (return_urls.source "host_default"). False, the default,
	// leaves that choice to the operator: a project's owners may set its
	// source to "project" or "none" and no more, so a project's sign-ins
	// never return to the host's apps unless the host says they may.
	OAuthReturnURLsOwnersMayChooseHostDefault bool

	// OAuthHubSharing says that, before sources existed, a non-default project
	// with no OAuth provider of its own borrowed the default project's
	// env-configured providers through the central hub (ADR-0011). Whether a
	// project uses the host's provider is now the project's own source for it
	// (config_json oauth.<provider>.source, host_default), which only the
	// operator assigns. This setting is read once, by the upgrade that
	// introduced sources, to give each project the host providers it was
	// borrowing; after that upgrade is recorded the server ignores it and
	// logs a warning, so a stale setting is not mistaken for a switch that
	// still shares anything. Driven by GATEWAY_OAUTH_HUB_SHARING; defaults
	// false.
	OAuthHubSharing bool

	// OAuthPrompt is the host's default OAuth `prompt` parameter, forwarded
	// to providers that support it (Google, Microsoft) on the hosted
	// authorization request made through the server's own clients: those of
	// the default project and of projects whose source is host_default. A
	// project's own prompt setting (oauth.<provider>.prompt) takes its place
	// for that project, and a project's own client sends none unless its
	// prompt says so. Defaults to "select_account" so a signed-in user is always offered the
	// account chooser — without it the provider silently reuses its existing
	// SSO session, so after signing out of an app (whose local tokens were
	// cleared but whose provider session persists) the user cannot switch to a
	// different account. Set empty to disable (provider default). Driven by
	// GATEWAY_OAUTH_PROMPT.
	OAuthPrompt string

	// NativeOAuthEnabled is the kill-switch for NativeOAuthLogin (verifying
	// Google/Apple/Microsoft ID tokens from mobile SDKs). It defaults true when
	// at least one provider's DEFAULT-PROJECT native audiences are configured via
	// env, false otherwise; set it explicitly to true to enable the RPC for a
	// deployment that configures native audiences only per-project (config_json),
	// or to false to disable it even with env audiences present.
	NativeOAuthEnabled bool
	// NativeOAuthGoogleAudiences is the DEFAULT PROJECT's comma-separated
	// allow-list of accepted Google ID-token `aud` values for native login — the
	// web client id plus every per-platform (iOS/Android) OAuth client id.
	// Non-default projects configure their own via config_json
	// oauth.google.native_audiences and never inherit this. Empty disables Google
	// native login for the default project.
	NativeOAuthGoogleAudiences string
	// NativeOAuthAppleAudiences is the DEFAULT PROJECT's comma-separated
	// allow-list of accepted Apple ID-token `aud` values for native login — the
	// Services ID plus every native bundle id. Non-default projects configure
	// their own via config_json oauth.apple.native_audiences. Empty disables
	// Apple native login for the default project.
	NativeOAuthAppleAudiences string
	// NativeOAuthMicrosoftAudiences is the DEFAULT PROJECT's comma-separated
	// allow-list of accepted Microsoft ID-token `aud` values for native login.
	// Non-default projects configure their own via config_json
	// oauth.microsoft.native_audiences. Empty disables Microsoft native login for
	// the default project.
	NativeOAuthMicrosoftAudiences string
	// NativeOAuthProductProjects is the product selectors an upgrade claims
	// for projects, as comma-separated product=projectID pairs (e.g.
	// "acme=proj_abc,kids=proj_def"). Native product selectors are claims in
	// the control plane that only the operator makes (AdminClaimNativeProduct);
	// this setting is read once, at the first boot that has the claims, to
	// record the map a deployment used to route by, and never again. Remove it
	// afterwards. Needs GATEWAY_REPO_DRIVER=postgres.
	NativeOAuthProductProjects string

	// Identity verification (document + selfie); the provider selects the
	// implementation in pkg/idv.

	// IDVProvider selects the host's IDV backend — "azure", "stub", or ""
	// (none). It is the host default: it serves the default project, and a
	// project whose idv.source is host_default; every other project uses
	// its own provider (idv.source project) or none.
	IDVProvider string
	// IDVAzureEndpoint is the Azure Cognitive Services Face endpoint URL for
	// the azure provider (e.g. https://NAME.cognitiveservices.azure.com).
	IDVAzureEndpoint string
	// IDVAzureKey is the Azure Cognitive Services API key (azure provider).
	IDVAzureKey string
	// IDVAzureSessionTTLSec is the IDV session-token lifetime in seconds.
	IDVAzureSessionTTLSec int
	// IDVRequired is the host's default for whether a project's people need
	// an approved identity verification before they get a session. It applies
	// to a project whose idv.required_source is host_default, and to the
	// host's own projects (default, developer, staff) unless their own idv
	// settings say otherwise; every other
	// project's own idv settings decide, so one project's requirement never
	// reaches another's users.
	IDVRequired bool
	// IDVOwnersMayChooseHostDefault lets a project's owners and admins, where
	// they may edit its idv settings, choose the host's requirement for their
	// project (idv.required_source "host_default"). False, the default,
	// leaves that choice to the operator.
	IDVOwnersMayChooseHostDefault bool
	// IDVProviderOwnersMayChooseHostDefault lets a project's owners and
	// admins, where they may edit its idv settings, choose the host's
	// provider for their project (idv.source "host_default"), whose calls
	// the host pays for. False, the default, leaves that choice to the
	// operator.
	IDVProviderOwnersMayChooseHostDefault bool

	// Web-assurance (captcha) verification, the browser arm of the client-
	// assurance layer. When assurance is disabled the per-endpoint enforce
	// toggles are ignored; the toggles default true, so enabling assurance
	// gates every listed endpoint unless one is flipped off. The host's
	// captcha below is the host default: only a project whose
	// assurance.web.source is "host_default" uses it, while a project can
	// bring its own captcha site (assurance.web.source "project") or none.
	// The enforce toggles are the floor every project is held to: a project's
	// own assurance.enforce settings can add endpoints to them, never take
	// one off.

	// AssuranceWebProvider selects the pkg/assurance web implementation —
	// "turnstile" or "recaptcha_v3"; the matching secret must be set. Empty
	// disables web assurance (mobile-attestation-only deployment).
	AssuranceWebProvider string
	// AssuranceWebOwnersMayChooseHostDefault lets a project's owners and
	// admins choose the host default captcha for their project in the console
	// (assurance.web.source "host_default"). False, the default, leaves that
	// choice to the operator, so a project never spends the host's captcha
	// quota unless the host says it may.
	AssuranceWebOwnersMayChooseHostDefault bool
	// AssuranceWebOwnersMayChooseOwn lets a project's owners and admins bring
	// their own captcha site (assurance.web.source "project") in the console,
	// and set its site key, provider, threshold and secret key. False, the
	// default, leaves all of that to the operator, and owners can only move
	// the source to "none" or "host_default": the enforced endpoints are the
	// host's floor, and a captcha an owner controls can pass any token, so
	// owners could otherwise meet the floor with one that checks nothing.
	AssuranceWebOwnersMayChooseOwn bool
	// AssuranceTurnstileSecret is the Cloudflare Turnstile secret key (provider "turnstile").
	AssuranceTurnstileSecret string
	// AssuranceTurnstileSiteKey is the Cloudflare Turnstile PUBLIC site key
	// (provider "turnstile"). Safe to expose: the hosted sign-up UI needs it
	// to render the widget, and the client passes the resulting token back.
	AssuranceTurnstileSiteKey string
	// AssuranceRecaptchaSecret is the reCAPTCHA v3 secret key (provider "recaptcha_v3").
	AssuranceRecaptchaSecret string
	// AssuranceRecaptchaScoreThreshold is the reCAPTCHA v3 score below which a
	// response is rejected; must be in [0,1].
	AssuranceRecaptchaScoreThreshold float64
	// AssuranceEnforcePasswordSignup requires an assurance token on every RPC
	// that creates a password account: PasswordSignup, UsernameSignup,
	// SignUpWithTenantInvitation and UpgradeAnonymousAccount.
	AssuranceEnforcePasswordSignup bool
	// AssuranceEnforcePasswordLogin requires an assurance token on the PasswordLogin endpoint.
	AssuranceEnforcePasswordLogin bool
	// AssuranceEnforcePasswordReset requires an assurance token on the RequestPasswordReset endpoint.
	AssuranceEnforcePasswordReset bool
	// AssuranceEnforceEmailLoginCode requires an assurance token on the RequestEmailLoginCode endpoint.
	AssuranceEnforceEmailLoginCode bool
	// AssuranceEnforceMagicLink requires an assurance token on the RequestMagicLink endpoint.
	AssuranceEnforceMagicLink bool
	// AssuranceEnforcePasskeySignup requires an assurance token on the BeginPasskeySignup endpoint.
	// Passkey registration is spammable without it — a script can forge valid
	// FIDO2 keypairs in software and set the UP/UV flags itself, so BeginPasskeySignup
	// is an unmetered account-creation + email-send surface just like PasswordSignup.
	AssuranceEnforcePasskeySignup bool

	// Client assurance (App Attest / Play Integrity / web captcha exchange).
	// AssuranceEnabled is the global on/off for the assurance token surface:
	// challenge issuance, evidence exchange, and refresh.
	AssuranceEnabled bool
	// AssuranceChallengeTTLSeconds bounds how long an issued attestation
	// challenge stays redeemable.
	AssuranceChallengeTTLSeconds int
	// AssuranceTokenTTLSeconds is the minted assurance token's lifetime.
	AssuranceTokenTTLSeconds int
	// AssuranceIOSTeamID is the DEFAULT project's Apple Developer team id for
	// App Attest (per-project apps configure theirs in config_json
	// `assurance.ios`). Empty disables iOS assurance for the default project.
	AssuranceIOSTeamID string
	// AssuranceIOSBundleID is the DEFAULT project's App Attest bundle id; set
	// together with AssuranceIOSTeamID (TeamID.BundleID forms the App ID).
	AssuranceIOSBundleID string
	// AssuranceIOSEnv selects the App Attest environment for the default
	// project: "production" (default) or "development".
	AssuranceIOSEnv string
	// AssuranceAndroidPackageName is the DEFAULT project's Play Integrity
	// Android package name (per-project apps configure theirs in config_json
	// `assurance.android`). Empty disables Android assurance for the default
	// project.
	AssuranceAndroidPackageName string
	// AssuranceAndroidCertDigests is the comma-separated allowlist of the
	// app's signing-certificate SHA-256 digests (unpadded base64url, as Play
	// reports them).
	AssuranceAndroidCertDigests string
	// AssuranceAndroidSAKeyJSON is the Google service-account key (inline
	// JSON) used to decode Play Integrity verdicts server-side.
	AssuranceAndroidSAKeyJSON string
	// AssuranceWebTokenTTLSeconds is the assurance-token lifetime for the WEB
	// arm specifically. A captcha solve buys a reusable, transferable bearer
	// token, so the web arm wants a much shorter window than a
	// hardware-attested one, whose device is bound to a Secure Enclave key.
	// 0 falls back to AssuranceTokenTTLSeconds.
	AssuranceWebTokenTTLSeconds int
	// AssuranceDeviceRetentionDays bounds how long an attested device row is
	// kept after its LAST USE. This is a retention window, not an expiry: a
	// device row has no expires_at, and reaping one forces a full
	// re-attestation. 0 (or negative) disables the sweep, keeping devices
	// forever.
	AssuranceDeviceRetentionDays int
	// AssuranceAllowProjectOnly permits booting with assurance enabled and NO
	// env-configured arm, for deployments where every app identity lives in
	// per-project config_json. It is an explicit acknowledgement that a
	// project without its own assurance block cannot authenticate at all.
	AssuranceAllowProjectOnly bool

	// AnonymousEnabled turns anonymous sign-in on for the DEFAULT project
	// (GATEWAY_ANONYMOUS_ENABLED). Other projects enable it in their own
	// config_json. Default OFF: the capability never appears without an
	// explicit decision.
	//
	// It is deliberately independent of the access mode. `access.mode`
	// governs which EMAIL-IDENTIFIED humans may sign up and log in; a
	// deployment may run mode=closed and still hand out anonymous sessions,
	// because the two answer different questions (Firebase behaves the same
	// way). Gate anonymous traffic with the assurance layer, not the access
	// mode.
	AnonymousEnabled bool
	// AnonymousRetentionDays bounds how long an anonymous user is kept after
	// its LAST ACTIVITY; when left unset it is raised automatically to outlive
	// the refresh-token lifetime, and the adjustment is logged once at boot
	// as anonymous_retention_raised. Like the device window this is
	// retention, not expiry. 0 (or negative) disables the sweep, keeping
	// anonymous users forever. It is the window of every project that
	// chooses none for itself (retention.anonymous_days), which may choose
	// within GATEWAY_ANONYMOUS_RETENTION_DAYS_MIN and _MAX. An EXPLICITLY set
	// window that does not exceed the refresh lifetime fails boot instead of
	// being raised.
	AnonymousRetentionDays int
	// AnonymousRetentionDaysMin is the fewest days a project may choose to
	// keep its own anonymous users (retention.anonymous_days), default 1; a
	// project's window must still outlive the refresh-token lifetime, so the
	// floor is the larger of this and that lifetime in days plus one.
	AnonymousRetentionDaysMin int
	// AnonymousRetentionDaysMax is the most days a project may choose to keep
	// its own anonymous users; 0 selects 10000, the most the sweep can compute
	// a cutoff for.
	AnonymousRetentionDaysMax int
	// AnonymousRequireAssurance makes SignInAnonymously require a valid
	// assurance token, exactly like the six enforce flags on the identified
	// auth endpoints. It is the intended anti-abuse control for anonymous
	// sign-in: without it, anonymous accounts are free to mint in bulk.
	AnonymousRequireAssurance bool

	// Age-gating (COPPA). When disabled the no-op determiner is wired (everyone
	// classifies as adult, no consent gating) and signup behaves as before.

	// AgeGateEnabled is the global on/off for age-gating.
	AgeGateEnabled bool
	// AgeGateChildMaxAge is the inclusive upper age of the protected CHILD band
	// (default 12 → under-13). A host default: it classifies the accounts of a
	// project only where that project's jurisdictions.source is host_default
	// and it sets no thresholds of its own; any other project uses 12.
	AgeGateChildMaxAge int
	// AgeGateAdultAge is the age at or above which a user is an adult; between it
	// and AgeGateChildMaxAge a user is a TEEN minor (default 18). A host default
	// like AgeGateChildMaxAge: any other project uses 18.
	AgeGateAdultAge int
	// AgeGateRequireDOB requires every account to carry a date of birth
	// before it can hold a session. PasswordSignup still rejects a dob-less
	// request outright (INVALID_ARGUMENT); every other session-issuing path
	// (OAuth, passwordless, passkey, TOTP, QR, invitation, refresh) refuses
	// at token issuance with a `dob_required` error carrying a completion
	// ticket, and the client submits the DOB via SubmitDateOfBirth. Accounts
	// created before the flag was enabled hit the same step at their next
	// login or refresh. A host default: it applies to a project only where
	// that project's age_gate.source is host_default; any other project asks
	// for a date of birth only if its own age_gate.require_dob says so.
	AgeGateRequireDOB bool

	// MinorDataMinimization gates COPPA-style data-minimization for accounts
	// the age gate classifies as AGE_BAND_CHILD. When true (and the age gate
	// is enabled), the server refuses to collect or persist non-essential PII
	// from a child: RequestPhoneVerification, RequestRecoveryEmail and
	// BeginIdentityVerification are rejected with ErrMinorDataMinimized, and
	// a recovery_email / avatar_url supplied for a child at signup or
	// profile-update is dropped rather than stored. Off by default; adults,
	// teens, and accounts with an unknown age band are never affected. A host
	// default: it applies to a project only where that project's
	// age_gate.source is host_default; any other project minimizes only if
	// its own age_gate.minor_data_minimization says so.
	MinorDataMinimization bool // GATEWAY_MINOR_DATA_MINIMIZATION (default false)

	// AgeGateOwnersMayChooseHostDefault lets a project's owners and admins
	// choose the host's age rules for their project in the console
	// (age_gate.source and jurisdictions.source "host_default"). False, the
	// default, leaves that choice to the operator.
	AgeGateOwnersMayChooseHostDefault bool

	// SCIM 2.0 inbound provisioning (#260). When SCIMEnabled is false the
	// /scim/v2/* routes are not registered and return 404, leaving the
	// headless RPCs untouched. Each project has its own SCIM token, which
	// provisions that project's users and no other's (ADR-0027). With a
	// control plane (postgres) a project's token is set with the SCIM token
	// RPCs, and SCIMBearerToken and SCIMProjectID are only what the first
	// boot of v6.2 imports into the project named. Without one (sqlite,
	// memory) they are the default project's token, required to serve SCIM,
	// and SCIMProjectID must be the default project.

	// SCIMEnabled gates the inbound SCIM 2.0 routes (default false).
	SCIMEnabled bool // GATEWAY_SCIM_ENABLED (default false)
	// SCIMBearerToken is the token an identity provider presents in the
	// Authorization: Bearer header: on postgres imported once into
	// SCIMProjectID, on sqlite and memory the default project's token.
	SCIMBearerToken string // GATEWAY_SCIM_BEARER_TOKEN
	// SCIMProjectID is the project SCIMBearerToken provisions; set with it.
	SCIMProjectID string // GATEWAY_SCIM_PROJECT_ID

	// Password.

	// PasswordSignupEnabled gates every self-serve way to a password account:
	// PasswordSignup, UsernameSignup, SignUpWithTenantInvitation and
	// UpgradeAnonymousAccount with a password, and the hosted page's sign-up
	// form. Set false to disable them all (admin-driven creation, and a proven
	// sign-in a tenant invitation admits, still work).
	PasswordSignupEnabled bool

	// AccountMergeEnabled turns on self-service MergeAccounts: a human
	// merging another of their accounts into the one they are signed in to.
	// A merge retires an account for good and announces it to applications
	// only through the user.merged webhook, so it is OFF by default; turn it
	// on once the applications that hold data under user ids subscribe to
	// user.merged. Admin MergeUsers is available either way. Driven by
	// GATEWAY_ACCOUNT_MERGE_ENABLED.
	AccountMergeEnabled bool
	// AccountMergeReauthMaxAgeSeconds bounds how long ago the caller of
	// MergeAccounts may have signed in, at most 3600 seconds: the account
	// that is kept must have
	// been authenticated (password, passkey, provider, with any second factor)
	// within this many seconds, so a stolen or long-lived session cannot pull
	// another account's credentials onto it. Driven by
	// GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS (default 300, at most
	// 3600; 0 selects the default; the check cannot be turned off). Read it
	// through AccountMergeReauthMaxAge.
	AccountMergeReauthMaxAgeSeconds int
	// PasswordResetEnabled gates RequestPasswordReset; when false the RPC stays
	// enumeration-safe but is a no-op (admin resets still work).
	PasswordResetEnabled bool
	// PasswordResetExpirySeconds is the recovery-email reset-link lifetime in
	// seconds, where zero selects the default and a negative value is refused
	// at boot. Read it through PasswordResetExpiry.
	PasswordResetExpirySeconds int

	// GuardianStepUpAllowNoPassword weakens guardian step-up: a guardian whose
	// account has no stored password hash — a federated (Google-only) parent —
	// passes the check without presenting one. It exists because step-up is
	// password-only today, so those accounts cannot satisfy it at all and are
	// locked out of every guardian RPC, including the COPPA/DPDP erasure path
	// DeleteManagedChildAccount.
	//
	// This is a deliberate, temporary weakening: with it on, a stolen session
	// belonging to a passwordless guardian clears step-up with no second
	// factor, and the consent record it produces carries stepped_up=false.
	// Default false. Remove once step-up accepts a passkey assertion.
	//
	// A host default: it applies to a project only where that project's
	// guardian.source is host_default; any other project requires a
	// passwordless guardian to prove a passkey.
	GuardianStepUpAllowNoPassword bool
	// GuardianOwnersMayChooseHostDefault lets a project's owners and admins
	// choose the host's guardian step-up rule for their project in the console
	// (guardian.source "host_default"). False, the default, leaves that choice
	// to the operator, since the rule weakens a protection for children.
	GuardianOwnersMayChooseHostDefault bool

	// Passwordless email login (OTP code + magic link).

	// PasswordlessSignupEnabled gates auto-create on a passwordless verify for
	// an unknown email: when false the unknown email gets the same
	// anti-enumeration decoy as a known one, so the endpoint never reveals which
	// addresses exist. Mirrors PasswordSignupEnabled.
	PasswordlessSignupEnabled bool
	// PasswordlessCodeTTLSeconds is the one-time-code lifetime in seconds (code length is fixed at 6 digits).
	PasswordlessCodeTTLSeconds int
	// PasswordlessCodeMaxAttempts is the max verify attempts per OTP before it
	// is invalidated (brute-force cap).
	PasswordlessCodeMaxAttempts int
	// PasswordlessMagicLinkTTLSeconds is the magic-link token lifetime in seconds.
	PasswordlessMagicLinkTTLSeconds int

	// Phone verification — standalone phone-ownership verification for an
	// already-authenticated user, not yet a login factor. When SMSEnabled, a
	// provider and its credentials must be set (enforced by Validate).

	// SMSEnabled turns on the host default SMS sender, which only a project
	// whose phone.sms.source is "host_default" uses: a project sends from its
	// own Twilio, SNS or Azure account (phone.sms.source "project") or not at
	// all. A project whose phone.channels lists "message" verifies phones
	// without it, by the template-message sender (GATEWAY_TEMPLATEMSG_PROVIDER,
	// or one an embedder wires).
	SMSEnabled bool
	// SMSOwnersMayChooseHostDefault lets a project's owners and admins choose
	// the host default SMS sender for their project in the console
	// (phone.sms.source "host_default"). False, the default, leaves that
	// choice to the operator: a project's owners may set its source to
	// "project" or "none" and no more, so a project never spends the host's
	// SMS account unless the host says it may.
	SMSOwnersMayChooseHostDefault bool
	// SMSProvider selects the SMS backend: "twilio", "sns", "azure", or
	// "local_capture", which mails each code to the account's own email
	// address instead of texting it and is refused at boot unless every
	// public URL, host and issuer the config names is a loopback host.
	SMSProvider string

	// SMSTwilioAccountSID is the Twilio Account SID (provider "twilio").
	SMSTwilioAccountSID string
	// SMSTwilioAuthToken is the Twilio auth token (provider "twilio").
	SMSTwilioAuthToken string
	// SMSTwilioFrom is the Twilio sender phone number (provider "twilio").
	SMSTwilioFrom string

	// SMSAWSRegion is the AWS region for the SNS sender (provider "sns").
	SMSAWSRegion string
	// SMSAWSAccessKeyID is the AWS access key id for SNS (provider "sns").
	SMSAWSAccessKeyID string
	// SMSAWSSecretAccessKey is the AWS secret access key for SNS (provider "sns").
	SMSAWSSecretAccessKey string
	// SMSAWSSenderID is the optional AWS SNS sender id (provider "sns").
	SMSAWSSenderID string

	// SMSAzureConnectionString is the Azure Communication Services connection
	// string (provider "azure").
	SMSAzureConnectionString string
	// SMSAzureFrom is the Azure Communication Services sender number (provider "azure").
	SMSAzureFrom string

	// Template messages — the messaging-app delivery channel ("message") a
	// project's phone.channels may list, which sends a code as a pre-approved
	// template the project names (phone.message_template). A project sends
	// from its own WhatsApp number (phone.whatsapp.source "project") or from
	// the host default below (phone.whatsapp.source "host_default"), and with
	// neither the channel is refused. The host default is what these
	// settings, or a sender an embedder supplies, make; it exists only when
	// they are set.

	// TemplateMessageProvider selects the template-message backend:
	// "whatsapp_cloud" (the WhatsApp Business Cloud API), or "local_capture",
	// which mails each code to the account's own email address instead and is
	// refused at boot unless every public URL, host and issuer the config
	// names is a loopback host. Empty wires none.
	TemplateMessageProvider string
	// TemplateMessageWhatsAppAccessToken is the WhatsApp Business Cloud API
	// access token, a system user's token with the
	// whatsapp_business_messaging permission (provider "whatsapp_cloud").
	TemplateMessageWhatsAppAccessToken string
	// TemplateMessageWhatsAppPhoneNumberID is the id of the business phone
	// number messages are sent from, as WhatsApp Manager shows it, not the
	// number itself (provider "whatsapp_cloud").
	TemplateMessageWhatsAppPhoneNumberID string
	// TemplateMessageWhatsAppAPIVersion is the Graph API version every
	// WhatsApp sender calls, a project's own included, such as v26.0.
	TemplateMessageWhatsAppAPIVersion string
	// TemplateMessageWhatsAppLanguage is the template language code, such as
	// en_US, used for a project whose phone.message_language is empty
	// (provider "whatsapp_cloud").
	TemplateMessageWhatsAppLanguage string
	// TemplateMessageWhatsAppCodeButton says the templates have a
	// one-time-password (copy code) button, as authentication templates do,
	// so each send gives the button the code too (provider "whatsapp_cloud").
	TemplateMessageWhatsAppCodeButton bool
	// TemplateMessageOwnersMayChooseHostDefault lets a project's owners and
	// admins choose the host default sender for their project in the
	// console (phone.whatsapp.source "host_default"). False, the default,
	// leaves that choice to the operator: a project's owners may set its
	// source to "project" or "none" and no more, so a project never spends
	// the host's WhatsApp number unless the host says it may.
	TemplateMessageOwnersMayChooseHostDefault bool

	// EmailOwnersMayChooseHostDefault lets a project's owners and admins
	// choose the host's mail relay for their project in the console
	// (email_delivery.source "host_default"). False, the default, leaves
	// that choice to the operator: a project never sends through the host's
	// relay unless the host says it may.
	EmailOwnersMayChooseHostDefault bool

	// PhoneCodeTTLSeconds is the phone-verification OTP lifetime in seconds.
	PhoneCodeTTLSeconds int
	// PhoneCodeMaxAttempts is the max wrong-code guesses before the OTP is invalidated.
	PhoneCodeMaxAttempts int
	// CodeGuessBudget is the most wrong guesses at emailed or texted codes one
	// address takes in an hour in a project, across every code sent to it there,
	// before the address is refused until the hour ends. Zero selects the
	// default; it must lie within what GATEWAY_PROJECT_POLICY_BOUNDS lets a
	// project choose. Read it through CodeGuessBudgetPerAddress.
	CodeGuessBudget int
	// PhoneCodeCooldownSeconds is the per-request cooldown (seconds) between
	// phone-verification sends. Zero turns the cooldown off; a negative value
	// is refused at boot.
	PhoneCodeCooldownSeconds int

	// SAML 2.0 Identity Provider. Disabled by default; the server mounts no
	// SAML surface and holds a no-op issuer. When SAMLIDPEnabled is true a
	// signing key + certificate and an HTTPS GATEWAY_JWT_ISSUER origin are
	// required (enforced by Validate). The signing key is the host's: only the
	// default project, and a project the operator assigned it with
	// saml_idp.key_source host_default, signs with it. Every other project
	// signs with a key generated for it. Each project's entityID and endpoints
	// are derived from its own origin, so no project's identity is a server
	// setting.

	// SAMLIDPEnabled lets projects serve a SAML 2.0 IdP (default false): the
	// host's capability gate. The default project serves whenever it is on;
	// every other project also turns it on with its saml_idp.enabled.
	SAMLIDPEnabled bool
	// SAMLSigningKey is the PEM-encoded RSA private key of the host's signing
	// key, which signs for the default project and for projects assigned it.
	SAMLSigningKey string
	// SAMLSigningCert is the PEM-encoded X.509 certificate of the host's
	// signing key, published in the metadata of the projects that sign with it.
	SAMLSigningCert string

	// TOTP (2FA).

	// TOTPEncryptionKey is the base64-encoded 32-byte AES-256 key that encrypts
	// TOTP secrets at rest. Throwaway dev key if unset; required in prod (a
	// deterministic dev fallback must never be used in production).
	TOTPEncryptionKey string
	// TOTPIssuer is the issuer name shown in users' authenticator apps, for a
	// project whose branding.source is "host_default" and that names none of
	// its own. The default is the neutral DefaultTOTPIssuer; set it to your
	// product's name.
	TOTPIssuer string

	// Pepper used as the HMAC-SHA-256 key for recovery-code hashing.
	// Base64-encoded; must decode to >= 32 bytes. Required whenever
	// TOTPEncryptionKey is set (i.e. any non-dev deployment). The
	// pepper turns a stolen DB into a brute-force-resistant artifact:
	// without it, an attacker cannot precompute or enumerate hashes.
	TOTPRecoveryPepper string

	// LoginChallengeExpirySeconds is the window (seconds) after a password
	// success in which the user must complete the 2FA challenge, where zero
	// selects the default and a negative value is refused at boot. Read it
	// through LoginChallengeExpiry.
	LoginChallengeExpirySeconds int

	// WebAuthn / Passkeys.

	// PasskeyRPID is the WebAuthn relying-party ID — must match the registrable
	// domain (e.g. example.com), written as a lower-case DNS name: boot refuses
	// any other spelling, since a project's own relying party is compared
	// against it. With PasskeyRPName and PasskeyOrigin it is the
	// host's relying party: a project's passkeys use it only where that
	// project's passkey.source is host_default; any other project has its own
	// relying party or no passkeys.
	PasskeyRPID string
	// PasskeyRPName is the human-readable WebAuthn relying-party name. The
	// default is the neutral "Identity"; set it to your product's name.
	PasskeyRPName string
	// PasskeyOrigin is the allowed origin for passkey ceremonies (scheme + host + port).
	PasskeyOrigin string
	// PasskeyRelyingPartiesJSON chooses the relying party by the request's public auth host: a JSON array of {host, rp_id, rp_name, origins}. Unset, every host uses the GATEWAY_PASSKEY_* values above. Set, a host with no entry gets no relying party and its ceremonies are refused. Like those values, it serves only projects whose passkey.source is host_default.
	PasskeyRelyingPartiesJSON string
	// PasskeyOwnersMayChooseHostDefault lets a project's owners and admins
	// choose the host's relying party for their project in the console
	// (passkey.source "host_default"). False, the default, leaves that choice
	// to the operator.
	PasskeyOwnersMayChooseHostDefault bool
	// passkeyRelyingParties is PasskeyRelyingPartiesJSON parsed, by host.
	passkeyRelyingParties map[string]PasskeyRelyingParty
	// ProjectPolicyBoundsJSON limits what a project may choose for its own
	// policy values: a JSON object of {"<setting path>": {"min": n, "max": n}},
	// each side optional, such as {"login.password_min_length": {"min": 12},
	// "sessions.refresh_token_seconds": {"max": 2592000}}. A project's write
	// outside a bound is refused. A switch counts as 0 (off) and 1 (on). Unset,
	// a project may hold anything the server allows any project.
	ProjectPolicyBoundsJSON string
	// policyBounds is ProjectPolicyBoundsJSON parsed, by setting path.
	policyBounds map[string]PolicyBound
	// ProjectPolicyOwnersMayChooseHostDefault lets a project's owners choose
	// for themselves to use the server's values for the policy settings they
	// leave unset (the sign-up switches, session lengths, lockout, code and
	// link lifetimes and cooldowns). Off, only the operator assigns them. A
	// project that has not been given them uses the compiled defaults.
	ProjectPolicyOwnersMayChooseHostDefault bool
	// PasskeyChallengeExpirySeconds is the lifetime in seconds of registration
	// and login challenges, where zero selects the default and a negative
	// value is refused at boot. Read it through PasskeyChallengeExpiry.
	PasskeyChallengeExpirySeconds int
	// PasskeySignupEnabled gates passkey-first signup (the unauthenticated
	// BeginPasskeySignup / CompletePasskeySignup pair that creates a brand-new
	// account from a passkey); set false to disable it while leaving
	// authenticated add-a-passkey registration untouched.
	PasskeySignupEnabled bool

	// QR login (cross-device authorization).

	// QRLoginExpirySeconds is the QR login-session lifetime in seconds, where
	// zero selects the default and a negative value is refused at boot. Read
	// it through QRLoginExpiry.
	QRLoginExpirySeconds int

	// Login security (failed-login lockout).

	// LoginMaxFailedAttempts is the consecutive failed-login count that
	// triggers a lockout, where zero selects the default and a negative value
	// is refused at boot; the lockout cannot be turned off. Read it through
	// MaxFailedLogins.
	LoginMaxFailedAttempts int
	// LoginLockoutSeconds is how long (seconds) an account stays locked after
	// the threshold is hit, where zero selects the default and a negative
	// value is refused at boot; the lockout cannot be turned off. Read it
	// through LoginLockout.
	LoginLockoutSeconds int
	// PasswordMinLength is the shortest password a project on the host's
	// defaults accepts, where zero selects the default of 8 (the least the
	// service ever allows); it must lie within what GATEWAY_PROJECT_POLICY_BOUNDS
	// lets a project choose. Read it through PasswordMinLen.
	PasswordMinLength int

	// DefaultEmailDomain is the DEFAULT project's account domain: when set,
	// every permanent account in the default project is issued an account
	// address on it (see service.ProjectAccountsConfig). A control-plane
	// project sets its own in config_json `accounts.domain`. Empty (the
	// default) issues none.
	DefaultEmailDomain string

	// PublicEmailDomains extends the built-in set of consumer/public email
	// providers (gmail, outlook, yahoo, …) used by IsPublicEmailDomain. A
	// verified email under a public domain does NOT imply company
	// affiliation, so a tenant is never auto-formed from one. Comma-
	// separated; entries are punycode-canonicalised. Driven by
	// GATEWAY_PUBLIC_EMAIL_DOMAINS (default empty — the built-in set
	// already covers the major global providers).
	//
	// This list has a SECOND consumer: a project with
	// access.block_public_email_domains refuses authentication — signup,
	// login and refresh — for every address on it. Adding a domain here
	// therefore locks existing accounts on that domain out of any
	// work-email-only project, not just out of tenant auto-formation.
	PublicEmailDomains string

	// AllowedOrigins is the comma-separated list of CORS allowed origins:
	// exact http(s) origins, exact origins on an application's own scheme
	// such as app://example-desktop, or one-label wildcard patterns such as
	// https://*.previews.example.app. A pattern matches exactly one DNS
	// label under a fixed parent, https only, on a fixed port; the response
	// echoes the concrete request Origin. An application-scheme origin, the
	// origin of a desktop shell's pages, is scheme://host with a lower-case
	// DNS name and no port. A bare "*", "null", a malformed pattern or one
	// whose parent is a public suffix, an origin on file:, data:, blob:,
	// javascript: or another scheme the URL standards give a meaning of
	// their own, one a browser keeps for its own pages, and a scheme one
	// edit from http or https fail startup, since credentials are always
	// allowed. A host default: these origins are admitted on a project's
	// requests only where that project's cors.source is host_default; any
	// other project admits its own cors.allowed_origins alone.
	AllowedOrigins string
	// CORSOwnersMayChooseHostDefault lets a project's owners and admins choose
	// the host's allowed origins for their project in the console
	// (cors.source "host_default"). False, the default, leaves that choice to
	// the operator.
	CORSOwnersMayChooseHostDefault bool

	// Cookie settings.

	// CookieDomain is the Domain attribute set on auth cookies (empty = host-only).
	CookieDomain string
	// CookieSecure sets the Secure attribute on auth cookies; enable in prod (HTTPS-only).
	CookieSecure bool
	// CookieSameSite is the SameSite attribute on auth cookies — "Lax", "Strict", or "None".
	CookieSameSite string

	// AuthAllowLocal enables local username/password auth; set false to require
	// OAuth (intended for development).
	AuthAllowLocal bool

	// AuthRequireVerifiedEmail blocks authentication until the account's email
	// is verified, and keeps accounts with an unverified email out of
	// LookupUsers results. Default ON. Enforced where every session is minted,
	// so no sign-in or refresh path is exempt. Closes an account pre-hijacking vector:
	// an attacker who plants a password account for an unverified address
	// cannot use it, a session is never issued for an unverified account, and
	// a directory lookup never presents the account as the address's owner.
	AuthRequireVerifiedEmail bool

	// SMTP single-provider config (simple form); SMTPProviders, if set, takes precedence.

	// SMTPHost is the SMTP server hostname.
	SMTPHost string
	// SMTPPort is the SMTP server port.
	SMTPPort int
	// SMTPUser is the SMTP auth username.
	SMTPUser string
	// SMTPPass is the SMTP auth password.
	SMTPPass string
	// SMTPFrom is the envelope/From address for outbound mail.
	SMTPFrom string
	// SMTPTLS enables STARTTLS / TLS for the SMTP connection.
	SMTPTLS bool

	// SMTPProviders is a JSON array of SMTP configs ([]email.SMTPConfig) used as
	// a failover chain in order; overrides the single-provider SMTP_* vars.
	SMTPProviders string

	// Email branding defaults — the host default of the per-project branding
	// block (config_json branding.*). A project uses them, field by field
	// where it sets none of its own, only when its branding.source is
	// "host_default"; every other project gets no branding it did not write
	// itself.

	// EmailBrandProductName is the product name shown in email bodies.
	EmailBrandProductName string
	// EmailBrandFrom is the From address for transactional mail (falls back to SMTPFrom).
	EmailBrandFrom string
	// EmailBrandFromName is the From display name (rendered as "Name" <addr>).
	EmailBrandFromName string
	// EmailBrandLogoURL is the absolute https logo URL shown in HTML email.
	EmailBrandLogoURL string
	// EmailBrandPrimaryColor is the CSS colour used to tint branded HTML email.
	EmailBrandPrimaryColor string
	// EmailBrandSupportEmail is the support address shown in footers and set as the Reply-To header.
	EmailBrandSupportEmail string
	// EmailListUnsubscribe is the List-Unsubscribe header value applied to
	// configured mail (e.g. "<mailto:unsubscribe@example.com>"). Empty omits the
	// header; auth/transactional mail stays deliverable either way.
	EmailListUnsubscribe string
	// BrandingOwnersMayChooseHostDefault lets a project's owners and admins
	// choose the server's branding defaults for their project in the console
	// (branding.source "host_default"): the email branding, the unsubscribe
	// header and the authenticator issuer. False, the default, leaves that
	// choice to the operator.
	BrandingOwnersMayChooseHostDefault bool

	// AppBaseURL (GATEWAY_APP_BASE_URL, e.g. "https://app.example.com") is
	// the public address of the app that emailed links and the cross-device
	// login QR code point to. It is the host's default: the default,
	// developer and staff projects use it, and any other project only when
	// it chose the host's defaults (links.source "host_default").
	AppBaseURL string
	// LinksOwnersMayChooseHostDefault lets a project's owners and admins
	// choose the host's link defaults (AppBaseURL, EmailLinkBaseURL,
	// TenantInvitationPageURL, TenantMembersPageURL) for their project in the
	// console (links.source "host_default"). False, the default, leaves that
	// choice to the operator.
	LinksOwnersMayChooseHostDefault bool

	// EmailLinkBaseURL is the base URL of the pages that redeem password-reset
	// and email-verification links, for deployments that serve those pages
	// outside identity (e.g. a sign-in hub). When set, the links are
	// <base>/reset-password?token=… and <base>/verify-email?token=… for every
	// project that chose the host's link defaults (links.source
	// "host_default") and sets no branding.email_link_base_url of its own,
	// ahead of the project's primary auth domain; the developer project's go
	// to the project console instead while it is on. When empty, or for a
	// project that did not choose it, they stay on <app base>/auth/…, where
	// the app base is the project's own (links.app_base_url, else its primary
	// auth domain). Magic-link, email-change
	// and invitation links are unaffected (a tenant invitation's page is
	// TenantInvitationPageURL). Must be an absolute https URL (http only for
	// a loopback host) without userinfo, query, fragment, space or other
	// character a URL must percent-encode; a path prefix is kept. Driven by
	// GATEWAY_EMAIL_LINK_BASE_URL.
	EmailLinkBaseURL string

	// TenantInvitationPageURL is the page a tenant-invitation email links to,
	// for deployments whose app accepts invitations somewhere other than
	// /auth/accept-invitation. When set, the link is <page>?token=… for every
	// project that chose the host's link defaults (links.source
	// "host_default") and sets no links.tenant_invitation_page_url of its
	// own; otherwise it is <app base>/auth/accept-invitation?token=….
	// The page redeems the token with AcceptTenantInvitation; the link does
	// not name the project, so one page takes every project's invitations.
	// InviteUser's account-setup link is not moved. Must be an absolute https
	// URL (http only for a loopback host) without userinfo, query, fragment,
	// space or other character a URL must percent-encode; the path is kept
	// exactly, trailing slash included. Driven by
	// GATEWAY_TENANT_INVITATION_PAGE_URL.
	TenantInvitationPageURL string

	// TenantMembersPageURL is the page where a tenant's owners and admins
	// manage its members. A help request about an account the tenant manages
	// mails them a notice whose Open Members button links to
	// <page>?tenant_id=…; with it empty, or for a project that did not
	// choose the host's link defaults (links.source "host_default") and sets
	// no links.tenant_members_page_url, the notice has no button. Must be an
	// absolute https URL (http only for a loopback host) without userinfo,
	// query, fragment, space or other character a URL must percent-encode;
	// the path is kept exactly. Driven by GATEWAY_TENANT_MEMBERS_PAGE_URL.
	TenantMembersPageURL string

	// How long an email-verification or password-reset token is valid for.
	EmailTokenExpirySeconds int // GATEWAY_EMAIL_TOKEN_EXPIRY_SECONDS (default 86400)

	// How long a tenant-membership invitation is valid for before it must be
	// reissued. Longer than an email token because joining a team is a less
	// time-sensitive action than a password reset.
	TenantInvitationExpirySeconds int // GATEWAY_TENANT_INVITATION_EXPIRY_SECONDS (default 604800 = 7 days)
	// TenantInvitationMaxPerTenant caps how many invitations one tenant may
	// send in each window, from 0 to 100000 (0 selects the default, 100); an
	// invitation past it is RESOURCE_EXHAUSTED. Driven by
	// GATEWAY_TENANT_INVITATION_MAX_PER_TENANT.
	TenantInvitationMaxPerTenant int
	// TenantInvitationWindowSeconds is the window the per-tenant invitation
	// limit counts over, from 0 to 2592000 (0 selects the default, 86400).
	// Driven by GATEWAY_TENANT_INVITATION_WINDOW_SECONDS.
	TenantInvitationWindowSeconds int
	// TenantInvitationResendCooldownSeconds is how long a tenant must wait
	// before inviting the same address again, from 0 to 86400 (0 selects the
	// default, 300); an invitation inside it is RESOURCE_EXHAUSTED. Driven by
	// GATEWAY_TENANT_INVITATION_RESEND_COOLDOWN_SECONDS.
	TenantInvitationResendCooldownSeconds int
	// TenantInvitationMaxPerInviter caps how many invitations one user may
	// send from all their tenants together in each invitation window, from 0
	// to 100000 (0 selects the default, 100); an invitation past it is
	// RESOURCE_EXHAUSTED. Driven by GATEWAY_TENANT_INVITATION_MAX_PER_INVITER.
	TenantInvitationMaxPerInviter int
	// TenantInvitationMaxPerRecipient caps how many invitations one tenant
	// may send one address in each invitation window, from 0 to 1000 (0
	// selects the default, 10); an invitation past it is RESOURCE_EXHAUSTED.
	// Each tenant has its own count, so one tenant reaching it never blocks
	// another's invitations to the address. Driven by
	// GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT.
	TenantInvitationMaxPerRecipient int
	// TenantDomainAttemptsMaxPerTenant caps how many CreateDomain and
	// VerifyDomain calls one tenant may make together in each window, from 0
	// to 10000 (0 selects the default, 100); a call past it is
	// RESOURCE_EXHAUSTED. Driven by
	// GATEWAY_TENANT_DOMAIN_ATTEMPTS_MAX_PER_TENANT.
	TenantDomainAttemptsMaxPerTenant int
	// TenantDomainAttemptsWindowSeconds is the window the per-tenant domain
	// cap counts over, from 0 to 2592000 (0 selects the default, 86400).
	// Driven by GATEWAY_TENANT_DOMAIN_ATTEMPTS_WINDOW_SECONDS.
	TenantDomainAttemptsWindowSeconds int

	// Per-recipient cooldown between transactional email sends. Defeats
	// inbox-bombing via repeated unauthenticated RequestPasswordReset /
	// SendEmailVerification calls. In-memory per replica. Zero turns the
	// cooldown off and a negative value is refused at boot.
	EmailSendCooldownSeconds int // GATEWAY_EMAIL_SEND_COOLDOWN_SECONDS (default 60)

	// Per-email cooldown on PasswordSignup. Throttled signups return
	// the same anti-enumeration decoy as a duplicate-email signup so the
	// endpoint cannot be used to probe for which addresses are
	// rate-limited (which would itself reveal recent attempts).
	// Complements the per-IP rate limit at the middleware layer. Zero turns
	// the cooldown off; a negative value is refused at boot.
	SignupEmailCooldownSeconds int // GATEWAY_SIGNUP_EMAIL_COOLDOWN_SECONDS (default 60)

	// Audit log queue depth for the async flusher. Drops happen if the
	// auth hot path produces events faster than the datastore can absorb them.
	// Surface via audit.Logger.DroppedCount() on a metric.
	AuditQueueSize int // GATEWAY_AUDIT_QUEUE_SIZE (default 4096)

	// Maximum HTTP request body size in bytes, enforced via
	// http.MaxBytesHandler so a slow-POST / oversize-payload attacker
	// can't exhaust memory. Default 1 MiB — auth RPC bodies are tiny. Zero
	// selects the default, not a server that refuses every body, and a
	// negative value is refused at boot; read it through MaxBodyBytes.
	HTTPMaxBodyBytes int64 // GATEWAY_HTTP_MAX_BODY_BYTES (default 1048576)

	// Trusted proxies: comma-separated list of CIDRs whose
	// X-Forwarded-For headers the service will honour. Anything outside
	// these ranges is treated as an untrusted client and its forwarded
	// headers are ignored — TCP peer IP is used instead.
	TrustedProxies string // GATEWAY_TRUSTED_PROXIES (default "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32,::1/128")

	// Rate-limit configuration. The in-memory token bucket is keyed by client
	// IP; quotas are requests per window per IP. Set a quota to 0 to disable
	// that per-endpoint limiter.

	// RateLimitWindowSeconds is the window length (seconds) every rate limit
	// counts over, where zero selects the default and a negative value is
	// refused at boot; it is never a window that renews on every call. Read
	// it through RateLimitWindow.
	RateLimitWindowSeconds int
	// RateLimitHostWideFactor sizes the host-wide per-address ceiling kept
	// beside each project's own bucket: one address is allowed this many
	// times a limit's per-project quota per window across all projects
	// together, so splitting its requests across projects cannot multiply what
	// the host sends or hashes for it. Zero selects the default; a negative
	// value is refused at boot. Read it through HostWideRateLimit. Driven by
	// GATEWAY_RATE_LIMIT_HOST_WIDE_FACTOR.
	RateLimitHostWideFactor int
	// RateLimitSignupPerIP is the per-IP request cap per window on the
	// account-creating RPCs. PasswordSignup, UsernameSignup and
	// SignUpWithTenantInvitation share one budget; SignInAnonymously,
	// UpgradeAnonymousAccount, CreateManagedChildAccount, BeginPasskeySignup
	// and CreateNonHumanIdentity each get their own budget of the same size.
	RateLimitSignupPerIP int
	// RateLimitUsernameTakenPerIP caps how many "that username is taken"
	// answers UsernameSignup gives one client IP per rate-limit window
	// (per replica, per exact address); past it, every UsernameSignup from
	// that IP is refused as throttled until the window ends, so the endpoint
	// cannot be used to list which usernames exist. 0 disables the cap.
	// Driven by GATEWAY_RATE_LIMIT_USERNAME_TAKEN_PER_IP.
	RateLimitUsernameTakenPerIP int
	// RateLimitLoginPerIP is the per-IP request cap per window on the login endpoints.
	RateLimitLoginPerIP int
	// RateLimitResetPerIP is the per-IP request cap per window on RequestPasswordReset.
	RateLimitResetPerIP int
	// RateLimitVerifyPerIP is the per-IP request cap per window on the
	// verification endpoints, and the size of two more budgets, each its own:
	// GetProjectEmailDelivery's and GetTenantInvitation's.
	RateLimitVerifyPerIP int
	// RateLimitPasswordlessPerIP is the per-IP cap per window on
	// RequestEmailLoginCode and on RequestMagicLink, each its own budget, and
	// the size of two more: one RequestRecoveryEmail and RemoveRecoveryEmail
	// share, and VerifyRecoveryEmail's.
	RateLimitPasswordlessPerIP int
	// RateLimitAssurancePerIP is the per-IP request cap per window on the
	// client-assurance endpoints. These are unauthenticated and each
	// IssueAssuranceToken / RefreshAssuranceToken call spends an outbound
	// provider request (Turnstile/reCAPTCHA siteverify, Google
	// decodeIntegrityToken), an RSA signature and an audit row, while
	// CreateAssuranceChallenge writes a DB row — so an uncapped path lets an
	// anonymous caller drive third-party quota, storage and outbound
	// amplification.
	RateLimitAssurancePerIP int
	// RateLimitPhonePerIP is the per-IP cap per window on
	// RequestPhoneVerification and RemovePhone, one budget for both.
	RateLimitPhonePerIP int
	// RateLimitInvitationPerIP is the per-IP cap per window on
	// CreateTenantInvitation, where every admitted call sends an email. 0
	// disables it. Driven by GATEWAY_RATE_LIMIT_INVITATION_PER_IP.
	RateLimitInvitationPerIP int
	// RateLimitDomainPerIP is the per-IP cap per window on CreateDomain and
	// VerifyDomain together, where a verification looks up a DNS name the
	// caller chose. 0 disables it. Driven by GATEWAY_RATE_LIMIT_DOMAIN_PER_IP.
	RateLimitDomainPerIP int
	// RateLimitIDVPerIP is the per-IP cap per window on BeginIdentityVerification,
	// where every admitted call opens a paid provider session.
	RateLimitIDVPerIP int
	// RateLimitBootstrapPerIP is the per-IP cap per window on CreateFirstPlatformAdmin.
	RateLimitBootstrapPerIP int
	// RateLimitDirectoryPerIP is the per-IP cap per window on each surface a
	// project credential authenticates: LookupUsers and
	// MatchTenantMemberPhones (directory_reader, a budget each) and the
	// tenant operations called with a tenant_operator credential, across the
	// HTTP and native gRPC surfaces;
	// unlike the other per-IP caps it cannot be switched off, so zero selects
	// the default and a negative value is refused at boot. Each surface has
	// its own budget per client IP, which covers both transports; a
	// LookupUsers call resolves up to 100 addresses. Managed-child
	// authorization uses its independent RateLimitManagedChildAuthPerIP
	// budget.
	RateLimitDirectoryPerIP int
	// RateLimitNonHumanIdentityPerIP is the per-IP cap per window on each
	// call of the non-human identity surface, across the HTTP and native gRPC
	// surfaces. It cannot be switched off: zero selects
	// DefaultRateLimitNonHumanIdentityPerIP and a negative value is refused
	// at boot. Driven by GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IP.
	RateLimitNonHumanIdentityPerIP int
	// RateLimitNonHumanIdentityPerIdentity is the cap per window on one
	// non-human identity's sign-ins, renewals and rotations, counted once its
	// signature verifies, so nobody without its key can spend it. Zero
	// selects DefaultRateLimitNonHumanIdentityPerIdentity; negative is
	// refused at boot. Driven by
	// GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IDENTITY.
	RateLimitNonHumanIdentityPerIdentity int
	// RateLimitManagedChildAuthPerIP is the per-IP cap per window for live
	// guardian-child authorization checks across HTTP and native gRPC.
	// Zero selects DefaultRateLimitManagedChildAuthPerIP; negative is invalid.
	// It never disables throttling.
	RateLimitManagedChildAuthPerIP int
	// RateLimitAccountClassificationPerIP bounds ClassifyAccounts independently.
	// Zero selects the default; negative is invalid and the limit cannot be disabled.
	// Env: GATEWAY_RATE_LIMIT_ACCOUNT_CLASSIFICATION_PER_IP.
	RateLimitAccountClassificationPerIP int
	// RateLimitPhoneMatchPerTenant is the cap per window on the
	// MatchTenantMemberPhones calls one directory_reader credential makes
	// against one tenant, each matching up to 3000 phone-number hashes. It is
	// counted per replica once the credential is accepted, on top of the
	// per-IP cap, and like that cap it cannot be switched off: zero selects
	// the default and a negative value is refused at boot.
	RateLimitPhoneMatchPerTenant int
	// RateLimitManagedAddressCheckPerTenant is the cap per window on the
	// addresses CheckManagedAddresses looks up for one tenant, each call
	// spending one unit per address it looks up (up to 100), on top of the
	// per-IP cap on calls. It is counted per replica
	// and cannot be switched off: zero selects the default and a negative
	// value is refused at boot. Driven by
	// GATEWAY_RATE_LIMIT_MANAGED_ADDRESS_CHECK_PER_TENANT.
	RateLimitManagedAddressCheckPerTenant int
	// RateLimitSCIMPerIP is the per-IP cap per window on every request under
	// /scim/v2/, authenticated or not, so the SCIM bearer token cannot be
	// guessed at line rate and refused attempts cannot flood the audit trail.
	// Zero disables it.
	RateLimitSCIMPerIP int
	// RateLimitSAMLMetadataPerIP is the per-IP cap per window on the SAML
	// metadata document, which anyone can fetch and which a project's own
	// signing key makes more than a static read. Applies only where
	// GATEWAY_SAML_IDP_ENABLED is on. Zero disables it.
	RateLimitSAMLMetadataPerIP int
	// RateLimitQrPollPerIP is the per-IP cap per window on PollQrLogin. It is
	// apart from the login budget because a waiting device polls by design,
	// many times a minute; each poll reads the hand-off, and the one that
	// collects it mints a session. Zero disables it.
	RateLimitQrPollPerIP int

	// Postgres (the primary persistence driver).

	// PostgresDSN is the Postgres connection string (e.g.
	// "postgres://user:pass@host:5432/identity?sslmode=disable"); required when
	// RepoDriver is "postgres" (the default).
	PostgresDSN string
	// PostgresMaxConns is the connection-pool size.
	PostgresMaxConns int
	// PostgresConnTimeoutMs is the per-acquire connection timeout in
	// milliseconds, applied when checking a connection out of the pgx pool
	// (pgxpool ConnectTimeout). It bounds how long a connect/acquire may block,
	// not total query time — callers still pass a context deadline. Default 5000.
	PostgresConnTimeoutMs int
	// PostgresAutoMigrate runs pending migrations on connect; leave false in
	// production and run migrations out-of-band (a rolling deploy can race replicas).
	// While false the server refuses to start on a schema that is older, newer or
	// dirty, so run `identity migrate` first.
	PostgresAutoMigrate bool

	// SQLite (lightweight embedded / single-node persistence driver), selected
	// with GATEWAY_REPO_DRIVER=sqlite — pure-Go modernc.org/sqlite, no cgo.

	// SQLitePath is the SQLite database file path, or ":memory:" for an
	// ephemeral in-process database; required when RepoDriver is "sqlite".
	SQLitePath string
	// SQLiteMaxConns is the connection-pool size for a file database.
	SQLiteMaxConns int

	// OpenTelemetry caller-trace trust settings. By default incoming traceparent
	// headers start a new linked root trace instead of joining the caller's
	// trace, and an incoming X-Request-ID is replaced, preventing untrusted
	// external callers from injecting trace/sampling decisions or log ids.

	// TraceTrustedNetworks is a comma-separated list of CIDRs whose callers,
	// by their resolved client address, continue their own trace and keep
	// their X-Request-ID; empty by default.
	TraceTrustedNetworks string
	// TraceTrustAllCallers trusts every caller as TraceTrustedNetworks trusts
	// the callers it lists, when true (intended only for isolated private
	// networks); false by default.
	TraceTrustAllCallers bool

	// Sweeper (#94) — a background goroutine that periodically deletes
	// expired-but-uncollected rows from the ephemeral tables (WebAuthn
	// challenges, email-verification / password-reset / email-change tokens,
	// login challenges) that would otherwise grow unboundedly.

	// SweeperIntervalSeconds is the sweep tick interval in seconds; 0 disables
	// sweeping entirely (for tests or deployers who run their own GC).
	SweeperIntervalSeconds int
	// SweeperBatchSize is the per-table, per-tick deletion cap.
	SweeperBatchSize int
	// SweeperGraceSeconds is extra grace past expires_at before a row is
	// eligible for deletion (covers flows that just consumed the token).
	SweeperGraceSeconds int

	// AccountDeletionGraceDays is the self-service deletion grace window (GDPR
	// Art 17): the number of days a PENDING_DELETION account is retained before
	// the sweeper hard-deletes it. A successful login (or explicit cancel)
	// during the window restores the account. Driven by
	// GATEWAY_ACCOUNT_DELETION_GRACE_DAYS (default 30); must be >= 1.
	AccountDeletionGraceDays int
	// AccountDeletionGraceDaysMin is the fewest days of deletion grace a
	// project may choose for itself (retention.account_deletion_grace_days),
	// default 1; the host answers for the law it is subject to, and a project
	// chooses within the range from this to GATEWAY_ACCOUNT_DELETION_GRACE_DAYS_MAX.
	AccountDeletionGraceDaysMin int
	// AccountDeletionGraceDaysMax is the most days of deletion grace a project
	// may choose for itself, at most 36500; 0 selects the larger of 3650 and
	// GATEWAY_ACCOUNT_DELETION_GRACE_DAYS, so the window already in force
	// never falls outside the range.
	AccountDeletionGraceDaysMax int

	// ExportMaxAuditEvents caps how many of the caller's own audit events a
	// self-service data export (GDPR Art 15) includes, newest first. It bounds
	// the export's audit scan so a long-lived account can never return an
	// unbounded log. Driven by GATEWAY_EXPORT_MAX_AUDIT_EVENTS (default 1000);
	// a non-positive value falls back to the safe default.
	ExportMaxAuditEvents int
	// ExportMaxAuditEventsMin is the fewest audit events a project may choose
	// for its own users' data exports to include
	// (retention.export_max_audit_events), default 1.
	ExportMaxAuditEventsMin int
	// ExportMaxAuditEventsMax is the most audit events a project may choose for
	// its own users' data exports to include, which bounds the audit scan one
	// export can make, at most 100000; 0 selects the larger of 10000 and
	// GATEWAY_EXPORT_MAX_AUDIT_EVENTS.
	ExportMaxAuditEventsMax int

	// NonHumanIdentitiesEnabled turns on non-human identities: non-human
	// accounts a human owns, managed by their owner or a project admin through
	// CreateNonHumanIdentity and the other non-human identity RPCs. Off, those
	// RPCs answer FAILED_PRECONDITION; non-human identities created while it
	// was on stay as they are and still cannot sign in. Driven by
	// GATEWAY_NON_HUMAN_IDENTITIES_ENABLED (default false).
	NonHumanIdentitiesEnabled bool
	// NonHumanIdentityDelegationEnabled enables native OAuth-only delegated
	// non-human identity access. Requires non-human identities, session
	// revocation, HTTPS issuer and authenticated resource credentials.
	// GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ENABLED defaults to false.
	NonHumanIdentityDelegationEnabled bool
	// NonHumanIdentityDelegationAccessSeconds bounds delegated access JWTs to
	// 1–900 seconds. GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ACCESS_SECONDS
	// defaults to 300.
	NonHumanIdentityDelegationAccessSeconds int
	// NonHumanIdentityDelegationConsentSeconds bounds an explicit grant's
	// lifetime, also capped by its original human session.
	// GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_CONSENT_SECONDS defaults to 86400
	// and cannot exceed thirty days.
	NonHumanIdentityDelegationConsentSeconds int
	// NonHumanIdentityDelegationRefreshIdleSeconds bounds a refresh
	// credential's idle lifetime.
	// GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_REFRESH_IDLE_SECONDS defaults to
	// 3600.
	NonHumanIdentityDelegationRefreshIdleSeconds int
	// NonHumanIdentityDelegationResourceCredentialsJSON is a bounded JSON
	// array of project, resource audience, credential ID and SHA-256 secret
	// digest bindings: the resource servers that authenticate to the
	// introspection endpoint. With postgres each project registers its own
	// and this is only imported into them, once, at the first boot of
	// v6.2.0; with sqlite or memory it is the default project's, and an entry
	// naming another project refuses the boot.
	// GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON contains
	// no plaintext secret.
	NonHumanIdentityDelegationResourceCredentialsJSON string
	// NonHumanIdentityDelegationProtocolPerIP sets the protocol budget per
	// configured rate-limit window.
	// GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_PROTOCOL_PER_IP defaults to 30;
	// zero selects default.
	NonHumanIdentityDelegationProtocolPerIP int
	// NonHumanIdentityDelegationIntrospectionPerIP sets the authenticated
	// resource budget.
	// GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_INTROSPECTION_PER_IP defaults to
	// 1200.
	NonHumanIdentityDelegationIntrospectionPerIP int

	// OIDCProviderEnabled lets projects act as an OpenID Connect provider for
	// their own registered relying parties (ADR-0026): discovery,
	// /oidc/authorize, /oidc/token, /oidc/userinfo and /oidc/end-session.
	// Each project, the default project included, also turns it on with its
	// stored oidc_provider.enabled. Requires GATEWAY_REPO_DRIVER=postgres,
	// GATEWAY_REVOCATION_MODE=session, an HTTPS GATEWAY_JWT_ISSUER origin,
	// and GATEWAY_JWT_AUDIENCE with GATEWAY_JWT_REQUIRE_AUD=true.
	// GATEWAY_OIDC_PROVIDER_ENABLED defaults to false.
	OIDCProviderEnabled bool
	// OIDCProviderPerIP is the per-address budget, per rate-limit window, of
	// the browser-facing OpenID Connect endpoints: authorize, userinfo and
	// end-session. GATEWAY_OIDC_PROVIDER_PER_IP defaults to 60; zero selects
	// the default and a negative value is refused.
	OIDCProviderPerIP int
	// OIDCProviderTokenPerIP is the per-address budget, per rate-limit
	// window, of the OpenID Connect token endpoint, where a client secret or
	// a code could be guessed. GATEWAY_OIDC_PROVIDER_TOKEN_PER_IP defaults to
	// 30; zero selects the default and a negative value is refused.
	OIDCProviderTokenPerIP int

	// SelfServiceTenantsEnabled lets a signed-in user of the DEFAULT project
	// create a tenant they own (CreateTenant). Other projects turn it on with
	// tenants.self_service in their own config_json. Default OFF. Driven by
	// GATEWAY_SELF_SERVICE_TENANTS_ENABLED.
	SelfServiceTenantsEnabled bool
	// SelfServiceTenantsMaxPerUser caps how many tenants one user may create
	// in each window, from 0 to 1000 (0 selects the default, 10); a creation
	// past it is RESOURCE_EXHAUSTED. Deployment-wide. Driven by
	// GATEWAY_SELF_SERVICE_TENANTS_MAX_PER_USER.
	SelfServiceTenantsMaxPerUser int
	// SelfServiceTenantsWindowSeconds is the window the per-user creation
	// limit counts over, from 0 to 2592000 (0 selects the default, 86400).
	// Driven by GATEWAY_SELF_SERVICE_TENANTS_WINDOW_SECONDS.
	SelfServiceTenantsWindowSeconds int
	// ConsoleEnabled serves the project console at /console/ and its RPCs:
	// an account of the developer project (DeveloperProjectID) signs in and
	// manages the projects it is a member of, their settings and their
	// users, without the admin secret (ADR-0022, ADR-0023). What a console
	// account may do beyond that is the console section of the developer
	// project's config. Postgres only, and needs DeveloperProjectID. Default
	// OFF. Driven by GATEWAY_CONSOLE_ENABLED.
	ConsoleEnabled bool
	// DeveloperProjectID is the id of the project whose accounts are console
	// accounts: the people who own projects on this server. When set, the
	// server creates the project at boot if no project has that id, with no
	// access mode, so nobody signs in to it until the operator chooses one.
	// It must differ from DefaultProjectID and from StaffProjectID. No
	// default. Driven by GATEWAY_DEVELOPER_PROJECT_ID.
	DeveloperProjectID string
	// TenantSelectionEnabled lets RefreshToken put a tenant the caller may
	// act in into the new access token's "tenant" claim, on postgres only;
	// turn it on only once every replica runs this release and every
	// resource server that checks "tenant" accepts a selected one. Default
	// off. The tenant is RefreshTokenRequest.tenant_id. An older replica
	// answers a selected tenant's token with 401, and turning this off again
	// rejects every outstanding one at once. Driven by
	// GATEWAY_TENANT_SELECTION_ENABLED.
	TenantSelectionEnabled bool
	// ManagedAccountsEnabled lets tenant owners and admins create accounts
	// their tenant manages, on a domain verified for it. Default off; it gates
	// new managed-account writes only, while the restrictions on managed
	// accounts that already exist always apply. Postgres only, and only with
	// GATEWAY_REVOCATION_MODE=session and GATEWAY_SESSION_CACHE_TTL_SECONDS of
	// at most MaxManagedAccountsSessionCacheTTLSeconds, as signing a managed
	// account out must end its sessions on every replica within that bound. A project also opts in through its
	// access.admit_managed_accounts config. Driven by
	// GATEWAY_MANAGED_ACCOUNTS_ENABLED.
	ManagedAccountsEnabled bool
	// ManagedAccessTokenExpirySeconds is the lifetime of an access token
	// issued to an account a tenant manages (its managed claim true), from 0
	// to 60 where managed accounts are enabled (0 selects the default, 60);
	// a larger value, which boot allows only with them off, is still used as
	// 60. Never longer than GATEWAY_JWT_EXPIRY_SECONDS. A service that
	// verifies access tokens itself sees the account's suspension, removal
	// or reset within this time; the refresh that follows checks the
	// account's standing. Driven by
	// GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS.
	ManagedAccessTokenExpirySeconds int
	// ManagedHelpMaxPerTenant caps how many help-request notices one tenant's
	// owners and admins are sent about its managed accounts in a day, from 0
	// to 1000 (0 selects the default, 20); past it a request is answered as
	// any other and no notice is sent. Driven by
	// GATEWAY_MANAGED_HELP_MAX_PER_TENANT.
	ManagedHelpMaxPerTenant int
	// ManagedHelpMaxPerSource caps how many of those notices requests from
	// one client address may cause for one tenant in a day, from 0 to 1000
	// (0 selects the default, 3). Driven by
	// GATEWAY_MANAGED_HELP_MAX_PER_SOURCE.
	ManagedHelpMaxPerSource int
	// TenantStatusCacheTTLSeconds bounds how long the access-token check may
	// serve a selected tenant's status from its in-process cache, from 0 to
	// 300 (default 30), where 0 reads the tenant on every request that
	// carries a selected-tenant token. Suspending a tenant ends its tokens
	// within this long. Driven by GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS.
	TenantStatusCacheTTLSeconds int

	// AuditRetentionDays is the audit-log retention window in days: on each tick
	// the background sweeper deletes audit events whose occurred-at instant is
	// older than now - AuditRetentionDays, so the service stops holding
	// audit/security logs (which record IP address and user-agent) indefinitely
	// (GDPR Art 5(1)(e) storage limitation). Driven by
	// GATEWAY_AUDIT_RETENTION_DAYS (default 730 = 24 months). A value <= 0
	// DISABLES retention — the sweep becomes a no-op and the trail is kept
	// forever — the explicit opt-out for a legal hold or a longer statutory
	// retention obligation.
	AuditRetentionDays int

	// Outbound webhooks / user-lifecycle eventing (#261). When disabled
	// (the default), the service emits events to a no-op publisher: there is
	// no observable behaviour change and no background worker runs. When
	// enabled, user create/update/deactivate events are fanned out to the
	// subscriptions of the project they happened in and delivered as webhooks
	// signed with each subscription's own secret, at-least-once, with
	// retry/backoff recorded in an outbox.

	// WebhooksEnabled is the master switch for outbound user-lifecycle
	// eventing; when false the service emits to a no-op publisher and runs no
	// delivery worker. Driven by GATEWAY_WEBHOOKS_ENABLED (default false).
	WebhooksEnabled bool
	// WebhooksMaxAttempts is the per-delivery retry budget before a webhook is
	// abandoned and surfaced via the structured logger. Driven by
	// GATEWAY_WEBHOOKS_MAX_ATTEMPTS (default 6).
	WebhooksMaxAttempts int
	// WebhooksBackoffBaseSeconds is the first-retry delay; it doubles per
	// attempt up to the ceiling. Driven by GATEWAY_WEBHOOKS_BACKOFF_BASE_SECONDS
	// (default 2).
	WebhooksBackoffBaseSeconds int
	// WebhooksBackoffMaxSeconds is the exponential-backoff ceiling. Driven by
	// GATEWAY_WEBHOOKS_BACKOFF_MAX_SECONDS (default 300).
	WebhooksBackoffMaxSeconds int
	// WebhooksWorkerIntervalSeconds is the outbox drain tick interval. Driven
	// by GATEWAY_WEBHOOKS_WORKER_INTERVAL_SECONDS (default 1).
	WebhooksWorkerIntervalSeconds int
	// WebhooksBatchSize is the number of due deliveries claimed per tick.
	// Driven by GATEWAY_WEBHOOKS_BATCH_SIZE (default 50).
	WebhooksBatchSize int
	// OutboundAllowCIDRs lists, separated by commas or whitespace, the
	// networks the server may connect to even though they are private or
	// otherwise non-global, when it makes a connection on behalf of a project
	// (for example to a project's own OIDC provider). By default every such
	// connection is refused unless it reaches a public address, so a project
	// owner cannot point the server at loopback, the private network or a cloud
	// metadata service. Set this only for a self-hosted setup whose projects
	// legitimately use an internal provider, and name the narrowest ranges that
	// cover it. Each entry is a CIDR with no host bits set; /0 is refused.
	// Driven by GATEWAY_OUTBOUND_ALLOW_CIDRS (default empty).
	OutboundAllowCIDRs string
	// OutboundNAT64Prefixes lists, separated by commas or whitespace, the
	// network-specific NAT64 prefixes (RFC 6052) of the network the server runs
	// on. A NAT64 gateway turns a connection to an address in its prefix into a
	// connection to the IPv4 address inside it, so the guard judges such an
	// address by the IPv4 address it carries; the well-known 64:ff9b::/96 is
	// always unwrapped, and a network that runs its own prefix must list it here
	// or an address in it looks like an ordinary public one. Each entry is an
	// IPv6 CIDR of length /32, /40, /48, /56, /64 or /96 with no host bits set.
	// Driven by GATEWAY_OUTBOUND_NAT64_PREFIXES (default empty).
	OutboundNAT64Prefixes string

	// WebhookSubscriptions is the raw JSON array declaring webhook endpoints,
	// each a WebhookSubscription. Each project has its own subscriptions
	// (ADR-0027). With a control plane (postgres) they are registered with
	// the webhook subscription RPCs, and this is only what the first boot of
	// v6.2 imports into the project each entry names (the default project for
	// an entry that names none); it is never read for delivery after. Without
	// one (sqlite, memory) it is the default project's subscriptions, and an
	// entry naming another project refuses the boot. Every delivery connects
	// through the outbound address guard (OutboundAllowCIDRs). Driven by
	// GATEWAY_WEBHOOK_SUBSCRIPTIONS. The secret in each entry is sensitive
	// and never logged.
	WebhookSubscriptions string

	// AnonymousRetentionRaisedFrom is the unset default that was raised,
	// or 0 when no adjustment happened. Boot logs it once.
	AnonymousRetentionRaisedFrom int

	// removedEnvVarErr is non-nil when Load saw an environment variable
	// removed in a breaking release. Nil for a Config built in code, which
	// is the point — see the comment on detectRemovedEnvVars.
	removedEnvVarErr error
}

// Load reads configuration from environment variables with GATEWAY_
// prefix, falling back to sensible defaults for local development.
func Load() *Config {
	c := loadFromEnv()
	// Stamped here so Validate stays a pure receiver check; see
	// removedEnvVarErr.
	c.removedEnvVarErr = detectRemovedEnvVars()

	// The anonymous retention window must outlive the refresh lifetime, or
	// the sweep reaps accounts whose only credential is still valid. That
	// invariant is NOT enforced against a value the operator never chose: a
	// deployment with a long refresh lifetime and anonymous entirely off
	// would otherwise fail to boot over the default. An UNSET window is
	// raised to clear the refresh lifetime; an explicitly set one fails
	// Validate loudly, because there the operator stated an intent the
	// server cannot honour.
	// Literal, not a constant: cmd/docsgen extracts the GATEWAY_* surface by
	// scanning for string literals, so hoisting this to a named constant
	// silently drops the variable from the published config reference.
	// "Explicit" must mean exactly what envInt means by "set", or the two
	// disagree on set-but-empty: LookupEnv reports it chosen while envInt
	// falls back to the default, so the raise is skipped AND the default is
	// then held to the refresh-lifetime invariant — bricking a boot for a
	// deployment that never enabled the feature. `docker compose`
	// interpolating an undefined ${VAR}, a k8s `value: ""`, and a blank
	// env_file line all produce exactly that input.
	if v, ok := os.LookupEnv("GATEWAY_ANONYMOUS_RETENTION_DAYS"); !ok || strings.TrimSpace(v) == "" {
		if refreshDays := int(c.RefreshExpiry() / (secondsPerDay * time.Second)); c.AnonymousRetentionDays > 0 &&
			c.AnonymousRetentionDays <= refreshDays {
			c.AnonymousRetentionRaisedFrom = c.AnonymousRetentionDays
			c.AnonymousRetentionDays = refreshDays + 1
		}
	}
	return c
}

func loadFromEnv() *Config {
	return &Config{
		ConnectPort: envInt("GATEWAY_CONNECT_PORT", 80),
		MetricsPort: envInt("GATEWAY_METRICS_PORT", 9090),
		LogLevel:    envStr("GATEWAY_LOG_LEVEL", "info"),

		RepoDriver: envStr("GATEWAY_REPO_DRIVER", "postgres"),

		DefaultTenantID:            envStr("GATEWAY_DEFAULT_TENANT_ID", "local"),
		DefaultProjectID:           envStr("GATEWAY_DEFAULT_PROJECT_ID", DefaultProjectIDFallback),
		DefaultProduct:             envStr("GATEWAY_DEFAULT_PRODUCT", DefaultProductFallback),
		AdminAPISecret:             envStr("GATEWAY_ADMIN_API_SECRET", ""),
		DisableFirstAdminBootstrap: envBool("GATEWAY_DISABLE_FIRST_ADMIN_BOOTSTRAP", false),
		StaffProjectID:             envStr("GATEWAY_STAFF_PROJECT_ID", ""),
		StaffReauthMaxAgeSeconds:   envInt("GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS", DefaultStaffReauthMaxAgeSeconds),
		ProjectSecretsKey:          envStr("GATEWAY_PROJECT_SECRETS_KEY", ""),
		DefaultProjectAuthDomains:  envStr("GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS", ""),
		// Default project access mode defaults to "closed" (deny-all): a
		// deployment that upgrades and configures nothing fails closed. Set
		// GATEWAY_DEFAULT_PROJECT_ACCESS_MODE=open to restore unrestricted signup.
		DefaultProjectAccessMode:     envStr("GATEWAY_DEFAULT_PROJECT_ACCESS_MODE", "closed"),
		DefaultProjectEmailSignup:    envStr("GATEWAY_DEFAULT_PROJECT_EMAIL_SIGNUP", ""),
		DefaultProjectUsernameSignup: envStr("GATEWAY_DEFAULT_PROJECT_USERNAME_SIGNUP", ""),
		DefaultProjectAllowedEmails:  envStr("GATEWAY_DEFAULT_PROJECT_ALLOWED_EMAILS", ""),
		DefaultProjectAllowedDomains: envStr("GATEWAY_DEFAULT_PROJECT_ALLOWED_DOMAINS", ""),
		// The deny layer is OFF by default: it subtracts from the configured
		// mode, and a deployment that has not asked for it must keep exactly
		// the access its mode already grants.
		DefaultProjectBlockPublicEmailDomains:         envBool("GATEWAY_DEFAULT_PROJECT_BLOCK_PUBLIC_EMAIL_DOMAINS", false),
		DefaultProjectAdmitTenantInvitations:          envBool("GATEWAY_DEFAULT_PROJECT_ADMIT_TENANT_INVITATIONS", false),
		DefaultProjectAdmitDomainJoin:                 envBool("GATEWAY_DEFAULT_PROJECT_ADMIT_DOMAIN_JOIN", false),
		DefaultProjectAdmitManagedAccounts:            envBool("GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS", false),
		DefaultProjectAdmitManagedAccountsSelfService: envBool("GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS_SELF_SERVICE", false),
		DefaultProjectBlockedEmailDomains:             envStr("GATEWAY_DEFAULT_PROJECT_BLOCKED_EMAIL_DOMAINS", ""),
		DefaultProjectExemptEmails:                    envStr("GATEWAY_DEFAULT_PROJECT_EXEMPT_EMAILS", ""),
		RequireVerifiedAuthDomain:                     envBool("GATEWAY_REQUIRE_VERIFIED_AUTH_DOMAIN", true),

		JWTSigner:          envStr("GATEWAY_JWT_SIGNER", "file"),
		JWTKeysFile:        envStr("GATEWAY_JWT_KEYS_FILE", ""),
		JWTKMSKeys:         envStr("GATEWAY_JWT_KMS_KEYS", ""),
		JWTKMSAWSRegion:    envStr("GATEWAY_JWT_KMS_AWS_REGION", ""),
		JWTExpirySeconds:   envInt("GATEWAY_JWT_EXPIRY_SECONDS", DefaultJWTExpirySeconds),
		JWTAudience:        envStr("GATEWAY_JWT_AUDIENCE", ""),
		JWTRequireAudience: envBool("GATEWAY_JWT_REQUIRE_AUD", false),
		JWTIssuer:          envStr("GATEWAY_JWT_ISSUER", ""),
		JWTProjectAudience: envBool("GATEWAY_JWT_PROJECT_AUDIENCE", false),

		RefreshExpirySeconds: envInt("GATEWAY_REFRESH_EXPIRY_SECONDS", DefaultRefreshExpirySeconds),

		RevocationMode:         revocationModeFromEnv("GATEWAY_REVOCATION_MODE", RevocationModeTTL),
		SessionCacheTTLSeconds: envInt("GATEWAY_SESSION_CACHE_TTL_SECONDS", 60),

		ProjectResolutionCacheTTLSeconds: envInt("GATEWAY_PROJECT_RESOLUTION_CACHE_TTL_SECONDS", 30),
		ProjectResolutionCacheMaxEntries: envInt("GATEWAY_PROJECT_RESOLUTION_CACHE_MAX_ENTRIES", 10000),

		GoogleClientID:          envStr("GATEWAY_OAUTH_GOOGLE_CLIENT_ID", ""),
		GoogleClientSecret:      envStr("GATEWAY_OAUTH_GOOGLE_CLIENT_SECRET", ""),
		GoogleAuthorizationURL:  envStr("GATEWAY_OAUTH_GOOGLE_AUTHORIZATION_URL", ""),
		GoogleTokenURL:          envStr("GATEWAY_OAUTH_GOOGLE_TOKEN_URL", ""),
		GoogleJWKSURL:           envStr("GATEWAY_OAUTH_GOOGLE_JWKS_URL", ""),
		GoogleDiscoveryURL:      envStr("GATEWAY_OAUTH_GOOGLE_DISCOVERY_URL", ""),
		GoogleUserinfoURL:       envStr("GATEWAY_OAUTH_GOOGLE_USERINFO_URL", ""),
		GoogleIssuer:            envStr("GATEWAY_OAUTH_GOOGLE_ISSUER", ""),
		MicrosoftClientID:       envStr("GATEWAY_OAUTH_MICROSOFT_CLIENT_ID", ""),
		MicrosoftClientSecret:   envStr("GATEWAY_OAUTH_MICROSOFT_CLIENT_SECRET", ""),
		MicrosoftTenantID:       envStr("GATEWAY_MICROSOFT_TENANT_ID", ""),
		MicrosoftAllowedTenants: envStr("GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS", ""),
		GitHubClientID:          envStr("GATEWAY_OAUTH_GITHUB_CLIENT_ID", ""),
		GitHubClientSecret:      envStr("GATEWAY_OAUTH_GITHUB_CLIENT_SECRET", ""),
		AppleClientID:           envStr("GATEWAY_OAUTH_APPLE_CLIENT_ID", ""),
		AppleTeamID:             envStr("GATEWAY_OAUTH_APPLE_TEAM_ID", ""),
		AppleKeyID:              envStr("GATEWAY_OAUTH_APPLE_KEY_ID", ""),
		ApplePrivateKey:         envStr("GATEWAY_OAUTH_APPLE_PRIVATE_KEY", ""),

		OIDCEnabled: envBool("GATEWAY_OAUTH_OIDC_ENABLED", false),
		// Normalize the provider key at the source so it matches the
		// lowercased/trimmed provider name the service uses for registry
		// lookups (see internal/service/auth_login.go).
		OIDCProviderKey:  strings.ToLower(strings.TrimSpace(envStr("GATEWAY_OAUTH_OIDC_PROVIDER_KEY", ""))),
		OIDCIssuer:       envStr("GATEWAY_OAUTH_OIDC_ISSUER", ""),
		OIDCDiscoveryURL: envStr("GATEWAY_OAUTH_OIDC_DISCOVERY_URL", ""),
		OIDCClientID:     envStr("GATEWAY_OAUTH_OIDC_CLIENT_ID", ""),
		OIDCClientSecret: envStr("GATEWAY_OAUTH_OIDC_CLIENT_SECRET", ""),
		OIDCScopes:       envStr("GATEWAY_OAUTH_OIDC_SCOPES", ""),

		OAuthAllowedReturnURLs:                    envStr("GATEWAY_OAUTH_ALLOWED_RETURN_URLS", ""),
		OAuthReturnURLsOwnersMayChooseHostDefault: envBool("GATEWAY_OAUTH_RETURN_URLS_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		OAuthHubSharing:                           envBool("GATEWAY_OAUTH_HUB_SHARING", false),
		OAuthPrompt:                               envStrRaw("GATEWAY_OAUTH_PROMPT", "select_account"),

		NativeOAuthGoogleAudiences:    envStr("GATEWAY_NATIVE_OAUTH_GOOGLE_AUDIENCES", ""),
		NativeOAuthAppleAudiences:     envStr("GATEWAY_NATIVE_OAUTH_APPLE_AUDIENCES", ""),
		NativeOAuthMicrosoftAudiences: envStr("GATEWAY_NATIVE_OAUTH_MICROSOFT_AUDIENCES", ""),
		NativeOAuthProductProjects:    envStr("GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS", ""),
		NativeOAuthEnabled: envBool("GATEWAY_NATIVE_OAUTH_ENABLED", nativeOAuthDefaultEnabled(
			envStr("GATEWAY_NATIVE_OAUTH_GOOGLE_AUDIENCES", ""),
			envStr("GATEWAY_NATIVE_OAUTH_APPLE_AUDIENCES", ""),
			envStr("GATEWAY_NATIVE_OAUTH_MICROSOFT_AUDIENCES", ""),
		)),

		IDVProvider:           envStr("GATEWAY_IDV_PROVIDER", ""),
		IDVAzureEndpoint:      envStr("GATEWAY_IDV_AZURE_ENDPOINT", ""),
		IDVAzureKey:           envStr("GATEWAY_IDV_AZURE_KEY", ""),
		IDVAzureSessionTTLSec: envInt("GATEWAY_IDV_AZURE_SESSION_TTL_SECONDS", 600),
		IDVRequired:           envBool("GATEWAY_IDV_REQUIRED", false),

		IDVOwnersMayChooseHostDefault:         envBool("GATEWAY_IDV_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		IDVProviderOwnersMayChooseHostDefault: envBool("GATEWAY_IDV_PROVIDER_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),

		AssuranceWebProvider:                   envStr("GATEWAY_ASSURANCE_WEB_PROVIDER", ""),
		AssuranceTurnstileSecret:               envStr("GATEWAY_ASSURANCE_TURNSTILE_SECRET", ""),
		AssuranceTurnstileSiteKey:              envStr("GATEWAY_ASSURANCE_TURNSTILE_SITE_KEY", ""),
		AssuranceRecaptchaSecret:               envStr("GATEWAY_ASSURANCE_RECAPTCHA_SECRET", ""),
		AssuranceRecaptchaScoreThreshold:       envFloat("GATEWAY_ASSURANCE_RECAPTCHA_SCORE_THRESHOLD", DefaultAssuranceRecaptchaScoreThreshold),
		AssuranceWebOwnersMayChooseHostDefault: envBool("GATEWAY_ASSURANCE_WEB_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		AssuranceWebOwnersMayChooseOwn:         envBool("GATEWAY_ASSURANCE_WEB_OWNERS_MAY_CHOOSE_OWN", false),
		AssuranceEnforcePasswordSignup:         envBool("GATEWAY_ASSURANCE_ENFORCE_PASSWORD_SIGNUP", true),
		AssuranceEnforcePasswordLogin:          envBool("GATEWAY_ASSURANCE_ENFORCE_PASSWORD_LOGIN", true),
		AssuranceEnforcePasswordReset:          envBool("GATEWAY_ASSURANCE_ENFORCE_PASSWORD_RESET", true),
		AssuranceEnforceEmailLoginCode:         envBool("GATEWAY_ASSURANCE_ENFORCE_EMAIL_LOGIN_CODE", true),
		AssuranceEnforceMagicLink:              envBool("GATEWAY_ASSURANCE_ENFORCE_MAGIC_LINK", true),
		AssuranceEnforcePasskeySignup:          envBool("GATEWAY_ASSURANCE_ENFORCE_PASSKEY_SIGNUP", true),
		AssuranceEnabled:                       envBool("GATEWAY_ASSURANCE_ENABLED", false),
		AssuranceChallengeTTLSeconds:           envInt("GATEWAY_ASSURANCE_CHALLENGE_TTL_SECONDS", 300),
		AssuranceTokenTTLSeconds:               envInt("GATEWAY_ASSURANCE_TOKEN_TTL_SECONDS", 3600),
		AssuranceIOSTeamID:                     envStr("GATEWAY_ASSURANCE_IOS_TEAM_ID", ""),
		AssuranceIOSBundleID:                   envStr("GATEWAY_ASSURANCE_IOS_BUNDLE_ID", ""),
		AssuranceIOSEnv:                        envStr("GATEWAY_ASSURANCE_IOS_ENV", "production"),
		AssuranceAndroidPackageName:            envStr("GATEWAY_ASSURANCE_ANDROID_PACKAGE_NAME", ""),
		AssuranceAndroidCertDigests:            envStr("GATEWAY_ASSURANCE_ANDROID_CERT_SHA256_DIGESTS", ""),
		AssuranceAndroidSAKeyJSON:              envStr("GATEWAY_ASSURANCE_ANDROID_SA_KEY_JSON", ""),
		AssuranceWebTokenTTLSeconds:            envInt("GATEWAY_ASSURANCE_WEB_TOKEN_TTL_SECONDS", DefaultAssuranceWebTokenTTLSeconds),
		AssuranceDeviceRetentionDays:           envInt("GATEWAY_ASSURANCE_DEVICE_RETENTION_DAYS", DefaultAssuranceDeviceRetentionDays),
		AnonymousEnabled:                       envBool("GATEWAY_ANONYMOUS_ENABLED", false),
		AnonymousRetentionDays:                 envInt("GATEWAY_ANONYMOUS_RETENTION_DAYS", DefaultAnonymousRetentionDays),
		AnonymousRetentionDaysMin:              envInt("GATEWAY_ANONYMOUS_RETENTION_DAYS_MIN", MinProjectRetentionValue),
		AnonymousRetentionDaysMax:              envInt("GATEWAY_ANONYMOUS_RETENTION_DAYS_MAX", 0),
		AnonymousRequireAssurance:              envBool("GATEWAY_ANONYMOUS_REQUIRE_ASSURANCE", false),
		AssuranceAllowProjectOnly:              envBool("GATEWAY_ASSURANCE_ALLOW_PROJECT_ONLY", false),

		AgeGateEnabled:     envBool("GATEWAY_AGEGATE_ENABLED", false),
		AgeGateChildMaxAge: envInt("GATEWAY_AGEGATE_CHILD_MAX_AGE", DefaultAgeGateChildMaxAge),
		AgeGateAdultAge:    envInt("GATEWAY_AGEGATE_ADULT_AGE", DefaultAgeGateAdultAge),
		AgeGateRequireDOB:  envBool("GATEWAY_AGEGATE_REQUIRE_DOB", false),

		MinorDataMinimization: envBool("GATEWAY_MINOR_DATA_MINIMIZATION", false),

		SCIMEnabled:     envBool("GATEWAY_SCIM_ENABLED", false),
		SCIMBearerToken: envStr("GATEWAY_SCIM_BEARER_TOKEN", ""),
		SCIMProjectID:   envStr("GATEWAY_SCIM_PROJECT_ID", ""),

		PasswordSignupEnabled:           envBool("GATEWAY_PASSWORD_SIGNUP_ENABLED", true),
		AccountMergeEnabled:             envBool("GATEWAY_ACCOUNT_MERGE_ENABLED", false),
		AccountMergeReauthMaxAgeSeconds: envInt("GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS", DefaultAccountMergeReauthMaxAgeSeconds),
		PasswordResetEnabled:            envBool("GATEWAY_PASSWORD_RESET_ENABLED", true),
		PasswordResetExpirySeconds:      envInt("GATEWAY_PASSWORD_RESET_EXPIRY_SECONDS", DefaultPasswordResetExpirySeconds),

		GuardianStepUpAllowNoPassword: envBool("GATEWAY_GUARDIAN_STEPUP_ALLOW_NO_PASSWORD", false),

		PasswordlessSignupEnabled:       envBool("GATEWAY_PASSWORDLESS_SIGNUP_ENABLED", true),
		PasswordlessCodeTTLSeconds:      envInt("GATEWAY_PASSWORDLESS_CODE_TTL_SECONDS", DefaultEmailCodeTTLSeconds),
		PasswordlessCodeMaxAttempts:     envInt("GATEWAY_PASSWORDLESS_CODE_MAX_ATTEMPTS", DefaultCodeMaxAttempts),
		PasswordlessMagicLinkTTLSeconds: envInt("GATEWAY_PASSWORDLESS_MAGIC_LINK_TTL_SECONDS", DefaultMagicLinkTTLSeconds),

		SMSEnabled:                    envBool("GATEWAY_SMS_ENABLED", false),
		SMSOwnersMayChooseHostDefault: envBool("GATEWAY_SMS_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		SMSProvider:                   strings.ToLower(envStr("GATEWAY_SMS_PROVIDER", "")),
		SMSTwilioAccountSID:           envStr("GATEWAY_SMS_TWILIO_ACCOUNT_SID", ""),
		SMSTwilioAuthToken:            envStr("GATEWAY_SMS_TWILIO_AUTH_TOKEN", ""),
		SMSTwilioFrom:                 envStr("GATEWAY_SMS_TWILIO_FROM", ""),
		SMSAWSRegion:                  envStr("GATEWAY_SMS_AWS_REGION", ""),
		SMSAWSAccessKeyID:             envStr("GATEWAY_SMS_AWS_ACCESS_KEY_ID", ""),
		SMSAWSSecretAccessKey:         envStr("GATEWAY_SMS_AWS_SECRET_ACCESS_KEY", ""),
		SMSAWSSenderID:                envStr("GATEWAY_SMS_AWS_SENDER_ID", ""),
		SMSAzureConnectionString:      envStr("GATEWAY_SMS_AZURE_CONNECTION_STRING", ""),
		SMSAzureFrom:                  envStr("GATEWAY_SMS_AZURE_FROM", ""),

		TemplateMessageProvider:              strings.ToLower(envStr("GATEWAY_TEMPLATEMSG_PROVIDER", "")),
		TemplateMessageWhatsAppAccessToken:   envStr("GATEWAY_TEMPLATEMSG_WHATSAPP_ACCESS_TOKEN", ""),
		TemplateMessageWhatsAppPhoneNumberID: envStr("GATEWAY_TEMPLATEMSG_WHATSAPP_PHONE_NUMBER_ID", ""),
		TemplateMessageWhatsAppAPIVersion:    envStr("GATEWAY_TEMPLATEMSG_WHATSAPP_API_VERSION", DefaultWhatsAppCloudAPIVersion),
		TemplateMessageWhatsAppLanguage:      envStr("GATEWAY_TEMPLATEMSG_WHATSAPP_LANGUAGE", ""),
		TemplateMessageWhatsAppCodeButton:    envBool("GATEWAY_TEMPLATEMSG_WHATSAPP_CODE_BUTTON", true),

		TemplateMessageOwnersMayChooseHostDefault: envBool("GATEWAY_TEMPLATEMSG_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		EmailOwnersMayChooseHostDefault:           envBool("GATEWAY_EMAIL_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		AgeGateOwnersMayChooseHostDefault:         envBool("GATEWAY_AGEGATE_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		GuardianOwnersMayChooseHostDefault:        envBool("GATEWAY_GUARDIAN_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		PasskeyOwnersMayChooseHostDefault:         envBool("GATEWAY_PASSKEY_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		CORSOwnersMayChooseHostDefault:            envBool("GATEWAY_CORS_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),

		PhoneCodeTTLSeconds:      envInt("GATEWAY_PHONE_CODE_TTL_SECONDS", DefaultPhoneCodeTTLSeconds),
		PhoneCodeMaxAttempts:     envInt("GATEWAY_PHONE_CODE_MAX_ATTEMPTS", DefaultCodeMaxAttempts),
		CodeGuessBudget:          envInt("GATEWAY_CODE_GUESS_BUDGET", DefaultCodeGuessBudget),
		PhoneCodeCooldownSeconds: envInt("GATEWAY_PHONE_CODE_COOLDOWN_SECONDS", DefaultPhoneCodeCooldownSeconds),

		SAMLIDPEnabled:  envBool("GATEWAY_SAML_IDP_ENABLED", false),
		SAMLSigningKey:  envStr("GATEWAY_SAML_SIGNING_KEY", ""),
		SAMLSigningCert: envStr("GATEWAY_SAML_SIGNING_CERT", ""),

		TOTPEncryptionKey:  envStr("GATEWAY_TOTP_ENCRYPTION_KEY", ""),
		TOTPIssuer:         envStr("GATEWAY_TOTP_ISSUER", DefaultTOTPIssuer),
		TOTPRecoveryPepper: envStr("GATEWAY_TOTP_RECOVERY_PEPPER", ""),

		LoginChallengeExpirySeconds: envInt("GATEWAY_LOGIN_CHALLENGE_EXPIRY_SECONDS", DefaultLoginChallengeExpirySeconds),

		PasskeyRPID:                             envStr("GATEWAY_PASSKEY_RP_ID", DefaultPasskeyRPID),
		PasskeyRPName:                           envStr("GATEWAY_PASSKEY_RP_NAME", "Identity"),
		PasskeyOrigin:                           envStr("GATEWAY_PASSKEY_ORIGIN", DefaultPasskeyOrigin),
		PasskeyRelyingPartiesJSON:               envStr("GATEWAY_PASSKEY_RELYING_PARTIES", ""),
		ProjectPolicyBoundsJSON:                 envStr("GATEWAY_PROJECT_POLICY_BOUNDS", ""),
		ProjectPolicyOwnersMayChooseHostDefault: envBool("GATEWAY_PROJECT_POLICY_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		PasskeyChallengeExpirySeconds:           envInt("GATEWAY_PASSKEY_CHALLENGE_EXPIRY_SECONDS", DefaultPasskeyChallengeExpirySeconds),
		PasskeySignupEnabled:                    envBool("GATEWAY_PASSKEY_SIGNUP_ENABLED", true),

		QRLoginExpirySeconds: envInt("GATEWAY_QR_LOGIN_EXPIRY_SECONDS", DefaultQRLoginExpirySeconds),

		LoginMaxFailedAttempts: envInt("GATEWAY_LOGIN_MAX_FAILED_ATTEMPTS", DefaultLoginMaxFailedAttempts),
		LoginLockoutSeconds:    envInt("GATEWAY_LOGIN_LOCKOUT_SECONDS", DefaultLoginLockoutSeconds),
		PasswordMinLength:      envInt("GATEWAY_PASSWORD_MIN_LENGTH", DefaultPasswordMinLength),

		DefaultEmailDomain: envStr("GATEWAY_DEFAULT_EMAIL_DOMAIN", ""),
		PublicEmailDomains: envStr("GATEWAY_PUBLIC_EMAIL_DOMAINS", ""),

		AllowedOrigins: envStr("GATEWAY_ALLOWED_ORIGINS", "http://localhost:9002,http://localhost:3000"),

		CookieDomain:   envStr("GATEWAY_COOKIE_DOMAIN", ""),
		CookieSecure:   envBool("GATEWAY_COOKIE_SECURE", false),
		CookieSameSite: envStr("GATEWAY_COOKIE_SAMESITE", "Lax"),

		AuthAllowLocal:           envBool("GATEWAY_AUTH_ALLOW_LOCAL", true),
		AuthRequireVerifiedEmail: envBool("GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL", true),

		SMTPHost:      envStr("GATEWAY_SMTP_HOST", ""),
		SMTPPort:      envInt("GATEWAY_SMTP_PORT", 587),
		SMTPUser:      envStr("GATEWAY_SMTP_USER", ""),
		SMTPPass:      envStr("GATEWAY_SMTP_PASS", ""),
		SMTPFrom:      envStr("GATEWAY_SMTP_FROM", ""),
		SMTPTLS:       envBool("GATEWAY_SMTP_TLS", true),
		SMTPProviders: envStr("GATEWAY_SMTP_PROVIDERS", ""),

		EmailBrandProductName:  envStr("GATEWAY_EMAIL_BRAND_PRODUCT_NAME", ""),
		EmailBrandFrom:         envStr("GATEWAY_EMAIL_BRAND_FROM", ""),
		EmailBrandFromName:     envStr("GATEWAY_EMAIL_BRAND_FROM_NAME", ""),
		EmailBrandLogoURL:      envStr("GATEWAY_EMAIL_BRAND_LOGO_URL", ""),
		EmailBrandPrimaryColor: envStr("GATEWAY_EMAIL_BRAND_PRIMARY_COLOR", ""),
		EmailBrandSupportEmail: envStr("GATEWAY_EMAIL_BRAND_SUPPORT_EMAIL", ""),
		EmailListUnsubscribe:   envStr("GATEWAY_EMAIL_LIST_UNSUBSCRIBE", ""),

		BrandingOwnersMayChooseHostDefault: envBool("GATEWAY_BRANDING_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),
		LinksOwnersMayChooseHostDefault:    envBool("GATEWAY_LINKS_OWNERS_MAY_CHOOSE_HOST_DEFAULT", false),

		AppBaseURL:              envStr("GATEWAY_APP_BASE_URL", DefaultAppBaseURL),
		EmailLinkBaseURL:        envStr("GATEWAY_EMAIL_LINK_BASE_URL", ""),
		TenantInvitationPageURL: envStr("GATEWAY_TENANT_INVITATION_PAGE_URL", ""),
		TenantMembersPageURL:    envStr("GATEWAY_TENANT_MEMBERS_PAGE_URL", ""),
		EmailTokenExpirySeconds: envInt("GATEWAY_EMAIL_TOKEN_EXPIRY_SECONDS", DefaultEmailTokenExpirySeconds),
		// Seven days: team invitations are less time-sensitive than password
		// resets.
		TenantInvitationExpirySeconds: envInt("GATEWAY_TENANT_INVITATION_EXPIRY_SECONDS", DefaultTenantInvitationExpirySeconds),
		EmailSendCooldownSeconds:      envInt("GATEWAY_EMAIL_SEND_COOLDOWN_SECONDS", DefaultEmailSendCooldownSeconds),
		SignupEmailCooldownSeconds:    envInt("GATEWAY_SIGNUP_EMAIL_COOLDOWN_SECONDS", DefaultSignupEmailCooldownSeconds),
		AuditQueueSize:                envInt("GATEWAY_AUDIT_QUEUE_SIZE", 4096),

		TenantInvitationMaxPerTenant:          envInt("GATEWAY_TENANT_INVITATION_MAX_PER_TENANT", DefaultTenantInvitationMaxPerTenant),
		TenantInvitationWindowSeconds:         envInt("GATEWAY_TENANT_INVITATION_WINDOW_SECONDS", DefaultTenantInvitationWindowSeconds),
		TenantInvitationResendCooldownSeconds: envInt("GATEWAY_TENANT_INVITATION_RESEND_COOLDOWN_SECONDS", DefaultTenantInvitationResendCooldownSeconds),
		TenantInvitationMaxPerInviter:         envInt("GATEWAY_TENANT_INVITATION_MAX_PER_INVITER", DefaultTenantInvitationMaxPerInviter),
		TenantInvitationMaxPerRecipient:       envInt("GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT", DefaultTenantInvitationMaxPerRecipient),
		TenantDomainAttemptsMaxPerTenant:      envInt("GATEWAY_TENANT_DOMAIN_ATTEMPTS_MAX_PER_TENANT", DefaultTenantDomainAttemptsMaxPerTenant),
		TenantDomainAttemptsWindowSeconds:     envInt("GATEWAY_TENANT_DOMAIN_ATTEMPTS_WINDOW_SECONDS", DefaultTenantDomainAttemptsWindowSeconds),

		HTTPMaxBodyBytes: int64(envInt("GATEWAY_HTTP_MAX_BODY_BYTES", DefaultHTTPMaxBodyBytes)),

		TrustedProxies: envStr(
			"GATEWAY_TRUSTED_PROXIES",
			"10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32,::1/128",
		),

		RateLimitWindowSeconds:                envInt("GATEWAY_RATE_LIMIT_WINDOW_SECONDS", DefaultRateLimitWindowSeconds),
		RateLimitHostWideFactor:               envInt("GATEWAY_RATE_LIMIT_HOST_WIDE_FACTOR", DefaultRateLimitHostWideFactor),
		RateLimitSignupPerIP:                  envInt("GATEWAY_RATE_LIMIT_SIGNUP_PER_IP", 10),
		RateLimitUsernameTakenPerIP:           envInt("GATEWAY_RATE_LIMIT_USERNAME_TAKEN_PER_IP", 5),
		RateLimitLoginPerIP:                   envInt("GATEWAY_RATE_LIMIT_LOGIN_PER_IP", 30),
		RateLimitResetPerIP:                   envInt("GATEWAY_RATE_LIMIT_RESET_PER_IP", 5),
		RateLimitVerifyPerIP:                  envInt("GATEWAY_RATE_LIMIT_VERIFY_PER_IP", 20),
		RateLimitPasswordlessPerIP:            envInt("GATEWAY_RATE_LIMIT_PASSWORDLESS_PER_IP", 5),
		RateLimitAssurancePerIP:               envInt("GATEWAY_RATE_LIMIT_ASSURANCE_PER_IP", 20),
		RateLimitPhonePerIP:                   envInt("GATEWAY_RATE_LIMIT_PHONE_PER_IP", 5),
		RateLimitInvitationPerIP:              envInt("GATEWAY_RATE_LIMIT_INVITATION_PER_IP", 20),
		RateLimitDomainPerIP:                  envInt("GATEWAY_RATE_LIMIT_DOMAIN_PER_IP", 20),
		RateLimitIDVPerIP:                     envInt("GATEWAY_RATE_LIMIT_IDV_PER_IP", 5),
		RateLimitBootstrapPerIP:               envInt("GATEWAY_RATE_LIMIT_BOOTSTRAP_PER_IP", 5),
		RateLimitDirectoryPerIP:               envInt("GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP", DefaultRateLimitDirectoryPerIP),
		RateLimitNonHumanIdentityPerIP:        envInt("GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IP", DefaultRateLimitNonHumanIdentityPerIP),
		RateLimitNonHumanIdentityPerIdentity:  envInt("GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IDENTITY", DefaultRateLimitNonHumanIdentityPerIdentity),
		RateLimitPhoneMatchPerTenant:          envInt("GATEWAY_RATE_LIMIT_PHONE_MATCH_PER_TENANT", DefaultRateLimitPhoneMatchPerTenant),
		RateLimitManagedAddressCheckPerTenant: envInt("GATEWAY_RATE_LIMIT_MANAGED_ADDRESS_CHECK_PER_TENANT", DefaultRateLimitManagedAddressCheckPerTenant),
		RateLimitSCIMPerIP:                    envInt("GATEWAY_RATE_LIMIT_SCIM_PER_IP", DefaultRateLimitSCIMPerIP),
		RateLimitSAMLMetadataPerIP:            envInt("GATEWAY_RATE_LIMIT_SAML_METADATA_PER_IP", DefaultRateLimitSAMLMetadataPerIP),
		RateLimitQrPollPerIP:                  envInt("GATEWAY_RATE_LIMIT_QR_POLL_PER_IP", DefaultRateLimitQrPollPerIP),
		RateLimitManagedChildAuthPerIP:        envInt("GATEWAY_RATE_LIMIT_MANAGED_CHILD_AUTH_PER_IP", DefaultRateLimitManagedChildAuthPerIP),
		RateLimitAccountClassificationPerIP:   envInt("GATEWAY_RATE_LIMIT_ACCOUNT_CLASSIFICATION_PER_IP", DefaultRateLimitAccountClassificationPerIP),

		PostgresDSN:           envStr("GATEWAY_POSTGRES_DSN", ""),
		PostgresMaxConns:      envInt("GATEWAY_POSTGRES_MAX_CONNS", 25),
		PostgresConnTimeoutMs: envInt("GATEWAY_POSTGRES_CONN_TIMEOUT_MS", DefaultPostgresConnTimeoutMs),
		PostgresAutoMigrate:   envBool("GATEWAY_POSTGRES_AUTO_MIGRATE", false),

		SQLitePath:     envStr("GATEWAY_SQLITE_PATH", ""),
		SQLiteMaxConns: envInt("GATEWAY_SQLITE_MAX_CONNS", 4),

		TraceTrustedNetworks: envStr("GATEWAY_TRACE_TRUSTED_NETWORKS", ""),
		TraceTrustAllCallers: envBool("GATEWAY_TRACE_TRUST_ALL_CALLERS", false),

		SweeperIntervalSeconds: envInt("GATEWAY_SWEEPER_INTERVAL_SECONDS", 300),
		SweeperBatchSize:       envInt("GATEWAY_SWEEPER_BATCH_SIZE", 500),
		SweeperGraceSeconds:    envInt("GATEWAY_SWEEPER_GRACE_SECONDS", 60),

		AccountDeletionGraceDays:                          envInt("GATEWAY_ACCOUNT_DELETION_GRACE_DAYS", DefaultAccountDeletionGraceDays),
		AccountDeletionGraceDaysMin:                       envInt("GATEWAY_ACCOUNT_DELETION_GRACE_DAYS_MIN", MinProjectRetentionValue),
		AccountDeletionGraceDaysMax:                       envInt("GATEWAY_ACCOUNT_DELETION_GRACE_DAYS_MAX", 0),
		ExportMaxAuditEvents:                              envInt("GATEWAY_EXPORT_MAX_AUDIT_EVENTS", DefaultExportMaxAuditEvents),
		ExportMaxAuditEventsMin:                           envInt("GATEWAY_EXPORT_MAX_AUDIT_EVENTS_MIN", MinProjectRetentionValue),
		ExportMaxAuditEventsMax:                           envInt("GATEWAY_EXPORT_MAX_AUDIT_EVENTS_MAX", 0),
		NonHumanIdentitiesEnabled:                         envBool("GATEWAY_NON_HUMAN_IDENTITIES_ENABLED", false),
		NonHumanIdentityDelegationProtocolPerIP:           envInt("GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_PROTOCOL_PER_IP", DefaultNonHumanIdentityDelegationProtocolPerIP),
		NonHumanIdentityDelegationIntrospectionPerIP:      envInt("GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_INTROSPECTION_PER_IP", DefaultNonHumanIdentityDelegationIntrospectionPerIP),
		NonHumanIdentityDelegationEnabled:                 envBool("GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ENABLED", false),
		OIDCProviderEnabled:                               envBool("GATEWAY_OIDC_PROVIDER_ENABLED", false),
		OIDCProviderPerIP:                                 envInt("GATEWAY_OIDC_PROVIDER_PER_IP", DefaultOIDCProviderPerIP),
		OIDCProviderTokenPerIP:                            envInt("GATEWAY_OIDC_PROVIDER_TOKEN_PER_IP", DefaultOIDCProviderTokenPerIP),
		NonHumanIdentityDelegationAccessSeconds:           envInt("GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ACCESS_SECONDS", DefaultNonHumanIdentityDelegationAccessSeconds),
		NonHumanIdentityDelegationConsentSeconds:          envInt("GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_CONSENT_SECONDS", DefaultNonHumanIdentityDelegationConsentSeconds),
		NonHumanIdentityDelegationRefreshIdleSeconds:      envInt("GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_REFRESH_IDLE_SECONDS", DefaultNonHumanIdentityDelegationRefreshIdleSeconds),
		NonHumanIdentityDelegationResourceCredentialsJSON: envStr("GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON", ""),
		SelfServiceTenantsEnabled:                         envBool("GATEWAY_SELF_SERVICE_TENANTS_ENABLED", false),
		SelfServiceTenantsMaxPerUser:                      envInt("GATEWAY_SELF_SERVICE_TENANTS_MAX_PER_USER", DefaultSelfServiceTenantsMaxPerUser),
		SelfServiceTenantsWindowSeconds:                   envInt("GATEWAY_SELF_SERVICE_TENANTS_WINDOW_SECONDS", DefaultSelfServiceTenantsWindowSeconds),
		ConsoleEnabled:                                    envBool("GATEWAY_CONSOLE_ENABLED", false),
		DeveloperProjectID:                                strings.TrimSpace(envStr("GATEWAY_DEVELOPER_PROJECT_ID", "")),
		TenantSelectionEnabled:                            envBool("GATEWAY_TENANT_SELECTION_ENABLED", false),
		ManagedAccountsEnabled:                            envBool("GATEWAY_MANAGED_ACCOUNTS_ENABLED", false),
		ManagedAccessTokenExpirySeconds:                   envInt("GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS", DefaultManagedAccessTokenExpirySeconds),
		ManagedHelpMaxPerTenant:                           envInt("GATEWAY_MANAGED_HELP_MAX_PER_TENANT", DefaultManagedHelpMaxPerTenant),
		ManagedHelpMaxPerSource:                           envInt("GATEWAY_MANAGED_HELP_MAX_PER_SOURCE", DefaultManagedHelpMaxPerSource),
		TenantStatusCacheTTLSeconds:                       envInt("GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS", DefaultTenantStatusCacheTTLSeconds),
		AuditRetentionDays:                                envInt("GATEWAY_AUDIT_RETENTION_DAYS", DefaultAuditRetentionDays),

		WebhooksEnabled:               envBool("GATEWAY_WEBHOOKS_ENABLED", false),
		WebhooksMaxAttempts:           envInt("GATEWAY_WEBHOOKS_MAX_ATTEMPTS", 6),
		WebhooksBackoffBaseSeconds:    envInt("GATEWAY_WEBHOOKS_BACKOFF_BASE_SECONDS", 2),
		WebhooksBackoffMaxSeconds:     envInt("GATEWAY_WEBHOOKS_BACKOFF_MAX_SECONDS", 300),
		WebhooksWorkerIntervalSeconds: envInt("GATEWAY_WEBHOOKS_WORKER_INTERVAL_SECONDS", 1),
		WebhooksBatchSize:             envInt("GATEWAY_WEBHOOKS_BATCH_SIZE", 50),
		WebhookSubscriptions:          envStr("GATEWAY_WEBHOOK_SUBSCRIPTIONS", ""),
		OutboundAllowCIDRs:            envStr("GATEWAY_OUTBOUND_ALLOW_CIDRS", ""),
		OutboundNAT64Prefixes:         envStr("GATEWAY_OUTBOUND_NAT64_PREFIXES", ""),
	}
}

// SMS provider names for GATEWAY_SMS_PROVIDER. Firebase/Google are
// intentionally out of scope — those are client-SDK flows, not server
// REST APIs.
const (
	SMSProviderTwilio = "twilio"
	SMSProviderSNS    = "sns"
	SMSProviderAzure  = "azure"
	// SMSProviderLocalCapture mails each code to the account's own email
	// address instead of texting it, for a local deployment
	// (validatePhoneCodeCapture).
	SMSProviderLocalCapture = "local_capture"
)

// Template-message provider names for GATEWAY_TEMPLATEMSG_PROVIDER.
const (
	TemplateMessageProviderWhatsAppCloud = "whatsapp_cloud"
	// TemplateMessageProviderLocalCapture mails each code to the account's
	// own email address instead of sending it, for a local deployment
	// (validatePhoneCodeCapture).
	TemplateMessageProviderLocalCapture = "local_capture"
)

// DefaultWhatsAppCloudAPIVersion is the Graph API version the WhatsApp
// Cloud sender calls unless GATEWAY_TEMPLATEMSG_WHATSAPP_API_VERSION names
// another. Pinned (AGENTS.md §10); bump it in a deliberate change.
const DefaultWhatsAppCloudAPIVersion = "v26.0"

// HasDefaultSMS reports whether the host has an SMS sender for a project that
// chooses the host default (GATEWAY_SMS_ENABLED). It is the one answer the
// send, the refusal and the upgrade that adopts the host default give, so
// they cannot disagree about whether the host has one.
func (c *Config) HasDefaultSMS() bool { return c.SMSEnabled }

// CapturesSMS reports whether SMS verification codes are mailed to the
// account's own email address instead of texted.
func (c *Config) CapturesSMS() bool {
	return c.SMSEnabled && c.SMSProvider == SMSProviderLocalCapture
}

// DefaultTOTPIssuer is the issuer authenticator apps show when neither the
// project nor the host names one.
const DefaultTOTPIssuer = "Identity"

// HasBrandingHostDefault reports whether the host configured any branding for
// its projects to use: a brand, a List-Unsubscribe value or an authenticator
// issuer other than the neutral default.
func (c *Config) HasBrandingHostDefault() bool {
	return c.EmailBrandProductName != "" || c.EmailBrandFrom != "" || c.EmailBrandFromName != "" ||
		c.EmailBrandLogoURL != "" || c.EmailBrandPrimaryColor != "" || c.EmailBrandSupportEmail != "" ||
		c.EmailListUnsubscribe != "" || c.TOTPIssuer != DefaultTOTPIssuer
}

// DefaultAppBaseURL is the app address when GATEWAY_APP_BASE_URL is not set: a
// local development address, not a deployment's own.
const DefaultAppBaseURL = "http://localhost:9002"

// HasLinksHostDefault reports whether the host configured an address for its
// projects' emailed links: an app base other than the local development
// default, or any of the link or page bases.
func (c *Config) HasLinksHostDefault() bool {
	return (c.AppBaseURL != "" && c.AppBaseURL != DefaultAppBaseURL) || c.EmailLinkBaseURL != "" ||
		c.TenantInvitationPageURL != "" || c.TenantMembersPageURL != ""
}

// CapturesTemplateMessages reports whether template-message verification
// codes are mailed to the account's own email address instead of sent.
func (c *Config) CapturesTemplateMessages() bool {
	return c.TemplateMessageProvider == TemplateMessageProviderLocalCapture
}

// OIDCScopeList returns the configured generic-OIDC scopes split on
// whitespace, dropping blanks. An empty config yields nil, which lets the
// provider fall back to its default scope set ("openid email profile").
func (c *Config) OIDCScopeList() []string {
	fields := strings.Fields(c.OIDCScopes)
	if len(fields) == 0 {
		return nil
	}
	return fields
}

// DefaultProjectAuthDomainList returns the configured default-project auth
// domains, lower-cased and de-duplicated, in order — the first entry is the
// primary. Blank entries are dropped; an empty config yields nil.
func (c *Config) DefaultProjectAuthDomainList() []string {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range strings.Split(c.DefaultProjectAuthDomains, ",") {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

// DefaultProjectAllowedEmailList returns the default project's access
// allowlist emails (comma-separated), trimmed with blanks dropped. Used only
// when DefaultProjectAccessMode is "allowlist". Canonicalization happens in the
// service layer (service.NewProjectAccessConfig), keeping this a pure split.
func (c *Config) DefaultProjectAllowedEmailList() []string {
	return splitNonEmptyCSV(c.DefaultProjectAllowedEmails)
}

// DefaultProjectAllowedDomainList returns the default project's access
// allowlist domains (comma-separated), trimmed with blanks dropped. Used only
// when DefaultProjectAccessMode is "allowlist".
func (c *Config) DefaultProjectAllowedDomainList() []string {
	return splitNonEmptyCSV(c.DefaultProjectAllowedDomains)
}

// DefaultProjectBlockedEmailDomainList returns the default project's blocked
// email domains (comma-separated), trimmed with blanks dropped.
// Canonicalization happens in the service layer, keeping this a pure split.
func (c *Config) DefaultProjectBlockedEmailDomainList() []string {
	return splitNonEmptyCSV(c.DefaultProjectBlockedEmailDomains)
}

// DefaultProjectExemptEmailList returns the addresses exempt from the default
// project's deny layer (comma-separated), trimmed with blanks dropped.
func (c *Config) DefaultProjectExemptEmailList() []string {
	return splitNonEmptyCSV(c.DefaultProjectExemptEmails)
}

// splitNonEmptyCSV drops blank entries and yields nil (not an empty slice) for
// empty input, so an unset allowlist env var reads as "no entries".
func splitNonEmptyCSV(csv string) []string {
	var out []string
	for _, raw := range strings.Split(csv, ",") {
		if v := strings.TrimSpace(raw); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// nativeOAuthDefaultEnabled reports the default for GATEWAY_NATIVE_OAUTH_ENABLED:
// on when at least one provider's DEFAULT-PROJECT native audiences are
// configured via env, off otherwise. Keeping the default audience-gated means a
// deployment that never configures env native audiences is unaffected; a
// deployment that configures native audiences only per-project (config_json)
// opts in explicitly with GATEWAY_NATIVE_OAUTH_ENABLED=true.
func nativeOAuthDefaultEnabled(audienceConfigs ...string) bool {
	for _, s := range audienceConfigs {
		if strings.TrimSpace(s) != "" {
			return true
		}
	}
	return false
}

// NativeOAuthGoogleAudienceList returns the default-project Google native
// audiences, trimmed, blanks dropped, in order. An empty config yields nil.
func (c *Config) NativeOAuthGoogleAudienceList() []string {
	return splitTrimCSV(c.NativeOAuthGoogleAudiences)
}

// NativeOAuthAppleAudienceList returns the default-project Apple native
// audiences, trimmed, blanks dropped, in order. An empty config yields nil.
func (c *Config) NativeOAuthAppleAudienceList() []string {
	return splitTrimCSV(c.NativeOAuthAppleAudiences)
}

// NativeOAuthMicrosoftAudienceList returns the default-project Microsoft native
// audiences, trimmed, blanks dropped, in order. An empty config yields nil.
func (c *Config) NativeOAuthMicrosoftAudienceList() []string {
	return splitTrimCSV(c.NativeOAuthMicrosoftAudiences)
}

// MicrosoftAllowedTenantList returns the default-project Microsoft tenant
// allow-list, trimmed, blanks dropped, in order. An empty config yields nil,
// which imposes no allow-list (the single-tenant GATEWAY_MICROSOFT_TENANT_ID
// pin, when set, still applies).
func (c *Config) MicrosoftAllowedTenantList() []string {
	return splitTrimCSV(c.MicrosoftAllowedTenants)
}

// microsoftTenantGUID matches an Azure AD directory (tenant) id — a canonical
// UUID. Azure ALWAYS stamps the token's `tid` as this GUID form, so it is the
// only value a tenant allow-list entry can ever match against.
var microsoftTenantGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ValidMicrosoftTenant reports whether entry is a usable Azure AD tenant
// allow-list member: a directory (tenant) GUID, with no surrounding or embedded
// whitespace. It is the single source of the "what a tenant entry may look
// like" rule, shared by the env allow-list validation and the per-project
// config_json validation (internal/service). A verified-domain string is
// deliberately NOT valid — the token's `tid` is always a GUID, so a domain-form
// entry could never match and would silently reject every login; it is rejected
// at config time instead. A meta segment ("common"/"organizations"/"consumers")
// is likewise invalid — those denote multi-tenant and never appear as a `tid`.
func ValidMicrosoftTenant(entry string) bool {
	return microsoftTenantGUID.MatchString(entry)
}

// microsoftMetaTenants are the Azure AD "meta" tenant segments that denote a
// MULTI-tenant configuration (no single-directory pin). They are legal
// tenant_id pin values (interpreted as "no pin") but never legal allow-list
// entries. This mirrors the same set in pkg/oauth — Microsoft's fixed
// vocabulary, small and stable enough to state in both places rather than
// couple the packages.
var microsoftMetaTenants = map[string]bool{"common": true, "organizations": true, "consumers": true}

// ValidMicrosoftTenantPin reports whether entry is a valid single-tenant pin
// value for GATEWAY_MICROSOFT_TENANT_ID / oauth.microsoft.tenant_id: empty (no
// pin), a meta segment (common/organizations/consumers — multi-tenant, treated
// as no pin), or a directory (tenant) GUID. A verified-domain string (or any
// other non-GUID, non-meta value) is INVALID: the runtime guard requires
// tid == tenant_id and the token's `tid` is always a GUID, so a domain-form pin
// would reject every Microsoft login. Rejecting it at config time turns that
// silent 100% outage into a clear boot/write error.
func ValidMicrosoftTenantPin(entry string) bool {
	if entry == "" || microsoftMetaTenants[strings.ToLower(entry)] {
		return true
	}
	return microsoftTenantGUID.MatchString(entry)
}

// NativeOAuthAudienceList returns the default-project native audiences for a
// provider key ("google"/"apple"/"microsoft"), or nil for an unknown provider.
// These are the env seed the DEFAULT PROJECT falls back to; non-default projects
// carry their own audiences in config_json.
func (c *Config) NativeOAuthAudienceList(provider string) []string {
	switch provider {
	case "google":
		return c.NativeOAuthGoogleAudienceList()
	case "apple":
		return c.NativeOAuthAppleAudienceList()
	case "microsoft":
		return c.NativeOAuthMicrosoftAudienceList()
	}
	return nil
}

// IsDefaultProject reports whether id refers to the default project — the
// project that falls back to env-configured (default-project) settings (OAuth
// providers, native audiences). It delegates to the package-level
// IsDefaultProject rule using this Config's DefaultProjectID.
func (c *Config) IsDefaultProject(id string) bool {
	return IsDefaultProject(c.DefaultProjectID, id)
}

// IsDefaultProject reports whether id refers to the default project identified
// by defaultProjectID. An empty defaultProjectID (a Config built without a
// control plane) or an empty id means "default", so env settings apply to every
// request as they did before per-project config. It is the SINGLE SOURCE of the
// default/non-default rule, shared by the OAuth exchanger resolver (which holds
// only the id string) and native-audience resolution (via the Config method).
func IsDefaultProject(defaultProjectID, id string) bool {
	return defaultProjectID == "" || id == "" || id == defaultProjectID
}

// NativeOAuthProductProjectMap parses the product=projectID pairs into a map
// keyed by the lower-cased product selector. Malformed or blank entries are
// dropped; an empty config yields an empty (non-nil) map.
func (c *Config) NativeOAuthProductProjectMap() map[string]string {
	out := make(map[string]string)
	for _, raw := range strings.Split(c.NativeOAuthProductProjects, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		k, v, ok := strings.Cut(raw, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			continue
		}
		out[k] = v
	}
	return out
}

// splitTrimCSV splits a comma-separated string, trimming whitespace and
// dropping blank entries. An empty input yields nil.
func splitTrimCSV(s string) []string {
	var out []string
	for _, raw := range strings.Split(s, ",") {
		if v := strings.TrimSpace(raw); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// DefaultPrimaryAuthDomain returns the default project's primary serving
// hostname — the first entry of DefaultProjectAuthDomainList — or "" when
// none is configured.
func (c *Config) DefaultPrimaryAuthDomain() string {
	if hosts := c.DefaultProjectAuthDomainList(); len(hosts) > 0 {
		return hosts[0]
	}
	return ""
}

// PasskeyRelyingPartyChosen reports whether the operator chose a relying party
// for the host, rather than leaving the development one: the one a project
// takes with passkey.source host_default.
func (c *Config) PasskeyRelyingPartyChosen() bool {
	return c.PasskeyRelyingPartiesConfigured() ||
		c.PasskeyRPID != DefaultPasskeyRPID || c.PasskeyOrigin != DefaultPasskeyOrigin
}

// AgeBandsChosen reports whether the operator set age thresholds other than the
// compiled-in pair, with the gate on: the pair a project takes with
// jurisdictions.source host_default. When it holds the compiled-in values a
// project gets the same classification either way.
func (c *Config) AgeBandsChosen() bool {
	return c.AgeGateEnabled &&
		(c.AgeGateChildMaxAge != DefaultAgeGateChildMaxAge || c.AgeGateAdultAge != DefaultAgeGateAdultAge)
}

// secondsOrDefault is a configured number of seconds as a getter answers it:
// def when the value is unset (0 or below), never a zero that would expire at
// once or never.
func secondsOrDefault(v, def int) time.Duration {
	if v <= 0 {
		v = def
	}
	return time.Duration(v) * time.Second
}

// JWTExpiry is the lifetime of an access token: the configured value, or the
// default when unset.
func (c *Config) JWTExpiry() time.Duration {
	return secondsOrDefault(c.JWTExpirySeconds, DefaultJWTExpirySeconds)
}

// RateLimitWindow is the window every rate limit counts over: the configured
// value, or the default when unset, never a window that renews on every call.
func (c *Config) RateLimitWindow() time.Duration {
	return secondsOrDefault(c.RateLimitWindowSeconds, DefaultRateLimitWindowSeconds)
}

// HostWideRateLimit is the per-address quota, per window, across every
// project together that a limit whose per-project quota is perProject is
// held to: RateLimitHostWideFactor times it (the default when unset), or 0
// where the limit is off.
func (c *Config) HostWideRateLimit(perProject int) int {
	if perProject <= 0 {
		return 0
	}
	factor := c.RateLimitHostWideFactor
	if factor <= 0 {
		factor = DefaultRateLimitHostWideFactor
	}
	return perProject * factor
}

// LoginChallengeExpiry is how long a user has to complete the second factor
// after a password: the configured value, or the default when unset.
func (c *Config) LoginChallengeExpiry() time.Duration {
	return secondsOrDefault(c.LoginChallengeExpirySeconds, DefaultLoginChallengeExpirySeconds)
}

// PasskeyChallengeExpiry is the lifetime of a passkey registration or login
// challenge: the configured value, or the default when unset.
func (c *Config) PasskeyChallengeExpiry() time.Duration {
	return secondsOrDefault(c.PasskeyChallengeExpirySeconds, DefaultPasskeyChallengeExpirySeconds)
}

// QRLoginExpiry is the lifetime of a QR login session: the configured value,
// or the default when unset.
func (c *Config) QRLoginExpiry() time.Duration {
	return secondsOrDefault(c.QRLoginExpirySeconds, DefaultQRLoginExpirySeconds)
}

// LoginLockout is how long an account stays locked once it reaches
// MaxFailedLogins: the configured value, or the default when unset, never a
// lockout that ends the moment it starts.
func (c *Config) LoginLockout() time.Duration {
	return secondsOrDefault(c.LoginLockoutSeconds, DefaultLoginLockoutSeconds)
}

// MaxFailedLogins is the consecutive failed sign-ins that lock an account: the
// configured value, or the default when unset, never one that locks it on the
// first failure.
func (c *Config) MaxFailedLogins() int {
	if c.LoginMaxFailedAttempts <= 0 {
		return DefaultLoginMaxFailedAttempts
	}
	return c.LoginMaxFailedAttempts
}

// MaxBodyBytes is the largest request body the server reads: the configured
// value, or the default when unset, never one that refuses every body.
func (c *Config) MaxBodyBytes() int64 {
	if c.HTTPMaxBodyBytes <= 0 {
		return DefaultHTTPMaxBodyBytes
	}
	return c.HTTPMaxBodyBytes
}

// ManagedAccessTokenExpiry is the lifetime of an access token issued to an
// account a tenant manages: the configured value, or the default when unset,
// never longer than MaxManagedAccessTokenExpirySeconds, whether or not
// managed accounts are on, and never longer than JWTExpiry. Validate refuses
// a longer value only where managed accounts are on; with them off, the
// accounts that already exist still get at most a minute.
func (c *Config) ManagedAccessTokenExpiry() time.Duration {
	seconds := c.ManagedAccessTokenExpirySeconds
	if seconds <= 0 {
		seconds = DefaultManagedAccessTokenExpirySeconds
	}
	seconds = min(seconds, MaxManagedAccessTokenExpirySeconds)
	return min(time.Duration(seconds)*time.Second, c.JWTExpiry())
}

// AssuranceWebTokenTTL returns the WEB arm's token lifetime, falling back
// to the global TTL when unset.
func (c *Config) AssuranceWebTokenTTL() time.Duration {
	if c.AssuranceWebTokenTTLSeconds > 0 {
		return time.Duration(c.AssuranceWebTokenTTLSeconds) * time.Second
	}
	return c.AssuranceTokenTTL()
}

// AssuranceTokenTTL returns the assurance-token lifetime as a Duration.
func (c *Config) AssuranceTokenTTL() time.Duration {
	return time.Duration(c.AssuranceTokenTTLSeconds) * time.Second
}

// AssuranceAndroidCertDigestList splits the comma-separated digest list,
// dropping empties.
func (c *Config) AssuranceAndroidCertDigestList() []string {
	parts := strings.Split(c.AssuranceAndroidCertDigests, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// RefreshExpiry is the lifetime of a refresh token, and so of a session that
// no tenant policy bounds: the configured value, or the default when unset.
func (c *Config) RefreshExpiry() time.Duration {
	return secondsOrDefault(c.RefreshExpirySeconds, DefaultRefreshExpirySeconds)
}

// PasswordResetExpiry is the lifetime of a password-reset link: the configured
// value, or the default when unset.
func (c *Config) PasswordResetExpiry() time.Duration {
	return secondsOrDefault(c.PasswordResetExpirySeconds, DefaultPasswordResetExpirySeconds)
}

// envStr reads a string environment variable, returning def if unset or empty.
func envStr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envStrRaw returns the env value when the key is SET — even to the empty
// string — and def only when the key is unset. Use it (instead of envStr) where
// an explicit empty value is a meaningful "disable", not "fall back to default".
func envStrRaw(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

// envInt reads an integer environment variable. Returns def if the
// variable is unset, empty, or not a valid integer.
func envInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// envFloat reads a float64 environment variable. Returns def if the
// variable is unset, empty, or not a valid float.
func envFloat(key string, def float64) float64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return def
	}
	return f
}

// revocationModeFromEnv reads RevocationMode from the named env var.
// Unrecognised values fall back to def — Load() does not panic so a
// misconfigured env at startup is surfaced by Validate() rather than
// crashing this helper.
func revocationModeFromEnv(key string, def RevocationMode) RevocationMode {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	switch RevocationMode(strings.ToLower(v)) {
	case RevocationModeTTL:
		return RevocationModeTTL
	case RevocationModeSession:
		return RevocationModeSession
	}
	return def
}

// Validate enforces invariants that are too complex to express as
// per-field defaults: most importantly the `mode=ttl` access-token
// TTL ceiling. The binary calls this at startup; tests pin their
// configs through the same path so misuse surfaces immediately
// rather than as a silent revocation-window gap.
//
// Why a method rather than running inside Load(): tests build
// *Config values directly (without going through Load) and a
// silent failure mode there would re-introduce the bug this
// function prevents. Callers that synthesise a Config must invoke
// Validate before handing it to app.New.
// The breaking releases that removed an environment variable.
const (
	releaseV4  = "v4.0.0"
	releaseV5  = "v5.0.0"
	releaseV6  = "v6.0.0"
	releaseV62 = "v6.2.0"
	releaseV7  = "v7.0.0"
)

// envNonHumanIdentitiesEnabled is the switch of the accounts that are not a
// human's and of everything they do, their sign-in included.
const envNonHumanIdentitiesEnabled = "GATEWAY_NON_HUMAN_IDENTITIES_ENABLED"

// samlIdentityReplacement is what replaced the server-wide SAML entityID and
// endpoints: each project's own, derived from its origin.
const samlIdentityReplacement = "the project setting saml_idp.enabled, which derives each project's entityID and endpoints from its own origin"

// removedEnvVar is an environment variable a breaking release removed: the
// variable an operator must set instead, and the release that removed it.
type removedEnvVar struct {
	replacement string
	release     string
}

// removedEnvVars maps an environment variable removed in a breaking release
// to the replacement an operator must set instead. Load ignores unknown
// variables by design, so a rename would otherwise take effect SILENTLY — for
// the v4.0.0 assurance rename that means an operator who pulls the new image
// keeps their old GATEWAY_CAPTCHA_* values, gets AssuranceEnabled=false, and
// loses anti-automation on six auth endpoints with no signal at all. The two
// switches of the key-provisioning feature that v5.0.0 renamed and v6.0.0
// removed name the switch that now covers a key of an identity's own, and so
// do the two settings of machine registration, which v6.0.0 removed for an
// identity that signs in by itself. v6.0.0 also renamed the switch of the
// accounts that are not a human's and of their delegated access: the eight
// variables of the two carry their v5 names here, each pointing to the
// variable that replaces it, and the per-owner cap, which became a project
// setting, to that setting. Validate fails boot instead.
var removedEnvVars = map[string]removedEnvVar{
	"GATEWAY_CAPTCHA_ENABLED":                       {"GATEWAY_ASSURANCE_ENABLED", releaseV4},
	"GATEWAY_CAPTCHA_PROVIDER":                      {"GATEWAY_ASSURANCE_WEB_PROVIDER", releaseV4},
	"GATEWAY_CAPTCHA_TURNSTILE_SECRET":              {"GATEWAY_ASSURANCE_TURNSTILE_SECRET", releaseV4},
	"GATEWAY_CAPTCHA_TURNSTILE_SITE_KEY":            {"GATEWAY_ASSURANCE_TURNSTILE_SITE_KEY", releaseV4},
	"GATEWAY_CAPTCHA_RECAPTCHA_SECRET":              {"GATEWAY_ASSURANCE_RECAPTCHA_SECRET", releaseV4},
	"GATEWAY_CAPTCHA_RECAPTCHA_SCORE_THRESHOLD":     {"GATEWAY_ASSURANCE_RECAPTCHA_SCORE_THRESHOLD", releaseV4},
	"GATEWAY_CAPTCHA_ENFORCE_PASSWORD_SIGNUP":       {"GATEWAY_ASSURANCE_ENFORCE_PASSWORD_SIGNUP", releaseV4},
	"GATEWAY_CAPTCHA_ENFORCE_PASSWORD_LOGIN":        {"GATEWAY_ASSURANCE_ENFORCE_PASSWORD_LOGIN", releaseV4},
	"GATEWAY_CAPTCHA_ENFORCE_PASSWORD_RESET":        {"GATEWAY_ASSURANCE_ENFORCE_PASSWORD_RESET", releaseV4},
	"GATEWAY_CAPTCHA_ENFORCE_EMAIL_LOGIN_CODE":      {"GATEWAY_ASSURANCE_ENFORCE_EMAIL_LOGIN_CODE", releaseV4},
	"GATEWAY_CAPTCHA_ENFORCE_MAGIC_LINK":            {"GATEWAY_ASSURANCE_ENFORCE_MAGIC_LINK", releaseV4},
	"GATEWAY_CAPTCHA_ENFORCE_PASSKEY_SIGNUP":        {"GATEWAY_ASSURANCE_ENFORCE_PASSKEY_SIGNUP", releaseV4},
	"GATEWAY_TEAMMATE_KEYS_ENABLED":                 {envNonHumanIdentitiesEnabled, releaseV5},
	"GATEWAY_NON_HUMAN_IDENTITY_KEYS_ENABLED":       {envNonHumanIdentitiesEnabled, releaseV6},
	"GATEWAY_AGENTS_ENABLED":                        {envNonHumanIdentitiesEnabled, releaseV6},
	"GATEWAY_AGENTS_MAX_PER_OWNER":                  {"the project setting non_human_identities.max_per_owner", releaseV6},
	"GATEWAY_AGENT_OAUTH_ENABLED":                   {"GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ENABLED", releaseV6},
	"GATEWAY_AGENT_OAUTH_ACCESS_SECONDS":            {"GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ACCESS_SECONDS", releaseV6},
	"GATEWAY_AGENT_OAUTH_CONSENT_SECONDS":           {"GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_CONSENT_SECONDS", releaseV6},
	"GATEWAY_AGENT_OAUTH_REFRESH_IDLE_SECONDS":      {"GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_REFRESH_IDLE_SECONDS", releaseV6},
	"GATEWAY_AGENT_OAUTH_RESOURCE_CREDENTIALS_JSON": {"GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON", releaseV6},
	"GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP":           {"GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_PROTOCOL_PER_IP", releaseV6},
	"GATEWAY_AGENT_OAUTH_INTROSPECTION_PER_IP":      {"GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_INTROSPECTION_PER_IP", releaseV6},
	"GATEWAY_AGENT_MACHINE_ENABLED":                 {envNonHumanIdentitiesEnabled, releaseV6},
	"GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP":        {envNonHumanIdentitiesEnabled, releaseV6},
	"GATEWAY_SAML_ENTITY_ID":                        {samlIdentityReplacement, releaseV62},
	"GATEWAY_SAML_SSO_URL":                          {samlIdentityReplacement, releaseV62},
	"GATEWAY_SAML_SLO_URL":                          {samlIdentityReplacement, releaseV62},
	"GATEWAY_OTEL_ENABLED":                          {"OTEL_EXPORTER_OTLP_ENDPOINT", releaseV7},
	"GATEWAY_OTEL_EXPORTER_ENDPOINT":                {"OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", releaseV7},
	"GATEWAY_OTEL_EXPORTER_PROTOCOL":                {"OTEL_EXPORTER_OTLP_PROTOCOL or OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", releaseV7},
	"GATEWAY_OTEL_SAMPLE_RATIO":                     {"OTEL_TRACES_SAMPLER and OTEL_TRACES_SAMPLER_ARG", releaseV7},
	"GATEWAY_OTEL_DEPLOYMENT_ENV":                   {"OTEL_RESOURCE_ATTRIBUTES", releaseV7},
	"GATEWAY_OTEL_SERVICE_VERSION":                  {"OTEL_RESOURCE_ATTRIBUTES", releaseV7},
	"GATEWAY_OTEL_LOGS_ENABLED":                     {"OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", releaseV7},
	"GATEWAY_OTEL_LOGS_ENDPOINT":                    {"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", releaseV7},
}

// removedEnvVarErr is stamped by Load when a removed variable is still
// present in the environment, and returned by Validate.
//
// The check lives in Load, not Validate, because reading the process
// environment is Load's contract and NOT Validate's: an embedding host
// that builds a config.Config in code must be judged on the values it
// passed, never on an ambient variable it never set. Carrying the result
// on the struct keeps the fail-closed boot behaviour while leaving
// Validate a pure function of its receiver (and t.Setenv-using tests
// hermetic).

// detectRemovedEnvVars reports removed variables that are still set,
// naming each one's replacement and the release that removed it. Sorted so
// the message is deterministic.
func detectRemovedEnvVars() error {
	var found []string
	for old, removed := range removedEnvVars {
		if _, ok := os.LookupEnv(old); ok {
			found = append(found, fmt.Sprintf("%s (removed in %s; use %s)", old, removed.release, removed.replacement))
		}
	}
	if len(found) == 0 {
		return nil
	}
	sort.Strings(found)
	return fmt.Errorf(
		"config: %d removed environment variable(s) are still set: %s; see docs/UPGRADE.md",
		len(found), strings.Join(found, ", "),
	)
}

func (c *Config) Validate() error {
	if _, err := c.ParsedLogLevel(); err != nil {
		return err
	}
	if err := c.ValidateNonHumanIdentityDelegation(); err != nil {
		return err
	}
	if err := c.ValidateOIDCProvider(); err != nil {
		return err
	}
	if err := c.ValidatePasskeyRPID(); err != nil {
		return err
	}
	if err := c.ValidatePasskeyRelyingParties(); err != nil {
		return err
	}
	if c.removedEnvVarErr != nil {
		return c.removedEnvVarErr
	}

	if err := c.validateRevocation(); err != nil {
		return err
	}
	if err := c.validateStaff(); err != nil {
		return err
	}
	if err := c.validateLifetimes(); err != nil {
		return err
	}
	if err := c.ValidateProjectPolicyBounds(); err != nil {
		return err
	}

	if err := c.validateRateLimits(); err != nil {
		return err
	}
	if err := c.validateNonHumanIdentities(); err != nil {
		return err
	}
	if err := c.validateTenantGovernance(); err != nil {
		return err
	}
	if err := c.validateAccountMerge(); err != nil {
		return err
	}

	if err := c.validatePhoneDelivery(); err != nil {
		return err
	}

	if err := c.validateProjectBounds(); err != nil {
		return err
	}
	if err := c.validateAnonymous(); err != nil {
		return err
	}
	if err := c.validateAssurance(); err != nil {
		return err
	}

	if err := c.validateWebhooks(); err != nil {
		return err
	}

	if _, err := c.OutboundPolicy(); err != nil {
		return err
	}

	if err := c.validateAgeGate(); err != nil {
		return err
	}

	if err := c.validateSignInProviders(); err != nil {
		return err
	}

	if err := c.validateProjectSecrets(); err != nil {
		return err
	}

	if err := c.validateBrandingHostDefaults(); err != nil {
		return err
	}

	return c.validateEmailedLinks()
}

// validateRevocation checks how sessions are revoked: the mode, the access
// token lifetime that mode allows, and the session cache.
func (c *Config) validateRevocation() error {
	switch c.RevocationMode {
	case "":
		// Empty means "use default" in Load(); a directly-constructed
		// Config (e.g. in tests) gets the same treatment so downstream
		// switch statements behave consistently.
		c.RevocationMode = RevocationModeTTL
	case RevocationModeTTL, RevocationModeSession:
	default:
		return fmt.Errorf("config: invalid GATEWAY_REVOCATION_MODE %q (must be one of: ttl, session)", c.RevocationMode)
	}

	if c.RevocationMode == RevocationModeTTL && c.JWTExpirySeconds > RevocationModeTTLAccessTokenCap {
		return fmt.Errorf(
			"config: GATEWAY_JWT_EXPIRY_SECONDS=%d exceeds the %ds cap for GATEWAY_REVOCATION_MODE=ttl; "+
				"set GATEWAY_REVOCATION_MODE=session to keep the longer access-token lifetime",
			c.JWTExpirySeconds, RevocationModeTTLAccessTokenCap,
		)
	}

	if c.SessionCacheTTLSeconds < 0 {
		return fmt.Errorf("config: GATEWAY_SESSION_CACHE_TTL_SECONDS=%d must be >= 0", c.SessionCacheTTLSeconds)
	}
	return nil
}

// validateAccountMerge bounds how recent a sign-in an account merge needs.
func (c *Config) validateAccountMerge() error {
	if c.AccountMergeReauthMaxAgeSeconds < 0 || c.AccountMergeReauthMaxAgeSeconds > MaxAccountMergeReauthMaxAgeSeconds {
		return fmt.Errorf(
			"config: GATEWAY_ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS=%d must be between 0 and %d (0 selects the default, %d; "+
				"a longer window would let an old session count as a recent sign-in, and the check cannot be turned off)",
			c.AccountMergeReauthMaxAgeSeconds, MaxAccountMergeReauthMaxAgeSeconds, DefaultAccountMergeReauthMaxAgeSeconds,
		)
	}
	return nil
}

// validateSignInProviders checks the federated sign-in the server offers and
// serves: SAML, OpenID Connect, native mobile OAuth and Microsoft tenants.
func (c *Config) validateSignInProviders() error {
	if err := c.validateSAML(); err != nil {
		return err
	}
	if err := c.validateOIDC(); err != nil {
		return err
	}
	if err := c.validateNativeOAuth(); err != nil {
		return err
	}
	return c.validateMicrosoftTenants()
}

// validateEmailedLinks checks the host's addresses emailed links are built on.
func (c *Config) validateEmailedLinks() error {
	if err := c.validateEmailLinkBaseURL(); err != nil {
		return err
	}
	if err := c.validateTenantInvitationPageURL(); err != nil {
		return err
	}
	return validateEmailedLinkVar("GATEWAY_TENANT_MEMBERS_PAGE_URL", c.TenantMembersPageURL)
}

// validateLifetimes refuses a negative window, lifetime, lockout or cooldown.
// Zero is a choice for each: the default where the getter answers it (see
// JWTExpiry), or off where the field says so (the cooldowns).
func (c *Config) validateLifetimes() error {
	for _, setting := range []struct {
		env   string
		value int64
		note  string
	}{
		{EnvRateLimitWindowSeconds, int64(c.RateLimitWindowSeconds), defaultNote(DefaultRateLimitWindowSeconds)},
		{EnvRateLimitHostWideFactor, int64(c.RateLimitHostWideFactor), defaultNote(DefaultRateLimitHostWideFactor)},
		{EnvJwtExpirySeconds, int64(c.JWTExpirySeconds), defaultNote(DefaultJWTExpirySeconds)},
		{EnvRefreshExpirySeconds, int64(c.RefreshExpirySeconds), defaultNote(DefaultRefreshExpirySeconds)},
		{EnvPasswordResetExpirySeconds, int64(c.PasswordResetExpirySeconds), defaultNote(DefaultPasswordResetExpirySeconds)},
		{EnvLoginChallengeExpirySeconds, int64(c.LoginChallengeExpirySeconds), defaultNote(DefaultLoginChallengeExpirySeconds)},
		{EnvPasskeyChallengeExpirySeconds, int64(c.PasskeyChallengeExpirySeconds), defaultNote(DefaultPasskeyChallengeExpirySeconds)},
		{EnvQrLoginExpirySeconds, int64(c.QRLoginExpirySeconds), defaultNote(DefaultQRLoginExpirySeconds)},
		{EnvLoginMaxFailedAttempts, int64(c.LoginMaxFailedAttempts), defaultNote(DefaultLoginMaxFailedAttempts)},
		{EnvLoginLockoutSeconds, int64(c.LoginLockoutSeconds), defaultNote(DefaultLoginLockoutSeconds)},
		{EnvPasswordMinLength, int64(c.PasswordMinLength), defaultNote(DefaultPasswordMinLength)},
		{EnvCodeGuessBudget, int64(c.CodeGuessBudget), defaultNote(DefaultCodeGuessBudget)},
		{EnvHttpMaxBodyBytes, c.HTTPMaxBodyBytes, defaultNote(DefaultHTTPMaxBodyBytes)},
		{EnvEmailSendCooldownSeconds, int64(c.EmailSendCooldownSeconds), "0 turns it off"},
		{EnvSignupEmailCooldownSeconds, int64(c.SignupEmailCooldownSeconds), "0 turns it off"},
		{EnvPhoneCodeCooldownSeconds, int64(c.PhoneCodeCooldownSeconds), "0 turns it off"},
	} {
		if setting.value < 0 {
			return fmt.Errorf("config: %s must not be negative (%s)", setting.env, setting.note)
		}
	}
	return nil
}

func defaultNote(def int) string {
	return fmt.Sprintf("0 selects the default, %d", def)
}

// validateBrandingHostDefaults fails boot on a host branding default a
// project that chose it would put into a header or an authenticator label as
// it is: GATEWAY_EMAIL_LIST_UNSUBSCRIBE and GATEWAY_TOTP_ISSUER, held to the
// rules a project's own values are.
func (c *Config) validateBrandingHostDefaults() error {
	if err := email.ValidateListUnsubscribe(c.EmailListUnsubscribe); err != nil {
		return fmt.Errorf("GATEWAY_EMAIL_LIST_UNSUBSCRIBE: %w", err)
	}
	if err := ValidateTOTPIssuer(c.TOTPIssuer); err != nil {
		return fmt.Errorf("GATEWAY_TOTP_ISSUER: %w", err)
	}
	return nil
}

// validateEmailLinkBaseURL fails boot on a GATEWAY_EMAIL_LINK_BASE_URL that
// would put a broken or downgradeable link into every reset and verification
// email (ValidateEmailedLinkURL). Empty is valid and keeps the links on the
// app base.
func (c *Config) validateEmailLinkBaseURL() error {
	return validateEmailedLinkVar("GATEWAY_EMAIL_LINK_BASE_URL", c.EmailLinkBaseURL)
}

// validateTenantInvitationPageURL fails boot on a
// GATEWAY_TENANT_INVITATION_PAGE_URL that would put a broken or downgradeable
// link into every tenant-invitation email (ValidateEmailedLinkURL). Empty is
// valid and keeps the link on the app base.
func (c *Config) validateTenantInvitationPageURL() error {
	return validateEmailedLinkVar("GATEWAY_TENANT_INVITATION_PAGE_URL", c.TenantInvitationPageURL)
}

// validateEmailedLinkVar is ValidateEmailedLinkURL for the variable name.
func validateEmailedLinkVar(name, raw string) error {
	if err := ValidateEmailedLinkURL(raw); err != nil {
		return fmt.Errorf("config: %s: %w", name, err)
	}
	return nil
}

// projectSecretsKeyBytes is the required decoded length of
// GATEWAY_PROJECT_SECRETS_KEY (AES-256).
const projectSecretsKeyBytes = 32

// validateProjectSecrets enforces the per-project secrets-encryption invariant:
// GATEWAY_PROJECT_SECRETS_KEY is REQUIRED when the postgres control plane is
// enabled, because a non-default project can only store OAuth provider secrets
// encrypted with it. When set (on any driver) it must be base64 that decodes to
// exactly 32 bytes, failing fast rather than at first decrypt.
func (c *Config) validateProjectSecrets() error {
	if c.ProjectSecretsKey == "" {
		if c.RepoDriver == "postgres" {
			return errors.New("config: GATEWAY_PROJECT_SECRETS_KEY is required when GATEWAY_REPO_DRIVER=postgres " +
				"(it encrypts per-project OAuth provider secrets at rest); set a base64-encoded 32-byte key")
		}
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(c.ProjectSecretsKey)
	if err != nil {
		return fmt.Errorf("config: GATEWAY_PROJECT_SECRETS_KEY is not valid base64: %w", err)
	}
	if len(key) != projectSecretsKeyBytes {
		return fmt.Errorf("config: GATEWAY_PROJECT_SECRETS_KEY must decode to %d bytes, got %d",
			projectSecretsKeyBytes, len(key))
	}
	return nil
}

// validateNativeOAuth enforces the native mobile sign-in invariant: when
// enabled, either at least one provider's DEFAULT-PROJECT audiences are set via
// env, OR the deployment opted in explicitly (non-default projects carry their
// audiences in config_json, which config cannot see, so an explicit
// GATEWAY_NATIVE_OAUTH_ENABLED=true with no env audiences is valid). It also
// rejects a malformed product=projectID map.
func (c *Config) validateNativeOAuth() error {
	if c.NativeOAuthProductProjects != "" && c.RepoDriver != "" && c.RepoDriver != "postgres" {
		return fmt.Errorf("config: %s needs %s=postgres: native product selectors are claims in the control plane (got %q)",
			EnvNativeOauthProductProjects, EnvRepoDriver, c.RepoDriver)
	}
	if !c.NativeOAuthEnabled {
		return nil
	}
	for _, raw := range strings.Split(c.NativeOAuthProductProjects, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		k, v, ok := strings.Cut(raw, "=")
		if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			return fmt.Errorf("config: GATEWAY_NATIVE_OAUTH_PRODUCT_PROJECTS entry %q is malformed "+
				"(want product=projectID)", raw)
		}
	}
	return nil
}

// validateMicrosoftTenants rejects a malformed default-project Microsoft tenant
// pin at boot. The token's `tid` is always a directory GUID and the runtime
// guard compares against it, so a value that can never match must fail loudly
// here rather than silently reject every Microsoft login:
//
//   - GATEWAY_MICROSOFT_TENANT_ID must be empty, a meta segment
//     (common/organizations/consumers), or a directory GUID — a verified-domain
//     pin is rejected (it would break single-tenant sign-in entirely);
//   - every GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS entry must be a directory
//     GUID (meta and domain forms are both invalid in the allow-list).
func (c *Config) validateMicrosoftTenants() error {
	if !ValidMicrosoftTenantPin(c.MicrosoftTenantID) {
		return fmt.Errorf("config: GATEWAY_MICROSOFT_TENANT_ID %q must be an Azure AD directory (tenant) GUID, "+
			"a meta value (common/organizations/consumers), or empty (a verified-domain string can never match a token's tid)",
			c.MicrosoftTenantID)
	}
	for _, t := range c.MicrosoftAllowedTenantList() {
		if !ValidMicrosoftTenant(t) {
			return fmt.Errorf("config: GATEWAY_OAUTH_MICROSOFT_ALLOWED_TENANTS entry %q must be an "+
				"Azure AD directory (tenant) GUID (a verified-domain string can never match a token's tid)", t)
		}
	}
	return nil
}

// reservedOAuthProviderKeys are the built-in provider keys the generic
// OIDC provider may not reuse, so its registration cannot silently shadow
// a first-class provider.
var reservedOAuthProviderKeys = map[string]bool{
	"google": true, "microsoft": true, "github": true, "apple": true,
}

// validateOIDC enforces the generic config-driven OIDC provider invariants:
// when enabled, a provider key, client credentials, and either an issuer or
// an explicit discovery URL are all required, and the key must not collide
// with a built-in provider.
func (c *Config) validateOIDC() error {
	if !c.OIDCEnabled {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(c.OIDCProviderKey))
	if key == "" {
		return errors.New("config: GATEWAY_OAUTH_OIDC_ENABLED=true requires GATEWAY_OAUTH_OIDC_PROVIDER_KEY")
	}
	if reservedOAuthProviderKeys[key] {
		return fmt.Errorf("config: GATEWAY_OAUTH_OIDC_PROVIDER_KEY=%q is reserved for a built-in provider", key)
	}
	if strings.TrimSpace(c.OIDCIssuer) == "" && strings.TrimSpace(c.OIDCDiscoveryURL) == "" {
		return errors.New("config: GATEWAY_OAUTH_OIDC_ENABLED=true requires GATEWAY_OAUTH_OIDC_ISSUER or GATEWAY_OAUTH_OIDC_DISCOVERY_URL")
	}
	if strings.TrimSpace(c.OIDCClientID) == "" || strings.TrimSpace(c.OIDCClientSecret) == "" {
		return errors.New("config: GATEWAY_OAUTH_OIDC_ENABLED=true requires GATEWAY_OAUTH_OIDC_CLIENT_ID and GATEWAY_OAUTH_OIDC_CLIENT_SECRET")
	}
	return nil
}

// MinSCIMBearerTokenLength is the floor for GATEWAY_SCIM_BEARER_TOKEN. The
// token is the sole credential guarding account lifecycle operations across a
// whole project, so it must carry enough entropy to resist guessing; 32 chars
// is the minimum a generated secret should ever be.
const MinSCIMBearerTokenLength = 32

// ValidateSCIMEnvironmentToken checks the SCIM token the environment
// declares. Each project has its own token (ADR-0027). With a control plane
// (postgres) the pair is only what the first boot imports into the project
// it names, and is read only until it has been imported, so a stale value
// cannot stop the server; SCIM may be on with neither, each project's token
// being set with the SCIM token RPCs. Without one (sqlite, memory) the pair
// is the one project's token, and the boot refuses SCIM without it
// (buildProjectRegistrations). Either way a token and its project go
// together, and a token is long enough to resist guessing. Neither set is
// valid.
func (c *Config) ValidateSCIMEnvironmentToken() error {
	if c.SCIMBearerToken == "" && c.SCIMProjectID == "" {
		return nil
	}
	if c.SCIMBearerToken == "" {
		return errors.New(
			"config: GATEWAY_SCIM_PROJECT_ID is set but GATEWAY_SCIM_BEARER_TOKEN is not; set both or neither",
		)
	}
	if len(c.SCIMBearerToken) < MinSCIMBearerTokenLength {
		return fmt.Errorf(
			"config: GATEWAY_SCIM_BEARER_TOKEN must be at least %d characters (got %d)",
			MinSCIMBearerTokenLength, len(c.SCIMBearerToken),
		)
	}
	if c.SCIMProjectID == "" {
		return errors.New(
			"config: GATEWAY_SCIM_BEARER_TOKEN is set but GATEWAY_SCIM_PROJECT_ID is not; " +
				"set the project the token provisions",
		)
	}
	return nil
}

// validateWebhooks enforces the outbound-eventing invariants: the retry and
// backoff knobs must be positive, the cap must not be smaller than the base,
// and every declared subscription must be well-formed. The knob checks only
// run when eventing is enabled — a disabled deployment uses a no-op publisher
// and runs no worker, so its (unused) knobs are irrelevant — but a disabled
// deployment that nonetheless declares subscriptions is rejected, since those
// events would be silently dropped.
func (c *Config) validateWebhooks() error {
	if !c.WebhooksEnabled {
		// A subscription declared with the master switch off is almost
		// certainly a mistake: the events it asks for would be emitted to a
		// no-op publisher and silently dropped. Fail fast rather than boot
		// into a state that looks configured but delivers nothing.
		if strings.TrimSpace(c.WebhookSubscriptions) != "" {
			return errors.New(
				"config: GATEWAY_WEBHOOK_SUBSCRIPTIONS is set but GATEWAY_WEBHOOKS_ENABLED=false; " +
					"enable webhooks (GATEWAY_WEBHOOKS_ENABLED=true) or unset the subscriptions",
			)
		}
		return nil
	}
	if c.WebhooksMaxAttempts < 1 {
		return fmt.Errorf("config: GATEWAY_WEBHOOKS_MAX_ATTEMPTS=%d must be >= 1", c.WebhooksMaxAttempts)
	}
	if c.WebhooksBackoffBaseSeconds < 1 {
		return fmt.Errorf("config: GATEWAY_WEBHOOKS_BACKOFF_BASE_SECONDS=%d must be >= 1", c.WebhooksBackoffBaseSeconds)
	}
	if c.WebhooksBackoffMaxSeconds < c.WebhooksBackoffBaseSeconds {
		return fmt.Errorf(
			"config: GATEWAY_WEBHOOKS_BACKOFF_MAX_SECONDS=%d must be >= GATEWAY_WEBHOOKS_BACKOFF_BASE_SECONDS=%d",
			c.WebhooksBackoffMaxSeconds, c.WebhooksBackoffBaseSeconds,
		)
	}
	if c.WebhooksWorkerIntervalSeconds < 1 {
		return fmt.Errorf("config: GATEWAY_WEBHOOKS_WORKER_INTERVAL_SECONDS=%d must be >= 1", c.WebhooksWorkerIntervalSeconds)
	}
	if c.WebhooksBatchSize < 1 {
		return fmt.Errorf("config: GATEWAY_WEBHOOKS_BATCH_SIZE=%d must be >= 1", c.WebhooksBatchSize)
	}
	// GATEWAY_WEBHOOK_SUBSCRIPTIONS is parsed where it is used, and refused
	// there when malformed: without a control plane as the default project's
	// subscriptions, at every boot; with one only until it has been imported,
	// after which it is never read, so a stale value cannot stop the server.
	return nil
}

// validateAgeGate enforces the age-gate invariant: when age-gating is on the
// two boundaries must satisfy 0 <= child-max < adult. A disabled deployment
// is unconstrained — the no-op determiner is wired and the thresholds are
// ignored.
func (c *Config) validateAgeGate() error {
	// REQUIRE_DOB is meaningless without the gate: every enforcement site
	// short-circuits on ageGate.Enabled(), so the pair "require a date of
	// birth, but do not age-gate" boots clean and enforces NOTHING while the
	// operator believes every session is age-known — the child-protection
	// bypass the requirement exists to close stays wide open. Same fail-open
	// shape, and the same refusal, as ANONYMOUS_REQUIRE_ASSURANCE without
	// ASSURANCE_ENABLED below.
	if c.AgeGateRequireDOB && !c.AgeGateEnabled {
		return errors.New(
			"config: GATEWAY_AGEGATE_REQUIRE_DOB=true requires GATEWAY_AGEGATE_ENABLED=true — " +
				"date-of-birth enforcement short-circuits to ALLOW when the age gate is off, so " +
				"accounts would keep signing in with no date of birth while this setting claims otherwise",
		)
	}
	if !c.AgeGateEnabled {
		return nil
	}
	if c.AgeGateChildMaxAge < 0 {
		return fmt.Errorf("config: GATEWAY_AGEGATE_CHILD_MAX_AGE=%d must be >= 0", c.AgeGateChildMaxAge)
	}
	if c.AgeGateAdultAge <= c.AgeGateChildMaxAge {
		return fmt.Errorf(
			"config: GATEWAY_AGEGATE_ADULT_AGE=%d must be greater than GATEWAY_AGEGATE_CHILD_MAX_AGE=%d",
			c.AgeGateAdultAge, c.AgeGateChildMaxAge,
		)
	}
	return nil
}

// validateSAML enforces the SAML-IdP invariant: enabling the IdP requires a
// signing key + certificate, and an HTTPS GATEWAY_JWT_ISSUER origin, which
// is the identity of the default project when it has no auth domain of its
// own. A disabled deployment is unconstrained — the no-op issuer is wired
// and the fields are ignored. The cryptographic validity of the key/cert
// pair is checked when the issuer is constructed (samlidp.NewRSAIssuer);
// here we only fail closed on missing required values so the server never
// boots an "enabled but unusable" SAML surface.
func (c *Config) validateSAML() error {
	if !c.SAMLIDPEnabled {
		return nil
	}
	if err := c.requireHTTPSIssuerOrigin(EnvSamlIdpEnabled); err != nil {
		return err
	}
	if c.SAMLSigningKey == "" || c.SAMLSigningCert == "" {
		return errors.New(
			"config: GATEWAY_SAML_IDP_ENABLED=true requires GATEWAY_SAML_SIGNING_KEY and GATEWAY_SAML_SIGNING_CERT (PEM)",
		)
	}
	return nil
}

// validateRateLimits fills in the credential-read limits' defaults and
// refuses a negative limit. Those limits cannot be turned off; the SCIM,
// QR-poll and username-taken limits are off at 0.
func (c *Config) validateRateLimits() error {
	switch {
	case c.RateLimitAccountClassificationPerIP == 0:
		c.RateLimitAccountClassificationPerIP = DefaultRateLimitAccountClassificationPerIP
	case c.RateLimitAccountClassificationPerIP < 0:
		return fmt.Errorf("config: GATEWAY_RATE_LIMIT_ACCOUNT_CLASSIFICATION_PER_IP=%d must not be negative (0 selects the default, %d; the limit cannot be disabled)", c.RateLimitAccountClassificationPerIP, DefaultRateLimitAccountClassificationPerIP)
	}
	switch {
	case c.RateLimitManagedChildAuthPerIP == 0:
		c.RateLimitManagedChildAuthPerIP = DefaultRateLimitManagedChildAuthPerIP
	case c.RateLimitManagedChildAuthPerIP < 0:
		return fmt.Errorf("config: GATEWAY_RATE_LIMIT_MANAGED_CHILD_AUTH_PER_IP=%d must not be negative (0 selects the default, %d; the limit cannot be disabled)", c.RateLimitManagedChildAuthPerIP, DefaultRateLimitManagedChildAuthPerIP)
	}
	switch {
	case c.RateLimitNonHumanIdentityPerIP == 0:
		c.RateLimitNonHumanIdentityPerIP = DefaultRateLimitNonHumanIdentityPerIP
	case c.RateLimitNonHumanIdentityPerIP < 0:
		return fmt.Errorf("config: GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IP=%d must not be negative (0 selects the default, %d; the limit cannot be disabled)", c.RateLimitNonHumanIdentityPerIP, DefaultRateLimitNonHumanIdentityPerIP)
	}
	switch {
	case c.RateLimitNonHumanIdentityPerIdentity == 0:
		c.RateLimitNonHumanIdentityPerIdentity = DefaultRateLimitNonHumanIdentityPerIdentity
	case c.RateLimitNonHumanIdentityPerIdentity < 0:
		return fmt.Errorf("config: GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IDENTITY=%d must not be negative (0 selects the default, %d; the limit cannot be disabled)", c.RateLimitNonHumanIdentityPerIdentity, DefaultRateLimitNonHumanIdentityPerIdentity)
	}
	switch {
	case c.RateLimitDirectoryPerIP == 0:
		c.RateLimitDirectoryPerIP = DefaultRateLimitDirectoryPerIP
	case c.RateLimitDirectoryPerIP < 0:
		return fmt.Errorf(
			"config: GATEWAY_RATE_LIMIT_DIRECTORY_PER_IP=%d must not be negative (0 selects the default, %d; the limit cannot be disabled)",
			c.RateLimitDirectoryPerIP, DefaultRateLimitDirectoryPerIP,
		)
	}
	switch {
	case c.RateLimitPhoneMatchPerTenant == 0:
		c.RateLimitPhoneMatchPerTenant = DefaultRateLimitPhoneMatchPerTenant
	case c.RateLimitPhoneMatchPerTenant < 0:
		return fmt.Errorf(
			"config: GATEWAY_RATE_LIMIT_PHONE_MATCH_PER_TENANT=%d must not be negative (0 selects the default, %d; the limit cannot be disabled)",
			c.RateLimitPhoneMatchPerTenant, DefaultRateLimitPhoneMatchPerTenant,
		)
	}
	switch {
	case c.RateLimitManagedAddressCheckPerTenant == 0:
		c.RateLimitManagedAddressCheckPerTenant = DefaultRateLimitManagedAddressCheckPerTenant
	case c.RateLimitManagedAddressCheckPerTenant < 0:
		return fmt.Errorf(
			"config: GATEWAY_RATE_LIMIT_MANAGED_ADDRESS_CHECK_PER_TENANT=%d must not be negative (0 selects the default, %d; the limit cannot be disabled)",
			c.RateLimitManagedAddressCheckPerTenant, DefaultRateLimitManagedAddressCheckPerTenant,
		)
	}
	if c.RateLimitSCIMPerIP < 0 {
		return fmt.Errorf("config: GATEWAY_RATE_LIMIT_SCIM_PER_IP=%d must be >= 0 (0 disables it)", c.RateLimitSCIMPerIP)
	}
	if c.RateLimitSAMLMetadataPerIP < 0 {
		return fmt.Errorf("config: GATEWAY_RATE_LIMIT_SAML_METADATA_PER_IP=%d must be >= 0 (0 disables it)", c.RateLimitSAMLMetadataPerIP)
	}
	if c.RateLimitQrPollPerIP < 0 {
		return fmt.Errorf("config: GATEWAY_RATE_LIMIT_QR_POLL_PER_IP=%d must be >= 0 (0 disables it)", c.RateLimitQrPollPerIP)
	}
	if c.RateLimitUsernameTakenPerIP < 0 {
		return fmt.Errorf("config: GATEWAY_RATE_LIMIT_USERNAME_TAKEN_PER_IP=%d must be >= 0 (0 disables it)", c.RateLimitUsernameTakenPerIP)
	}
	return nil
}

// validatePhoneDelivery checks the phone-code senders: the SMS provider, the
// template-message provider, and local capture, which reads what the other
// two chose.
func (c *Config) validatePhoneDelivery() error {
	if err := c.validateSMS(); err != nil {
		return err
	}
	if err := c.validateTemplateMessages(); err != nil {
		return err
	}
	return c.validatePhoneCodeCapture()
}

// validateSMS enforces the SMS-provider invariant: when phone
// verification is enabled, the provider must be one of the supported
// values and its required credentials must be set. Failing closed at
// boot beats a runtime "send to nowhere".
func (c *Config) validateSMS() error {
	if !c.SMSEnabled {
		return nil
	}
	switch c.SMSProvider {
	case SMSProviderTwilio:
		if c.SMSTwilioAccountSID == "" || c.SMSTwilioAuthToken == "" || c.SMSTwilioFrom == "" {
			return errors.New(
				"config: GATEWAY_SMS_PROVIDER=twilio requires GATEWAY_SMS_TWILIO_ACCOUNT_SID, GATEWAY_SMS_TWILIO_AUTH_TOKEN, and GATEWAY_SMS_TWILIO_FROM",
			)
		}
	case SMSProviderSNS:
		if c.SMSAWSRegion == "" || c.SMSAWSAccessKeyID == "" || c.SMSAWSSecretAccessKey == "" {
			return errors.New(
				"config: GATEWAY_SMS_PROVIDER=sns requires GATEWAY_SMS_AWS_REGION, GATEWAY_SMS_AWS_ACCESS_KEY_ID, and GATEWAY_SMS_AWS_SECRET_ACCESS_KEY",
			)
		}
	case SMSProviderAzure:
		if c.SMSAzureConnectionString == "" || c.SMSAzureFrom == "" {
			return errors.New(
				"config: GATEWAY_SMS_PROVIDER=azure requires GATEWAY_SMS_AZURE_CONNECTION_STRING and GATEWAY_SMS_AZURE_FROM",
			)
		}
	case SMSProviderLocalCapture:
	default:
		return fmt.Errorf(
			"config: GATEWAY_SMS_ENABLED=true requires GATEWAY_SMS_PROVIDER to be one of %q, %q, %q, %q; got %q",
			SMSProviderTwilio, SMSProviderSNS, SMSProviderAzure, SMSProviderLocalCapture, c.SMSProvider,
		)
	}
	return nil
}

// WhatsAppCloud is the WhatsApp Business Cloud sender's configuration
// (provider "whatsapp_cloud").
func (c *Config) WhatsAppCloud() templatemsg.WhatsAppCloudConfig {
	return templatemsg.WhatsAppCloudConfig{
		AccessToken:     c.TemplateMessageWhatsAppAccessToken,
		PhoneNumberID:   c.TemplateMessageWhatsAppPhoneNumberID,
		APIVersion:      c.TemplateMessageWhatsAppAPIVersion,
		DefaultLanguage: c.TemplateMessageWhatsAppLanguage,
		CodeButton:      c.TemplateMessageWhatsAppCodeButton,
	}
}

// validateTemplateMessages holds the template-message provider to a known
// name and the WhatsApp Cloud sender to the values it cannot send without,
// so a deployment fails at boot rather than at its first code.
func (c *Config) validateTemplateMessages() error {
	switch c.TemplateMessageProvider {
	case "", TemplateMessageProviderLocalCapture:
		return nil
	case TemplateMessageProviderWhatsAppCloud:
	default:
		return fmt.Errorf(
			"config: GATEWAY_TEMPLATEMSG_PROVIDER must be empty, %q or %q; got %q",
			TemplateMessageProviderWhatsAppCloud, TemplateMessageProviderLocalCapture, c.TemplateMessageProvider,
		)
	}
	if c.TemplateMessageWhatsAppAccessToken == "" || c.TemplateMessageWhatsAppPhoneNumberID == "" {
		return errors.New(
			"config: GATEWAY_TEMPLATEMSG_PROVIDER=whatsapp_cloud requires GATEWAY_TEMPLATEMSG_WHATSAPP_ACCESS_TOKEN and GATEWAY_TEMPLATEMSG_WHATSAPP_PHONE_NUMBER_ID",
		)
	}
	if err := c.WhatsAppCloud().Validate(); err != nil {
		return fmt.Errorf("config: GATEWAY_TEMPLATEMSG_PROVIDER=whatsapp_cloud: %w", err)
	}
	return nil
}

// validateAnonymous bounds the anonymous retention window and rejects the
// one combination that cannot be honoured: requiring an assurance token for
// anonymous sign-in while the assurance layer is off, which would deny 100%
// of anonymous sign-ins with no way to obtain a token.
//
// Like the device window, the retention bound is checked regardless of
// AnonymousEnabled — the sweeper is wired from the value either way, and past
// the cap the cutoff duration overflows int64 and INVERTS, turning the sweep
// into a deleter of live accounts.
func (c *Config) validateAnonymous() error {
	if c.AnonymousRetentionDays > MaxAnonymousRetentionDays {
		return fmt.Errorf(
			"config: GATEWAY_ANONYMOUS_RETENTION_DAYS must be <= %d, got %d",
			MaxAnonymousRetentionDays, c.AnonymousRetentionDays,
		)
	}
	// Unconditional, and deliberately so: a per-project config_json can
	// enable anonymous sign-in on a deployment whose environment leaves it
	// off. requireAssurance short-circuits to ALLOWED whenever
	// AssuranceEnabled is false, whatever the per-endpoint flag says — so
	// REQUIRE_ASSURANCE=true with ASSURANCE_ENABLED=false does not deny, it
	// silently permits. A per-project config_json can still switch anonymous
	// ON, and that project then serves the unauthenticated, row-minting
	// SignInAnonymously with ZERO enforcement while the operator's
	// environment says the opposite. Treating the pair as "inert while
	// anonymous is off" was exactly the fail-OPEN the assurance validator
	// refuses to permit for its own arms.
	if c.AnonymousRequireAssurance && !c.AssuranceEnabled {
		return errors.New(
			"config: GATEWAY_ANONYMOUS_REQUIRE_ASSURANCE=true requires GATEWAY_ASSURANCE_ENABLED=true — " +
				"assurance enforcement short-circuits to ALLOW when the layer is off, so anonymous " +
				"sign-in would be served unenforced (including for a project that enables it in " +
				"config_json) while this setting claims otherwise",
		)
	}
	// Unconditional for the same reason as the check above, and because the
	// sweeper is wired from this value whether or not the env enables the
	// feature.
	// An anonymous session survives only as long as its refresh token: that
	// token is the account's ONLY credential. Reaping the user before the
	// token expires destroys a session the client still believes in and
	// cannot re-establish under the same id.
	if c.AnonymousRetentionDays > 0 {
		retention := time.Duration(c.AnonymousRetentionDays) * 24 * time.Hour
		refresh := c.RefreshExpiry()
		if retention <= refresh {
			return fmt.Errorf(
				"config: GATEWAY_ANONYMOUS_RETENTION_DAYS (%s) must exceed GATEWAY_REFRESH_EXPIRY_SECONDS (%s) — "+
					"anonymous users would be reaped while their refresh token, their only credential, is still valid",
				retention, refresh,
			)
		}
	}

	return nil
}

// validateAssurance enforces the client-assurance invariants: an enabled
// deployment's configured surfaces must each be complete — a named web
// provider needs its secret (and, for reCAPTCHA v3, a threshold within
// [0,1]), a partially-specified default-project iOS or Android app
// identity fails rather than silently disabling the platform. A disabled
// deployment is unconstrained — the fields are ignored. A web provider is
// OPTIONAL when enabled: mobile-only deployments configure no captcha,
// and per-project deployments may configure everything in config_json.
func (c *Config) validateAssurance() error {
	// The retention bound is checked BEFORE the disabled-early-return: the
	// sweeper is wired from this value regardless of AssuranceEnabled, and
	// past MaxAssuranceDeviceRetentionDays the cutoff duration overflows
	// int64 and inverts, turning the sweep into a deleter of live rows.
	if c.AssuranceDeviceRetentionDays > MaxAssuranceDeviceRetentionDays {
		return fmt.Errorf(
			"config: GATEWAY_ASSURANCE_DEVICE_RETENTION_DAYS must be <= %d, got %d",
			MaxAssuranceDeviceRetentionDays, c.AssuranceDeviceRetentionDays,
		)
	}

	if !c.AssuranceEnabled {
		return nil
	}

	// Order matters: the lifetimes are bounded first, so the arm checks can
	// compare against values already known to be sane.
	if err := c.validateAssuranceLifetimes(); err != nil {
		return err
	}
	if err := c.validateAssuranceArms(); err != nil {
		return err
	}
	return c.validateAssuranceWebProvider()
}

// validateAssuranceLifetimes bounds every assurance duration. An assurance
// token is an unrevocable bearer credential for its whole lifetime, so each
// TTL is capped as well as floored (the same reasoning as
// RevocationModeTTLAccessTokenCap), and the device-retention window must
// outlive the token: a device reaped before its own token expires could
// never refresh.
func (c *Config) validateAssuranceLifetimes() error {
	if c.AssuranceChallengeTTLSeconds <= 0 || c.AssuranceChallengeTTLSeconds > MaxAssuranceChallengeTTLSeconds {
		return fmt.Errorf(
			"config: GATEWAY_ASSURANCE_CHALLENGE_TTL_SECONDS must be in (0, %d], got %d",
			MaxAssuranceChallengeTTLSeconds, c.AssuranceChallengeTTLSeconds,
		)
	}
	if c.AssuranceTokenTTLSeconds <= 0 || c.AssuranceTokenTTLSeconds > MaxAssuranceTokenTTLSeconds {
		return fmt.Errorf(
			"config: GATEWAY_ASSURANCE_TOKEN_TTL_SECONDS must be in (0, %d], got %d",
			MaxAssuranceTokenTTLSeconds, c.AssuranceTokenTTLSeconds,
		)
	}
	if c.AssuranceWebTokenTTLSeconds < 0 || c.AssuranceWebTokenTTLSeconds > MaxAssuranceTokenTTLSeconds {
		return fmt.Errorf(
			"config: GATEWAY_ASSURANCE_WEB_TOKEN_TTL_SECONDS must be in [0, %d] (0 = use the global TTL), got %d",
			MaxAssuranceTokenTTLSeconds, c.AssuranceWebTokenTTLSeconds,
		)
	}
	if c.AssuranceDeviceRetentionDays > 0 {
		retentionSeconds := c.AssuranceDeviceRetentionDays * 24 * 60 * 60
		if retentionSeconds <= c.AssuranceTokenTTLSeconds {
			return fmt.Errorf(
				"config: GATEWAY_ASSURANCE_DEVICE_RETENTION_DAYS=%d (%ds) must exceed GATEWAY_ASSURANCE_TOKEN_TTL_SECONDS=%d — "+
					"a device reaped before its own token expires can never refresh",
				c.AssuranceDeviceRetentionDays, retentionSeconds, c.AssuranceTokenTTLSeconds,
			)
		}
	}
	return nil
}

// validateAssuranceArms enforces which attestation arms exist and that each
// one is COMPLETE. Companion variables are checked in both directions: a
// one-directional check lets a half-configured arm be silently inactive —
// the operator believes it is on, the server disagrees, and nothing says so.
func (c *Config) validateAssuranceArms() error {
	if c.AssuranceAndroidPackageName == "" &&
		(c.AssuranceAndroidSAKeyJSON != "" || c.AssuranceAndroidCertDigests != "") {
		return errors.New(
			"config: GATEWAY_ASSURANCE_ANDROID_SA_KEY_JSON / _CERT_SHA256_DIGESTS are set without " +
				"GATEWAY_ASSURANCE_ANDROID_PACKAGE_NAME, so the Android arm is silently inactive",
		)
	}
	if c.AssuranceWebProvider == "" &&
		(c.AssuranceTurnstileSecret != "" || c.AssuranceTurnstileSiteKey != "" || c.AssuranceRecaptchaSecret != "") {
		return errors.New(
			"config: a web-provider secret is set without GATEWAY_ASSURANCE_WEB_PROVIDER, " +
				"so the web arm is silently inactive (set the provider, or unset the secret)",
		)
	}
	if (c.AssuranceIOSTeamID == "") != (c.AssuranceIOSBundleID == "") {
		return errors.New("config: GATEWAY_ASSURANCE_IOS_TEAM_ID and GATEWAY_ASSURANCE_IOS_BUNDLE_ID must be set together")
	}
	switch c.AssuranceIOSEnv {
	case "", "production", "development":
	default:
		return fmt.Errorf("config: GATEWAY_ASSURANCE_IOS_ENV must be production or development, got %q", c.AssuranceIOSEnv)
	}
	if c.AssuranceAndroidPackageName != "" {
		if len(c.AssuranceAndroidCertDigestList()) == 0 {
			return errors.New("config: GATEWAY_ASSURANCE_ANDROID_PACKAGE_NAME requires GATEWAY_ASSURANCE_ANDROID_CERT_SHA256_DIGESTS")
		}
		if c.AssuranceAndroidSAKeyJSON == "" {
			return errors.New("config: GATEWAY_ASSURANCE_ANDROID_PACKAGE_NAME requires GATEWAY_ASSURANCE_ANDROID_SA_KEY_JSON")
		}
	}

	// At least one arm must be usable. Enabling assurance turns the
	// per-endpoint enforce toggles on (all default true) while every path to
	// OBTAIN a token reports ErrAssuranceDisabled, so an enabled deployment
	// with nothing configured would boot cleanly and lock every user out of
	// signup, login, reset, email-code, magic-link and passkey-signup.
	//
	// A per-project deployment (app identities in each project's config_json)
	// is legitimate, but it must SAY so: GATEWAY_ASSURANCE_ALLOW_PROJECT_ONLY
	// is the single, driver-independent acknowledgement. Exempting the
	// control-plane drivers automatically would be unsound — the default
	// driver IS postgres, so the invariant would never fire by default, and
	// the WEB arm is deployment-global by design (ADR-0012), so no amount of
	// per-project config can ever restore a missing web provider.
	hasWeb := c.AssuranceWebProvider != ""
	hasIOS := c.AssuranceIOSTeamID != "" && c.AssuranceIOSBundleID != ""
	hasAndroid := c.AssuranceAndroidPackageName != ""
	if !hasWeb && !hasIOS && !hasAndroid && !c.AssuranceAllowProjectOnly {
		return errors.New(
			"config: GATEWAY_ASSURANCE_ENABLED=true requires at least one configured arm — " +
				"a web provider (GATEWAY_ASSURANCE_WEB_PROVIDER), an iOS app " +
				"(GATEWAY_ASSURANCE_IOS_TEAM_ID + GATEWAY_ASSURANCE_IOS_BUNDLE_ID), " +
				"or an Android app (GATEWAY_ASSURANCE_ANDROID_PACKAGE_NAME) — " +
				"or GATEWAY_ASSURANCE_ALLOW_PROJECT_ONLY=true when every app identity " +
				"lives in per-project config_json; otherwise the enforce toggles deny " +
				"every auth endpoint with no way to obtain a token",
		)
	}
	return nil
}

// validateAssuranceWebProvider enforces the web arm's provider/secret
// invariants. An empty provider is valid: a mobile-attestation-only
// deployment, which validateAssuranceArms has already confirmed has some
// other arm (or the explicit project-only acknowledgement).
// webSiteKeyShape is what a CAPTCHA site key is made of. Turnstile and
// reCAPTCHA keys are letters, digits, hyphens and underscores; nothing wider
// is allowed because the key is written into the hosted sign-in page.
var webSiteKeyShape = regexp.MustCompile(`^[A-Za-z0-9_-]{1,` + strconv.Itoa(MaxWebSiteKeyLen) + `}$`)

// ValidWebSiteKey reports whether key is a CAPTCHA site key the hosted
// sign-in page may carry. A project's owner chooses its own, and the operator's
// is checked at boot with the same rule, so one cannot reach the page that the
// other could not.
func ValidWebSiteKey(key string) bool { return webSiteKeyShape.MatchString(key) }

func (c *Config) validateAssuranceWebProvider() error {
	switch c.AssuranceWebProvider {
	case "":
		return nil
	case AssuranceWebProviderTurnstile:
		if c.AssuranceTurnstileSecret == "" {
			return fmt.Errorf("config: GATEWAY_ASSURANCE_ENABLED=true with provider %q requires GATEWAY_ASSURANCE_TURNSTILE_SECRET", AssuranceWebProviderTurnstile)
		}
		// The hosted sign-up UI needs the public site key to render the widget;
		// without it, enforcement would reject every browser sign-up.
		if c.AssuranceTurnstileSiteKey == "" {
			return fmt.Errorf("config: GATEWAY_ASSURANCE_ENABLED=true with provider %q requires GATEWAY_ASSURANCE_TURNSTILE_SITE_KEY", AssuranceWebProviderTurnstile)
		}
		if !ValidWebSiteKey(c.AssuranceTurnstileSiteKey) {
			return fmt.Errorf("config: GATEWAY_ASSURANCE_TURNSTILE_SITE_KEY must be 1 to %d letters, digits, hyphens or underscores", MaxWebSiteKeyLen)
		}
	case AssuranceWebProviderRecaptchaV3:
		if c.AssuranceRecaptchaSecret == "" {
			return fmt.Errorf("config: GATEWAY_ASSURANCE_ENABLED=true with provider %q requires GATEWAY_ASSURANCE_RECAPTCHA_SECRET", AssuranceWebProviderRecaptchaV3)
		}
		if c.AssuranceRecaptchaScoreThreshold < 0 || c.AssuranceRecaptchaScoreThreshold > 1 {
			return fmt.Errorf(
				"config: GATEWAY_ASSURANCE_RECAPTCHA_SCORE_THRESHOLD=%v must be in [0,1]",
				c.AssuranceRecaptchaScoreThreshold,
			)
		}
	default:
		return fmt.Errorf(
			"config: GATEWAY_ASSURANCE_ENABLED=true requires GATEWAY_ASSURANCE_WEB_PROVIDER to be one of: %q, %q; got %q",
			AssuranceWebProviderTurnstile, AssuranceWebProviderRecaptchaV3, c.AssuranceWebProvider,
		)
	}
	return nil
}

// SessionCacheTTL returns the configured cache TTL as a time.Duration.
// 0 means strict mode (read on every request).
func (c *Config) SessionCacheTTL() time.Duration {
	return time.Duration(c.SessionCacheTTLSeconds) * time.Second
}

// ProjectResolutionCacheTTL returns the configured project-resolution cache
// TTL as a time.Duration. 0 means disabled (resolve on every request).
func (c *Config) ProjectResolutionCacheTTL() time.Duration {
	return time.Duration(c.ProjectResolutionCacheTTLSeconds) * time.Second
}

// envBool reads a boolean environment variable. Recognises "true",
// "1", "yes" (case-insensitive) as true, and "false", "0", "no" as
// false. Returns def for any other value or when unset.
func envBool(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	switch strings.ToLower(v) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return def
	}
}

// DefaultAccountMergeReauthMaxAgeSeconds is how recent a sign-in MergeAccounts
// requires of the account that is kept when the deployment sets none.
const DefaultAccountMergeReauthMaxAgeSeconds = 300

// MaxAccountMergeReauthMaxAgeSeconds caps the window: a sign-in an hour old is
// as recent as "recent" gets. Beyond it the check stops meaning anything.
const MaxAccountMergeReauthMaxAgeSeconds = 3600

// boundedSetting is a configured value as a getter answers it: def when the
// value is unset (0 or below), ceiling when it is above ceiling. Validate
// refuses an out-of-range value at boot; a Config built in code without it
// still never gets more than the cap.
func boundedSetting(v, def, ceiling int) int {
	switch {
	case v <= 0:
		return def
	case v > ceiling:
		return ceiling
	default:
		return v
	}
}

// SelfServiceTenantsLimit is how many tenants one user may create in each
// window: the configured value, or the default when unset.
func (c *Config) SelfServiceTenantsLimit() int {
	return boundedSetting(c.SelfServiceTenantsMaxPerUser, DefaultSelfServiceTenantsMaxPerUser, MaxSelfServiceTenantsMaxPerUser)
}

// StaffReauthMaxAge is how old a platform admin's sign-in may be for a
// change: the configured value, or the default when unset.
func (c *Config) StaffReauthMaxAge() time.Duration {
	return time.Duration(boundedSetting(c.StaffReauthMaxAgeSeconds, DefaultStaffReauthMaxAgeSeconds, MaxStaffReauthMaxAgeSeconds)) * time.Second
}

// validateStaff checks the staff project's settings: platform admins read a
// session on every call, so they need session revocation and the postgres
// control plane, and the staff project may not be the default project,
// whose accounts are a product's users.
func (c *Config) validateStaff() error {
	v := c.StaffReauthMaxAgeSeconds
	if v != 0 && (v < MinStaffReauthMaxAgeSeconds || v > MaxStaffReauthMaxAgeSeconds) {
		return fmt.Errorf("config: GATEWAY_STAFF_REAUTH_MAX_AGE_SECONDS=%d must be 0 (the default, %d) or between %d and %d",
			v, DefaultStaffReauthMaxAgeSeconds, MinStaffReauthMaxAgeSeconds, MaxStaffReauthMaxAgeSeconds)
	}
	id := strings.TrimSpace(c.StaffProjectID)
	if id == "" {
		return nil
	}
	if id != c.StaffProjectID {
		return fmt.Errorf("config: GATEWAY_STAFF_PROJECT_ID=%q must not have surrounding spaces", c.StaffProjectID)
	}
	if c.RepoDriver != "" && c.RepoDriver != "postgres" {
		return fmt.Errorf("config: GATEWAY_STAFF_PROJECT_ID needs GATEWAY_REPO_DRIVER=postgres (got %q)", c.RepoDriver)
	}
	if c.RevocationMode != RevocationModeSession {
		return fmt.Errorf("config: GATEWAY_STAFF_PROJECT_ID needs GATEWAY_REVOCATION_MODE=session (got %q): a platform admin's every call reads its session", c.RevocationMode)
	}
	if IsDefaultProject(c.DefaultProjectID, id) {
		return fmt.Errorf("config: GATEWAY_STAFF_PROJECT_ID must not be the default project (%q), whose accounts are a product's users", c.DefaultProjectID)
	}
	return nil
}

// SelfServiceTenantsWindow is the window the per-user creation limit counts
// over: the configured value, or the default when unset.
func (c *Config) SelfServiceTenantsWindow() time.Duration {
	return time.Duration(boundedSetting(c.SelfServiceTenantsWindowSeconds,
		DefaultSelfServiceTenantsWindowSeconds, MaxSelfServiceTenantsWindowSeconds)) * time.Second
}

// TenantInvitationLimit is how many invitations one tenant may send in each
// window: the configured value, or the default when unset.
func (c *Config) TenantInvitationLimit() int {
	return boundedSetting(c.TenantInvitationMaxPerTenant, DefaultTenantInvitationMaxPerTenant, MaxTenantInvitationMaxPerTenant)
}

// TenantInvitationWindow is the window the invitation limits count over: the
// configured value, or the default when unset.
func (c *Config) TenantInvitationWindow() time.Duration {
	return time.Duration(boundedSetting(c.TenantInvitationWindowSeconds,
		DefaultTenantInvitationWindowSeconds, MaxTenantInvitationWindowSeconds)) * time.Second
}

// TenantInvitationResendCooldown is how long a tenant must wait before
// inviting the same address again: the configured value, or the default when
// unset.
func (c *Config) TenantInvitationResendCooldown() time.Duration {
	return time.Duration(boundedSetting(c.TenantInvitationResendCooldownSeconds,
		DefaultTenantInvitationResendCooldownSeconds, MaxTenantInvitationResendCooldownSeconds)) * time.Second
}

// TenantInvitationInviterLimit is how many invitations one user may send from
// all their tenants together in each invitation window: the configured
// value, or the default when unset.
func (c *Config) TenantInvitationInviterLimit() int {
	return boundedSetting(c.TenantInvitationMaxPerInviter, DefaultTenantInvitationMaxPerInviter, MaxTenantInvitationMaxPerInviter)
}

// TenantInvitationRecipientLimit is how many invitations one tenant may send
// one address in each invitation window: the configured value, or the
// default when unset.
func (c *Config) TenantInvitationRecipientLimit() int {
	return boundedSetting(c.TenantInvitationMaxPerRecipient, DefaultTenantInvitationMaxPerRecipient, MaxTenantInvitationMaxPerRecipient)
}

// ManagedHelpTenantLimit is how many help-request notices one tenant's owners
// and admins are sent in a day: the configured value, or the default when
// unset.
func (c *Config) ManagedHelpTenantLimit() int {
	return boundedSetting(c.ManagedHelpMaxPerTenant, DefaultManagedHelpMaxPerTenant, MaxManagedHelpMaxPerTenant)
}

// ManagedHelpSourceLimit is how many of those notices one client address may
// cause for one tenant in a day: the configured value, or the default when
// unset.
func (c *Config) ManagedHelpSourceLimit() int {
	return boundedSetting(c.ManagedHelpMaxPerSource, DefaultManagedHelpMaxPerSource, MaxManagedHelpMaxPerSource)
}

// TenantDomainAttemptsLimit is how many domain registrations and
// verifications one tenant may make in each window: the configured value, or
// the default when unset.
func (c *Config) TenantDomainAttemptsLimit() int {
	return boundedSetting(c.TenantDomainAttemptsMaxPerTenant, DefaultTenantDomainAttemptsMaxPerTenant, MaxTenantDomainAttemptsMaxPerTenant)
}

// TenantDomainAttemptsWindow is the window the per-tenant domain-attempt cap
// counts over: the configured value, or the default when unset.
func (c *Config) TenantDomainAttemptsWindow() time.Duration {
	return time.Duration(boundedSetting(c.TenantDomainAttemptsWindowSeconds,
		DefaultTenantDomainAttemptsWindowSeconds, MaxTenantDomainAttemptsWindowSeconds)) * time.Second
}

// TenantStatusCacheTTL is how long the access-token check may serve a
// selected tenant's status from its cache. 0 means strict (read on every
// request), which a Config built in code gets unless it sets one.
func (c *Config) TenantStatusCacheTTL() time.Duration {
	if c.TenantStatusCacheTTLSeconds <= 0 {
		return 0
	}
	return time.Duration(min(c.TenantStatusCacheTTLSeconds, MaxTenantStatusCacheTTLSeconds)) * time.Second
}

// validateDeveloperProject checks the project console accounts live in: one
// is named whenever the console is on, and it is neither the default project,
// whose accounts are a product's own users rather than project owners, nor
// the staff project, whose accounts are the host's own people.
func (c *Config) validateDeveloperProject() error {
	if c.ConsoleEnabled && c.DeveloperProjectID == "" {
		return errors.New("config: GATEWAY_CONSOLE_ENABLED needs GATEWAY_DEVELOPER_PROJECT_ID, the project console accounts belong to")
	}
	if c.DeveloperProjectID == "" {
		return nil
	}
	if IsDefaultProject(c.DefaultProjectID, c.DeveloperProjectID) {
		return fmt.Errorf("config: GATEWAY_DEVELOPER_PROJECT_ID=%q must differ from GATEWAY_DEFAULT_PROJECT_ID: console accounts are kept apart from the default project's", c.DeveloperProjectID)
	}
	if c.DeveloperProjectID == c.StaffProjectID {
		return fmt.Errorf("config: GATEWAY_DEVELOPER_PROJECT_ID=%q must differ from GATEWAY_STAFF_PROJECT_ID: project owners are not the host's staff", c.DeveloperProjectID)
	}
	return nil
}

// validateTenantGovernance checks the tenant settings: the limits in range,
// selection given the default tenant it falls back to, and the features
// that need the postgres governance stores refused on any other driver,
// where their RPCs would only answer UNIMPLEMENTED.
func (c *Config) validateTenantGovernance() error {
	const noOff = "; the limit cannot be turned off"
	ranges := []struct {
		env               string
		v, ceiling, deflt int
		note              string
	}{
		{"GATEWAY_SELF_SERVICE_TENANTS_MAX_PER_USER", c.SelfServiceTenantsMaxPerUser, MaxSelfServiceTenantsMaxPerUser, DefaultSelfServiceTenantsMaxPerUser, noOff},
		{"GATEWAY_SELF_SERVICE_TENANTS_WINDOW_SECONDS", c.SelfServiceTenantsWindowSeconds, MaxSelfServiceTenantsWindowSeconds, DefaultSelfServiceTenantsWindowSeconds, ""},
		{"GATEWAY_TENANT_INVITATION_MAX_PER_TENANT", c.TenantInvitationMaxPerTenant, MaxTenantInvitationMaxPerTenant, DefaultTenantInvitationMaxPerTenant, noOff},
		{"GATEWAY_TENANT_INVITATION_WINDOW_SECONDS", c.TenantInvitationWindowSeconds, MaxTenantInvitationWindowSeconds, DefaultTenantInvitationWindowSeconds, ""},
		{"GATEWAY_TENANT_INVITATION_RESEND_COOLDOWN_SECONDS", c.TenantInvitationResendCooldownSeconds, MaxTenantInvitationResendCooldownSeconds, DefaultTenantInvitationResendCooldownSeconds, "; the cooldown cannot be turned off"},
		{"GATEWAY_TENANT_INVITATION_MAX_PER_INVITER", c.TenantInvitationMaxPerInviter, MaxTenantInvitationMaxPerInviter, DefaultTenantInvitationMaxPerInviter, ""},
		{"GATEWAY_TENANT_INVITATION_MAX_PER_RECIPIENT", c.TenantInvitationMaxPerRecipient, MaxTenantInvitationMaxPerRecipient, DefaultTenantInvitationMaxPerRecipient, ""},
		{"GATEWAY_MANAGED_HELP_MAX_PER_TENANT", c.ManagedHelpMaxPerTenant, MaxManagedHelpMaxPerTenant, DefaultManagedHelpMaxPerTenant, ""},
		{"GATEWAY_MANAGED_HELP_MAX_PER_SOURCE", c.ManagedHelpMaxPerSource, MaxManagedHelpMaxPerSource, DefaultManagedHelpMaxPerSource, ""},
		{"GATEWAY_TENANT_DOMAIN_ATTEMPTS_MAX_PER_TENANT", c.TenantDomainAttemptsMaxPerTenant, MaxTenantDomainAttemptsMaxPerTenant, DefaultTenantDomainAttemptsMaxPerTenant, ""},
		{"GATEWAY_TENANT_DOMAIN_ATTEMPTS_WINDOW_SECONDS", c.TenantDomainAttemptsWindowSeconds, MaxTenantDomainAttemptsWindowSeconds, DefaultTenantDomainAttemptsWindowSeconds, ""},
	}
	for _, r := range ranges {
		if r.v < 0 || r.v > r.ceiling {
			return fmt.Errorf("config: %s=%d must be between 0 and %d (0 selects the default, %d%s)", r.env, r.v, r.ceiling, r.deflt, r.note)
		}
	}
	if c.TenantSelectionEnabled && strings.TrimSpace(c.DefaultTenantID) == "" {
		return errors.New("config: GATEWAY_TENANT_SELECTION_ENABLED needs GATEWAY_DEFAULT_TENANT_ID, the tenant a token falls back to")
	}
	if c.TenantStatusCacheTTLSeconds < 0 || c.TenantStatusCacheTTLSeconds > MaxTenantStatusCacheTTLSeconds {
		return fmt.Errorf("config: GATEWAY_TENANT_STATUS_CACHE_TTL_SECONDS=%d must be between 0 and %d (0 reads the tenant on every request)",
			c.TenantStatusCacheTTLSeconds, MaxTenantStatusCacheTTLSeconds)
	}
	if c.RateLimitInvitationPerIP < 0 {
		return fmt.Errorf("config: GATEWAY_RATE_LIMIT_INVITATION_PER_IP=%d must be >= 0 (0 disables it)", c.RateLimitInvitationPerIP)
	}
	if c.RateLimitDomainPerIP < 0 {
		return fmt.Errorf("config: GATEWAY_RATE_LIMIT_DOMAIN_PER_IP=%d must be >= 0 (0 disables it)", c.RateLimitDomainPerIP)
	}
	if err := c.validateDeveloperProject(); err != nil {
		return err
	}
	if c.RepoDriver != "" && c.RepoDriver != "postgres" {
		if c.ConsoleEnabled {
			return fmt.Errorf("config: GATEWAY_CONSOLE_ENABLED needs GATEWAY_REPO_DRIVER=postgres (got %q)", c.RepoDriver)
		}
		if c.SelfServiceTenantsEnabled {
			return fmt.Errorf("config: GATEWAY_SELF_SERVICE_TENANTS_ENABLED needs GATEWAY_REPO_DRIVER=postgres (got %q)", c.RepoDriver)
		}
		if c.TenantSelectionEnabled {
			return fmt.Errorf("config: GATEWAY_TENANT_SELECTION_ENABLED needs GATEWAY_REPO_DRIVER=postgres (got %q)", c.RepoDriver)
		}
		if c.ManagedAccountsEnabled {
			return fmt.Errorf("config: GATEWAY_MANAGED_ACCOUNTS_ENABLED needs GATEWAY_REPO_DRIVER=postgres (got %q)", c.RepoDriver)
		}
	}
	if c.ManagedAccountsEnabled && c.RevocationMode != RevocationModeSession {
		return fmt.Errorf("config: GATEWAY_MANAGED_ACCOUNTS_ENABLED needs GATEWAY_REVOCATION_MODE=session (got %q)", c.RevocationMode)
	}
	if c.ManagedAccountsEnabled && c.SessionCacheTTLSeconds > MaxManagedAccountsSessionCacheTTLSeconds {
		return fmt.Errorf("config: GATEWAY_MANAGED_ACCOUNTS_ENABLED needs GATEWAY_SESSION_CACHE_TTL_SECONDS at most %d (got %d), so a revoked session stops on every replica within it",
			MaxManagedAccountsSessionCacheTTLSeconds, c.SessionCacheTTLSeconds)
	}
	if c.ManagedAccessTokenExpirySeconds < 0 {
		return fmt.Errorf("config: GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS=%d must not be negative (0 selects the default, %d)",
			c.ManagedAccessTokenExpirySeconds, DefaultManagedAccessTokenExpirySeconds)
	}
	if c.ManagedAccountsEnabled && c.ManagedAccessTokenExpirySeconds > MaxManagedAccessTokenExpirySeconds {
		return fmt.Errorf("config: GATEWAY_MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS=%d must be at most %d where GATEWAY_MANAGED_ACCOUNTS_ENABLED is on",
			c.ManagedAccessTokenExpirySeconds, MaxManagedAccessTokenExpirySeconds)
	}
	return nil
}

// AccountMergeReauthMaxAge is how recent the kept account's sign-in must be
// for MergeAccounts: the configured value, or the default when unset.
func (c *Config) AccountMergeReauthMaxAge() time.Duration {
	switch {
	case c.AccountMergeReauthMaxAgeSeconds <= 0:
		return DefaultAccountMergeReauthMaxAgeSeconds * time.Second
	case c.AccountMergeReauthMaxAgeSeconds > MaxAccountMergeReauthMaxAgeSeconds:
		// Validate refuses this at boot; a Config built in code without it
		// still never gets a longer window.
		return MaxAccountMergeReauthMaxAgeSeconds * time.Second
	default:
		return time.Duration(c.AccountMergeReauthMaxAgeSeconds) * time.Second
	}
}

// validateNonHumanIdentities refuses a server that turns non-human identities
// on without what their sign-in stands on: an issuer, which their
// assertions' audience names, and session revocation, under which their
// sessions, and the second factor of the human who enrolls a key, are read
// from the store.
func (c *Config) validateNonHumanIdentities() error {
	if !c.NonHumanIdentitiesEnabled {
		return nil
	}
	if c.RevocationMode != RevocationModeSession {
		return fmt.Errorf("config: %s requires GATEWAY_REVOCATION_MODE=%s", envNonHumanIdentitiesEnabled, RevocationModeSession)
	}
	if strings.TrimSpace(c.JWTIssuer) == "" {
		return fmt.Errorf("config: %s requires GATEWAY_JWT_ISSUER: a non-human identity's assertion names it as its audience", envNonHumanIdentitiesEnabled)
	}
	return nil
}

// ParsedLogLevel is LogLevel as a zap level, or an error naming
// GATEWAY_LOG_LEVEL when it is not one of debug, info, warn or error.
func (c *Config) ParsedLogLevel() (zapcore.Level, error) {
	switch level, err := zapcore.ParseLevel(c.LogLevel); {
	case err == nil && level >= zapcore.DebugLevel && level <= zapcore.ErrorLevel:
		return level, nil
	default:
		return zapcore.InfoLevel, fmt.Errorf("%s: %q is not one of debug, info, warn or error", EnvLogLevel, c.LogLevel)
	}
}
