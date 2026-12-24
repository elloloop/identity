// Package app builds the identity service HTTP handler from injected
// dependencies. It is shared by the production binary (cmd/identity)
// and the integration test harness (tests/integration), so that both
// exercise the exact same wiring code: middleware chain, audit logger,
// service layer, and Connect-RPC handler registration.
package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"

	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/idv"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/passkeys"
	"github.com/elloloop/identity/pkg/samlidp"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// Deps groups the injectable dependencies required to build the
// identity HTTP handler. It lets the production main.go pass real
// adapters and the integration test harness pass in-memory fakes,
// without duplicating the wiring code.
type Deps struct {
	Config   *config.Config
	Logger   *zap.Logger
	Signer   jwt.Signer
	Repo     service.Repository
	DB       service.DB
	Passkeys *passkeys.WebAuthnService
	TOTPKey  []byte

	// ProjectSecretsKey is the 32-byte AES-256 key that decrypts per-project
	// secrets at rest (hosted-flow OAuth provider secrets in a project's
	// config_json). Empty/nil on drivers without a control plane, where every
	// request pins to the default project (env OAuth providers). Decoded from
	// GATEWAY_PROJECT_SECRETS_KEY by the composition root.
	ProjectSecretsKey []byte

	// ProjectResolver resolves a request's control-plane project from its
	// credential key or Host header (see middleware.NewProjectResolver).
	// Non-nil only for the postgres driver; when nil the project-resolution
	// middleware pins every request to the configured default project. The
	// production binary wires the postgres control-plane store; tests pass
	// a fake or nil.
	ProjectResolver service.ProjectResolver

	// TenantAutoFormer auto-forms a company tenant from a new user's email
	// domain at signup. Non-nil only for the postgres driver (the only one
	// with a governance plane); when nil, signup does not auto-form tenants.
	TenantAutoFormer service.TenantAutoFormStore

	// DomainStore, TenantStore and MembershipStore back the tenant
	// domain-verification RPCs (CreateDomain / VerifyDomain /
	// ListTenantDomains). All three are non-nil ONLY for the postgres
	// driver (the only one with a governance plane); when any is nil the
	// DomainService is not constructed and those RPCs return Unimplemented.
	DomainStore     service.DomainStore
	TenantStore     service.TenantStore
	MembershipStore service.MembershipStore

	// InvitationStore backs the tenant-invitation RPCs
	// (CreateTenantInvitation / AcceptTenantInvitation /
	// ListTenantInvitations). Non-nil ONLY for the postgres driver; when nil
	// (together with the membership/tenant stores) the MembershipService is
	// not constructed and the membership RPCs return Unimplemented.
	InvitationStore service.InvitationStore

	// ManagedSetups writes managed accounts' set-up links: creating, resending
	// and revoking them, and setting an account up from one. Non-nil ONLY for
	// the postgres driver; when nil no managed account is created or set up.
	ManagedSetups service.ManagedSetupStore

	// ManagedMembers suspends, removes and resets the accounts a tenant
	// manages, with their memberships. Non-nil ONLY for the postgres driver;
	// when nil, a managed account's suspension or removal is refused and
	// ResetManagedAccount returns Unimplemented.
	ManagedMembers service.ManagedMemberStore

	// ManagedHelp records help requests about managed accounts for the
	// tenants that manage them. Non-nil ONLY for the postgres driver; when
	// nil every help request goes to the project's admins.
	ManagedHelp service.ManagedHelpStore

	// ControlPlaneStore is the project write-store backing the control-plane
	// admin RPCs (AdminCreateProject and friends). Non-nil ONLY for the
	// postgres driver; when nil (together with the tenant/membership stores)
	// the ControlPlaneAdminService is not constructed and the admin RPCs
	// return Unimplemented. Even when wired, the surface stays disabled until
	// Config.AdminAPISecret is set, except the tenant operations called with
	// a tenant_operator credential and no secret (see
	// service.ControlPlaneAdminService).
	ControlPlaneStore service.ControlPlaneProjectStore

	// UpgradeSteps records the data upgrades run once at boot. Non-nil ONLY
	// for the postgres driver, with the control plane; when nil there are
	// none to run.
	UpgradeSteps service.UpgradeStepStore

	// WebhookSubscriptions and SCIMTokens hold each project's webhook
	// subscriptions and SCIM token digest. Non-nil ONLY for the postgres
	// driver; when nil the deployment has its one project, whose
	// subscriptions and token are the environment's
	// (GATEWAY_WEBHOOK_SUBSCRIPTIONS, GATEWAY_SCIM_BEARER_TOKEN).
	WebhookSubscriptions service.WebhookSubscriptionStore
	SCIMTokens           service.SCIMTokenStore
	// ResourceServers stores each project's resource servers for delegated
	// non-human identity OAuth. Non-nil ONLY for the postgres driver, with
	// the control plane; without it the default project's are the
	// environment's (buildResourceServers).
	ResourceServers service.ResourceServerStore
	// NativeProducts holds which project claimed each native product
	// selector, which a native sign-in routes by. Non-nil ONLY for the
	// postgres driver, with the control plane; when nil a native sign-in names
	// its project by id.
	NativeProducts service.NativeProductStore

	// DirectoryCredentials is the control-plane credential read the directory
	// reads (LookupUsers, MatchTenantMemberPhones) authenticate against.
	// Non-nil ONLY for the postgres driver; when nil no DirectoryService is
	// constructed and both return Unimplemented.
	DirectoryCredentials service.DirectoryCredentialStore

	// ActiveProjects supplies authoritative project policy for guardian admission,
	// native sign-in and SCIM, regardless of which sign-in methods are enabled.
	// It is nil only on drivers without a control plane.
	ActiveProjects service.ActiveProjectStore

	// Projects lists every control-plane project for the stored-email repair
	// (RepairStoredEmails). Non-nil ONLY for the postgres driver; when nil the
	// repair covers the default project alone, the only one such a
	// deployment has.
	Projects service.ProjectLister

	// PlatformAdminStore holds the platform-admin grants (ADR-0023). Non-nil
	// ONLY for the postgres driver; when nil platform admins are off and
	// CreateFirstPlatformAdmin returns Unimplemented.
	PlatformAdminStore service.PlatformAdminStore
	// ProjectMemberStore records which console accounts manage which project
	// (ADR-0022). Non-nil ONLY for the postgres driver; with it nil the
	// project console is not built and its RPCs answer Unimplemented.
	ProjectMemberStore service.ProjectMemberStore
	// ProjectScopes resolves a project by its id, which is how the console
	// acts on the users of a project its caller is a member of. Non-nil ONLY
	// for the postgres driver; the console is not built without it.
	ProjectScopes service.ProjectScopeReader

	// LoginPolicyStore backs the operator LoginPolicy-authoring admin RPCs
	// (UpsertLoginPolicy / GetLoginPolicy / DeleteLoginPolicy) — the write
	// side of the policy the login path enforces. Non-nil ONLY for the
	// postgres driver; when nil those RPCs return Unimplemented.
	LoginPolicyStore service.LoginPolicyStore

	// LoginGovernance is the read-side bundle the login path consults to
	// enforce the LoginPolicy of the tenant that governs sign-in
	// (service.governsSignIn). Non-nil only for the postgres driver (the only
	// one with a governance plane); when nil, login imposes no policy
	// restriction.
	LoginGovernance *service.LoginGovernance

	// DNSResolver is the TXT-lookup boundary VerifyDomain uses to confirm a
	// domain's ownership challenge. nil defaults to net.DefaultResolver
	// (production). The embedding API threads a custom resolver through here
	// so a full-stack test can publish the deterministic challenge without
	// touching real DNS.
	DNSResolver service.DNSResolver

	// TOTPRecoveryPepper is the HMAC-SHA-256 key used to hash and
	// verify recovery codes. Must be >= totp.MinRecoveryPepperBytes
	// bytes long; the binary refuses to start otherwise.
	TOTPRecoveryPepper []byte

	// EmailTransport delivers outbound mail. If nil, New constructs a
	// transport from cfg via buildEmailTransport (so production code
	// only needs to populate this when a test wants a custom recorder).
	// An injected transport is taken to deliver: its Send returning nil
	// reports an invitation email as sent.
	EmailTransport email.Transport

	// SMTPDialer opens the connection to a project's own SMTP server
	// (email_delivery.source "project"). A project, not the operator, names
	// that host, so it must refuse addresses the server must not reach. Nil
	// uses the outbound guard (GATEWAY_OUTBOUND_ALLOW_CIDRS). A test or an
	// embedder may inject its own.
	SMTPDialer email.Dialer

	// SMSSender delivers outbound SMS for phone verification. If nil, New
	// constructs a sender from cfg via buildSMSSender — a log-only sender
	// when GATEWAY_SMS_ENABLED is false, otherwise the configured
	// provider (Twilio / SNS / Azure).
	SMSSender sms.Sender

	// TemplateMessageSender delivers phone verification codes as
	// messaging-app template messages, the "message" channel a project's
	// phone.channels may list. If nil, New constructs the one
	// GATEWAY_TEMPLATEMSG_PROVIDER names, and none when it names no
	// provider, which leaves the channel unavailable.
	TemplateMessageSender templatemsg.Sender

	// OAuthRegistry holds the per-provider Exchangers used for OAuth
	// login. May be nil — in that case OAuthLogin returns
	// ErrOAuthDisabled. When nil, New builds a registry from the
	// config's GATEWAY_*_CLIENT_ID/SECRET env vars (only providers
	// with both credentials set are registered).
	OAuthRegistry *oauth.Registry

	// NativeOAuthVerifier verifies native mobile-SDK ID tokens for
	// NativeOAuthLogin. May be nil — in that case New builds one from config
	// via buildNativeOAuthVerifier (which returns nil, leaving the RPC
	// disabled, unless GATEWAY_NATIVE_OAUTH_ENABLED and audiences are set).
	// Tests inject a verifier pointed at a mock JWKS through this override,
	// mirroring OAuthRegistry.
	NativeOAuthVerifier *oauth.NativeVerifier

	// IDVProvider drives identity-verification (document + selfie).
	// May be nil — in that case BeginIdentityVerification returns
	// CodeUnimplemented. Production deployments wire an Azure or
	// other real provider; tests typically pass an idv.StubProvider.
	IDVProvider idv.Provider

	// AssuranceWebVerifier is the web (captcha) arm of the client-assurance
	// layer, gating the unauthenticated auth endpoints. nil builds the
	// provider named by GATEWAY_ASSURANCE_WEB_PROVIDER; when none is
	// configured there is no web verifier at all, so browser clients cannot
	// obtain an assurance token and only the mobile-attestation arms apply.
	// Used only while GATEWAY_ASSURANCE_ENABLED is set.
	AssuranceWebVerifier assurance.Verifier

	// MetricsRegistry is the Prometheus registry the server records
	// RED metrics into. May be nil — in that case the default
	// registry is used (which is what production wants). Tests pass an
	// isolated registry so they can read counters without colliding
	// with other tests in the same process.
	MetricsRegistry prometheus.Registerer

	// SynchronousEmailSend forces request-phase credential-email sends to run
	// inline instead of on a detached goroutine, for full-stack tests that read
	// the recording mailer right after a request. Production leaves it false:
	// inline, the response time follows the account lookup and the SMTP send,
	// and so tells a caller whether the address has an account.
	SynchronousEmailSend bool

	// Clock overrides wall-clock time for AuthService when non-nil (for tests).
	Clock func() time.Time

	// TracerProvider overrides the global OpenTelemetry TracerProvider when non-nil.
	TracerProvider trace.TracerProvider

	// MeterProvider overrides the global OpenTelemetry MeterProvider when non-nil.
	MeterProvider metric.MeterProvider
}

// Built is the result of New: the assembled identity service, ready to
// mount and run. It separates construction (no goroutines) from the
// background-worker lifecycle so the embedding consumer — the container
// binary or a host server — controls when workers run via Start/Stop.
//
//   - Handler is the full middleware chain wrapping the Connect-RPC
//     handler; mount it on any HTTP/2 (or h2c) server.
//   - ConnectHandler is the Connect service implementation. The native
//     gRPC bridge registers against this so both mount surfaces share
//     one service-layer wiring.
//   - RateLimits are the per-IP limits Handler enforces, and TrustedProxies
//     the proxies whose X-Forwarded-For it honours when attributing a
//     caller. The native gRPC bridge enforces the directory limit from the
//     same limiter instances, so a client IP has one budget across both
//     surfaces.
//   - Start launches the background workers (audit flusher, sweeper);
//     it is idempotent. Stop drains them; safe to call multiple times.
type Built struct {
	Handler         http.Handler
	ConnectHandler  *identityconnect.IdentityHandler
	RateLimits      []middleware.PathLimit
	TrustedProxies  []*net.IPNet
	ProjectResolver service.ProjectResolver
	// DefaultProjectID is the project a request that names none is pinned to,
	// so the native gRPC bridge charges such a call to the budget HTTP does.
	DefaultProjectID string

	repairEmails func(ctx context.Context, apply bool) (*service.EmailRepairReport, error)
	drainEvents  func(ctx context.Context) (int, error)

	startOnce sync.Once
	stopOnce  sync.Once
	startWork func()
	stopWork  func()
}

// Start launches the background workers. Calling it more than once is a
// no-op. It is separate from New so the audit flusher and sweeper
// goroutines never start until the consumer is ready to run them.
func (b *Built) Start() {
	b.startOnce.Do(b.startWork)
}

// Stop drains the background workers. Safe to call multiple times and
// safe to call without a preceding Start.
func (b *Built) Stop() {
	b.stopOnce.Do(b.stopWork)
}

// guardianManagementPaths are the parental account-management RPCs. Every
// one of them verifies a step-up password (a bcrypt) before it does anything,
// the read-only profile view included, so a guardian holding a session can
// drive real CPU cost per call. They share ONE per-IP budget: the limiter key
// is tag+IP, so listing them under a single tag caps the surface as a whole
// rather than seven times over.
var guardianManagementPaths = []string{
	"/identity.v1.IdentityService/GetManagedChildProfile",
	"/identity.v1.IdentityService/SetManagedChildPassword",
	"/identity.v1.IdentityService/SetManagedChildUsername",
	"/identity.v1.IdentityService/RevokeManagedChildSessions",
	"/identity.v1.IdentityService/DeactivateManagedChildAccount",
	"/identity.v1.IdentityService/ReactivateManagedChildAccount",
	"/identity.v1.IdentityService/DeleteManagedChildAccount",
}

// TenantOperatorProcedures are the calls a tenant_operator credential
// authorizes. A request to one that carries the credential's header
// (middleware.TenantOperatorKeyHeader) is counted against one per-IP
// budget for them all, on the HTTP and native gRPC surfaces alike: the
// credential is read from the database on every call, as a directory
// reader's is, so the budget bounds what a caller holding a leaked public
// id can drive. A call made with the admin secret alone is not counted.
var TenantOperatorProcedures = []string{
	identityconnectgen.IdentityServiceAdminGetTenantProcedure,
	identityconnectgen.IdentityServiceAdminListTenantsProcedure,
	identityconnectgen.IdentityServiceAdminSuspendTenantProcedure,
	identityconnectgen.IdentityServiceAdminRestoreTenantProcedure,
	identityconnectgen.IdentityServiceAdminRecoverTenantOwnershipProcedure,
	identityconnectgen.IdentityServiceAdminRegisterTenantDomainProcedure,
	identityconnectgen.IdentityServiceAdminVerifyTenantDomainProcedure,
	identityconnectgen.IdentityServiceAdminListTenantDomainsProcedure,
	identityconnectgen.IdentityServiceAdminCreateTenantInvitationProcedure,
	identityconnectgen.IdentityServiceAdminCreateTenantProcedure,
	identityconnectgen.IdentityServiceAdminAddTenantAdminProcedure,
	identityconnectgen.IdentityServiceAdminAddTenantMemberProcedure,
	identityconnectgen.IdentityServiceGetLoginPolicyProcedure,
}

// nonHumanIdentityLimiter is the budget of signed attempts per non-human
// identity, over the same window as every per-address limit: a window left
// unset is the default minute, never one that renews on every attempt.
func nonHumanIdentityLimiter(cfg *config.Config) *middleware.FixedWindowLimiter {
	return middleware.NewFixedWindowLimiter(cfg.RateLimitWindow(), cfg.RateLimitNonHumanIdentityPerIdentity, 0)
}

// buildRateLimits maps the unauthenticated, abuse-prone RPC paths to
// per-IP fixed-window limiters from config. Extracted from New so the
// wiring (which path gets which quota) is unit-testable without standing up
// the whole app.
func buildRateLimits(cfg *config.Config) []middleware.PathLimit {
	window := cfg.RateLimitWindow()
	// One limiter instance shared by every guardian-management path, so the
	// budget is the surface's, not each RPC's. The login budget is the right
	// analogue: the cost driver is the same password verification.
	guardianLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0)
	// Password, username and invitation sign-up share one limiter and tag
	// (the limiter keys on tag and IP): each creates an account and hashes a
	// password, so an IP's sign-up budget is the surface's, not each RPC's.
	signupLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitSignupPerIP, 0)
	loginLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0)
	domainLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitDomainPerIP, 0)
	// Adding and removing a recovery email share one budget, and requesting a
	// phone code and removing the phone another: each is the surface's
	// budget. A removal that ends sessions clears the session cache, so one
	// source must not be able to ask for removals without bound.
	recoveryEmailLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitPasswordlessPerIP, 0)
	phoneLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitPhonePerIP, 0)
	limits := []middleware.PathLimit{
		{PathPrefix: "/identity.v1.IdentityService/BeginReauthentication", Tag: "guardian", Limiter: guardianLimiter},
		{PathPrefix: "/identity.v1.IdentityService/VerifyReauthentication", Tag: "guardian", Limiter: guardianLimiter},
		{PathPrefix: "/identity.v1.IdentityService/BeginPasskeyEligibilityVerification", Tag: "guardian", Limiter: guardianLimiter},
		{PathPrefix: "/identity.v1.IdentityService/CompletePasskeyEligibilityVerification", Tag: "guardian", Limiter: guardianLimiter},
		{
			PathPrefix: "/identity.v1.IdentityService/PasswordSignup", Tag: "signup",
			Limiter: signupLimiter,
		},
		{
			PathPrefix: "/identity.v1.IdentityService/UsernameSignup", Tag: "signup",
			Limiter: signupLimiter,
		},
		{
			PathPrefix: identityconnectgen.IdentityServiceSignUpWithTenantInvitationProcedure, Tag: "signup",
			Limiter: signupLimiter,
		},
		{
			PathPrefix: "/identity.v1.IdentityService/PasswordLogin", Tag: "login",
			Limiter: loginLimiter,
		},
		{
			// MergeAccounts verifies another account's password, so it spends
			// the same per-IP login budget (limiter and tag) as PasswordLogin:
			// it is not a second guessing budget.
			PathPrefix: "/identity.v1.IdentityService/MergeAccounts", Tag: "login",
			Limiter: loginLimiter,
		},
		{
			PathPrefix: "/identity.v1.IdentityService/RequestPasswordReset", Tag: "reset",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitResetPerIP, 0),
		},
		{
			PathPrefix: "/identity.v1.IdentityService/SendEmailVerification", Tag: "verify",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitVerifyPerIP, 0),
		},
		{
			PathPrefix: "/identity.v1.IdentityService/GetProjectEmailDelivery", Tag: "project_email_delivery",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitVerifyPerIP, 0),
		},
		{
			// Passwordless OTP request: unauthenticated, sends an email.
			// Tight per-IP quota so a single source can't pump codes at a
			// victim inbox (the per-email cooldown is the second layer).
			PathPrefix: "/identity.v1.IdentityService/RequestEmailLoginCode", Tag: "passwordless_code",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitPasswordlessPerIP, 0),
		},
		{
			// Passwordless magic-link request: same shape, same quota.
			PathPrefix: "/identity.v1.IdentityService/RequestMagicLink", Tag: "passwordless_link",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitPasswordlessPerIP, 0),
		},
		{
			// Recovery-email code request: authenticated, but each call
			// mails a code to an address the caller names, so it gets a
			// budget the size of the passwordless code's (a per-account and
			// a per-address cooldown are the second layer).
			PathPrefix: "/identity.v1.IdentityService/RequestRecoveryEmail", Tag: "recovery_email",
			Limiter: recoveryEmailLimiter,
		},
		{
			PathPrefix: "/identity.v1.IdentityService/RemoveRecoveryEmail", Tag: "recovery_email",
			Limiter: recoveryEmailLimiter,
		},
		{
			// Recovery-email code check: each call is a guess at a 6-digit
			// code, so guesses from one source are bounded across codes as
			// well as by each code's attempt cap.
			PathPrefix: "/identity.v1.IdentityService/VerifyRecoveryEmail", Tag: "recovery_email_verify",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitPasswordlessPerIP, 0),
		},
		{
			// Phone-verification OTP request: authenticated, but each call
			// sends an SMS, so a tight per-IP quota bounds cost/abuse (the
			// per-user cooldown is the second layer).
			PathPrefix: "/identity.v1.IdentityService/RequestPhoneVerification", Tag: "phone_verify",
			Limiter: phoneLimiter,
		},
		{
			PathPrefix: "/identity.v1.IdentityService/RemovePhone", Tag: "phone_verify",
			Limiter: phoneLimiter,
		},
		{
			// IDV session begin: authenticated, but every admitted call opens
			// a PAID provider session (e.g. an Azure Face liveness session)
			// plus a verification row, so cost scales with request volume the
			// same way SMS does on the phone path — a tight per-IP quota
			// bounds what one source can spend.
			PathPrefix: "/identity.v1.IdentityService/BeginIdentityVerification", Tag: "idv_begin",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitIDVPerIP, 0),
		},
		{
			// Client assurance: unauthenticated by design (the caller is
			// proving what the client IS before anyone signs in). The
			// challenge write and, on the exchange paths, an outbound
			// provider call + signature + audit row are all attacker-driven,
			// so every assurance path carries a per-IP quota.
			PathPrefix: "/identity.v1.IdentityService/CreateAssuranceChallenge", Tag: "assurance_challenge",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitAssurancePerIP, 0),
		},
		{
			PathPrefix: "/identity.v1.IdentityService/IssueAssuranceToken", Tag: "assurance_issue",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitAssurancePerIP, 0),
		},
		{
			PathPrefix: "/identity.v1.IdentityService/RefreshAssuranceToken", Tag: "assurance_refresh",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitAssurancePerIP, 0),
		},
		{
			// Anonymous sign-in creates a real user row per call, from an
			// unauthenticated caller: without a quota it is an unbounded
			// row-insert primitive. Its own budget, the size of the signup
			// budget, because what it does is account creation.
			PathPrefix: "/identity.v1.IdentityService/SignInAnonymously", Tag: "anonymous_signin",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitSignupPerIP, 0),
		},
		{
			// The upgrade probes whether an address is already registered
			// and says so plainly (unlike PasswordSignup's decoy), so
			// without a quota it is an email-enumeration oracle that walks
			// straight around the anti-enumeration work signup invests in.
			// A failed probe does not consume the anonymous account, so one
			// account can drive the whole walk.
			PathPrefix: "/identity.v1.IdentityService/UpgradeAnonymousAccount", Tag: "anonymous_upgrade",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitSignupPerIP, 0),
		},
		{
			// Parent-creates-child is account creation by an authenticated
			// adult: every admitted call hashes a password (bcrypt) on top of
			// the step-up verify the refused calls also pay, then writes a
			// user + edge + consent row. Without a quota that is the same
			// unbounded row-insert primitive SignInAnonymously would be, one
			// authentication further in. Its own budget, the size of the
			// signup budget, because what it does is account creation.
			PathPrefix: "/identity.v1.IdentityService/CreateManagedChildAccount", Tag: "managed_child_create",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitSignupPerIP, 0),
		},
		{
			// Non-human identity creation is account creation by an
			// authenticated human: each admitted call inserts a user row. The
			// per-owner cap bounds how many an owner holds, not how fast rows
			// churn through create and delete. Its own budget, the size of the
			// signup budget, for the same reason as the parent-creates-child
			// path.
			PathPrefix: "/identity.v1.IdentityService/CreateNonHumanIdentity", Tag: "non_human_identity_create",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitSignupPerIP, 0),
		},
		{
			// Tenant creation by an authenticated human: each admitted call
			// inserts a tenant and a membership row. The per-user limit
			// bounds what one account makes; this bounds one address making
			// accounts to get around it. The signup budget, for the same
			// reason as non-human identity creation.
			PathPrefix: "/identity.v1.IdentityService/CreateTenant", Tag: "tenant_create",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitSignupPerIP, 0),
		},
		{
			// Project creation by an authenticated console account: each
			// admitted call inserts a project, a membership and a credential
			// row, and a project is an isolation shard. The per-account limit
			// bounds what one account owns; this bounds one address making
			// accounts to get around it. The signup budget, for the same
			// reason as tenant creation.
			PathPrefix: identityconnectgen.IdentityServiceCreateProjectProcedure, Tag: "project_create",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitSignupPerIP, 0),
		},
		{
			// A project member's invitation of a user sends an email per
			// admitted call, as a tenant invitation does, so it spends a
			// budget of the same size.
			PathPrefix: identityconnectgen.IdentityServiceInviteProjectUserProcedure, Tag: "project_user_invite",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitInvitationPerIP, 0),
		},
		{
			// A project member's reset link for a user is an email too: the
			// budget of the reset a human asks for themselves.
			PathPrefix: identityconnectgen.IdentityServiceSendProjectUserPasswordResetProcedure, Tag: "project_user_reset",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitResetPerIP, 0),
		},
		{
			// A domain registration writes a claim row and a verification
			// looks up a DNS name the caller chose. The per-tenant cap bounds
			// one tenant; this bounds one address spreading calls across
			// tenants and accounts. Both RPCs spend one budget.
			PathPrefix: "/identity.v1.IdentityService/CreateDomain", Tag: "tenant_domain",
			Limiter: domainLimiter,
		},
		{
			PathPrefix: "/identity.v1.IdentityService/VerifyDomain", Tag: "tenant_domain",
			Limiter: domainLimiter,
		},
		{
			// Every admitted invitation sends an email from the deployment's
			// sender to an address the caller chose, and self-service
			// tenants make anyone a tenant admin. The per-tenant cap and
			// per-recipient cooldown bound one tenant; this bounds one
			// address spreading invitations across tenants and accounts.
			PathPrefix: "/identity.v1.IdentityService/CreateTenantInvitation", Tag: "tenant_invitation",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitInvitationPerIP, 0),
		},
		{
			// The address check reads who holds up to a hundred addresses a
			// call, on the caller's verified domains only. Its own budget,
			// the invitation budget's size, bounds how fast one source walks
			// a domain's mailboxes.
			PathPrefix: identityconnectgen.IdentityServiceCheckManagedAddressesProcedure, Tag: "managed_address_check",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitInvitationPerIP, 0),
		},
		{
			// Reading an invitation by its token is unauthenticated: the
			// token is long enough not to be guessed, and this bounds how
			// fast one source can try.
			PathPrefix: identityconnectgen.IdentityServiceGetTenantInvitationProcedure, Tag: "tenant_invitation_read",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitVerifyPerIP, 0),
		},
		{
			// The completion half of a login: unauthenticated (it carries a
			// purpose ticket, not a session) and it mints a token pair, so it
			// is bound by the same per-IP budget as the login paths.
			PathPrefix: "/identity.v1.IdentityService/SubmitDateOfBirth", Tag: "dob_completion",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			// The other completion half of a password login: unauthenticated,
			// bcrypts the new password and mints a token pair.
			PathPrefix: "/identity.v1.IdentityService/CompleteRequiredPasswordChange", Tag: "password_change_completion",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			// Passkey registration is session-less when it carries a
			// managed-child enrolment ticket, and completing one mints the
			// child's first token pair — a login by any other name.
			PathPrefix: "/identity.v1.IdentityService/BeginPasskeyRegistration", Tag: "passkey_register",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			PathPrefix: "/identity.v1.IdentityService/CompletePasskeyRegistration", Tag: "passkey_register",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			// Consent grant re-authenticates the adult with a step-up
			// password, so a caller holding a stolen session can drive
			// unbounded password guesses against it. Same budget, same
			// reason, as the guardian-management surface below.
			PathPrefix: "/identity.v1.IdentityService/GrantParentalConsent", Tag: "consent_grant",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			PathPrefix: "/identity.v1.IdentityService/BeginOAuthLogin", Tag: "oauth_begin",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			// Native mobile sign-in (Google/Apple ID-token verification) is a
			// login surface, bound by the same per-IP login quota as OAuthLogin.
			PathPrefix: "/identity.v1.IdentityService/NativeOAuthLogin", Tag: "native_oauth",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			PathPrefix: "/identity.v1.IdentityService/BeginPasskeyLogin", Tag: "passkey_begin",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			// Passkey-first signup: unauthenticated account creation. Its own
			// per-IP budget, the size of the signup budget, so it cannot be
			// used to mass-create accounts or pump verification mail.
			PathPrefix: "/identity.v1.IdentityService/BeginPasskeySignup", Tag: "passkey_signup",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitSignupPerIP, 0),
		},
		{
			// QR sign-in is unauthenticated at both ends the new device
			// calls: initiating writes a session row, so it is held to the
			// login budget like the other sign-in starts; polling is
			// frequent by design and has its own, larger budget.
			PathPrefix: identityconnectgen.IdentityServiceInitiateQrLoginProcedure, Tag: "qr_initiate",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			PathPrefix: identityconnectgen.IdentityServicePollQrLoginProcedure, Tag: "qr_poll",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitQrPollPerIP, 0),
		},
		{
			PathPrefix: "/identity.v1.IdentityService/VerifyTotp", Tag: "totp_verify",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			// First-admin bootstrap: the one unauthenticated, NON-secret-gated
			// admin RPC. It self-closes once any platform admin exists, but
			// while open (a fresh deployment) it must not be hammerable — a
			// tight per-IP quota bounds brute-force / probe traffic against the
			// ungated endpoint.
			PathPrefix: "/identity.v1.IdentityService/CreateFirstPlatformAdmin", Tag: "first_admin_bootstrap",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitBootstrapPerIP, 0),
		},
		{
			// Directory lookup: authenticated by a machine credential, not a
			// session, and JWT-exempt, so a caller holding only a leaked public
			// id can still drive a credential read per call. The quota bounds
			// that, and bounds how fast even a valid credential can walk the
			// directory by guessing addresses.
			PathPrefix: identityconnectgen.IdentityServiceLookupUsersProcedure, Tag: "directory_lookup",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitDirectoryPerIP, 0),
		},
		{
			PathPrefix: identityconnectgen.IdentityServiceClassifyAccountsProcedure, Tag: "account_classification",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitAccountClassificationPerIP, 0),
		},
		{
			PathPrefix: identityconnectgen.IdentityServiceGetManagedChildAuthorizationProcedure, Tag: "managed_child_authorization",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitManagedChildAuthPerIP, 0),
		},
		{
			// Phone match: authenticated like LookupUsers, so it gets the
			// same per-IP bound on credential reads, as a budget of its own.
			// The service counts each credential's calls per tenant besides.
			PathPrefix: identityconnectgen.IdentityServiceMatchTenantMemberPhonesProcedure, Tag: "directory_phone_match",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitDirectoryPerIP, 0),
		},
		{
			// SCIM: every request carries the deployment-wide bearer token,
			// checked before anything else runs. Counting every request, not
			// only refused ones, keeps the limit ahead of the check, so a
			// caller guessing the token is throttled and cannot flood the
			// audit trail with refusals.
			PathPrefix: middleware.SCIMPathPrefix, Tag: "scim",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitSCIMPerIP, 0),
		},
	}
	if cfg.ManagedAccountsEnabled {
		// A help request about a managed account mails the tenant's owners
		// and admins, so requests get the passwordless code's per-IP budget
		// on top of the tenant's and each source's daily caps.
		limits = append(limits, middleware.PathLimit{PathPrefix: identityconnectgen.IdentityServiceRequestAdminHelpProcedure, Tag: "admin_help", Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitPasswordlessPerIP, 0)})
	}
	if cfg.NonHumanIdentityDelegationEnabled {
		protocol := middleware.NewFixedWindowLimiter(window, cfg.NonHumanIdentityDelegationProtocolPerIP, 0)
		for _, path := range []string{nonHumanIdentityDelegationAuthorizePath, nonHumanIdentityDelegationTokenPath, nonHumanIdentityDelegationRevokePath, identityconnectgen.IdentityServiceGetNonHumanIdentityAuthorizationProcedure, identityconnectgen.IdentityServiceDecideNonHumanIdentityAuthorizationProcedure, identityconnectgen.IdentityServiceListNonHumanIdentityDelegationsProcedure, identityconnectgen.IdentityServiceRevokeNonHumanIdentityDelegationProcedure} {
			limits = append(limits, middleware.PathLimit{PathPrefix: path, Tag: "non_human_identity_delegation_protocol", Limiter: protocol})
		}
		limits = append(limits, middleware.PathLimit{PathPrefix: nonHumanIdentityDelegationIntrospectPath, Tag: "non_human_identity_delegation_introspection", Limiter: middleware.NewFixedWindowLimiter(window, cfg.NonHumanIdentityDelegationIntrospectionPerIP, 0)})
	}
	limits = append(limits, nonHumanIdentityRateLimits(window, cfg)...)
	limits = append(limits, oidcProviderRateLimits(window, cfg)...)
	if cfg.SAMLIDPEnabled {
		// The metadata document is public, and a project on its own key has it
		// built from a sealed key, so it is held to a per-address budget.
		limits = append(limits, middleware.PathLimit{
			PathPrefix: samlidp.MetadataPath, Tag: "saml_metadata",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitSAMLMetadataPerIP, 0),
		})
	}
	tenantOperator := middleware.NewFixedWindowLimiter(window, cfg.RateLimitDirectoryPerIP, 0)
	for _, path := range TenantOperatorProcedures {
		limits = append(limits, middleware.PathLimit{
			PathPrefix: path, Tag: "tenant_operator", Limiter: tenantOperator,
			Header: middleware.TenantOperatorKeyHeader,
		})
	}
	for _, path := range guardianManagementPaths {
		limits = append(limits, middleware.PathLimit{
			PathPrefix: path, Tag: "guardian_manage", Limiter: guardianLimiter,
		})
	}
	return finishRateLimits(cfg, limits)
}

// loadAllowedOrigins parses the process-wide CORS allowlist and logs what it
// admits. A malformed entry fails startup.
func loadAllowedOrigins(cfg *config.Config, logger *zap.Logger) (origin.Allowlist, error) {
	allowed, err := origin.ParseAllowedOrigins(cfg.AllowedOrigins, true)
	if err != nil {
		return origin.Allowlist{}, fmt.Errorf("cors config invalid: %w", err)
	}
	logger.Info("cors_allowed_origins",
		zap.Strings("origins", allowed.Exact()),
		zap.Strings("app_scheme_origins", allowed.AppSchemeOrigins()),
		zap.Strings("origin_patterns", allowed.Patterns()))
	return allowed, nil
}

// loadReturnAllowlist parses GATEWAY_OAUTH_ALLOWED_RETURN_URLS, the host's
// default return-URL allowlist: the default project's, and that of every
// project whose return_urls.source is host_default. A malformed wildcard
// entry fails startup, as a malformed CORS origin does; any other unusable
// entry is logged and ignored.
func loadReturnAllowlist(cfg *config.Config, logger *zap.Logger) (service.ReturnAllowlist, error) {
	allow, err := service.ParseReturnAllowlist(cfg.OAuthAllowedReturnURLs)
	if err != nil {
		return service.ReturnAllowlist{}, fmt.Errorf("GATEWAY_OAUTH_ALLOWED_RETURN_URLS invalid: %w", err)
	}
	for _, entry := range allow.Ignored() {
		logger.Warn("oauth_allowed_return_url_ignored",
			zap.String("entry", entry),
			zap.String("hint", "not an absolute http(s) URL without userinfo, query or fragment; it admits no return_to"))
	}
	return allow, nil
}

// hostedOAuthServed reports whether the browser-facing hosted OAuth routes
// (GET /oauth/start, /oauth/callback and /auth/code) are mounted: when the
// host's list has a usable entry, or when a control plane lets a project
// keep a list of its own. A request whose project allows no return URL is
// refused on the mounted routes; the headless BeginOAuthLogin / OAuthLogin
// RPCs work regardless.
func hostedOAuthServed(hostAllow service.ReturnAllowlist, projects service.ProjectResolver) bool {
	return hostAllow.Enabled() || projects != nil
}

// logHostedOAuthFlow records at boot whether the hosted OAuth routes are
// served and, when they are not, why.
func logHostedOAuthFlow(logger *zap.Logger, hostAllow service.ReturnAllowlist, served bool) {
	if served {
		logger.Info("oauth_hosted_flow_enabled",
			zap.Strings("host_allowed_return_urls", hostAllow.Entries()),
			zap.Strings("host_allowed_return_url_patterns", hostAllow.Patterns()),
			zap.String("detail", "each project returns only to its own return_urls; the host's list applies to the host's own projects (default, developer, staff) while their return_urls.source is unset and to projects whose return_urls.source is host_default"))
		return
	}
	hint := "set GATEWAY_OAUTH_ALLOWED_RETURN_URLS to enable GET /oauth/start, /oauth/callback and /auth/code"
	if len(hostAllow.Ignored()) > 0 {
		hint = "every GATEWAY_OAUTH_ALLOWED_RETURN_URLS entry was ignored (see oauth_allowed_return_url_ignored); fix them to enable GET /oauth/start, /oauth/callback and /auth/code"
	}
	logger.Info("oauth_hosted_flow_disabled", zap.String("hint", hint))
}

// New assembles the identity service from injected dependencies. It
// builds the middleware chain, the Connect-RPC service handler, and the
// background workers — but does NOT start the workers; the caller starts
// them with (*Built).Start once it is ready to serve, and drains them
// with (*Built).Stop on shutdown. Configuration errors (e.g. invalid
// CORS origins) are returned before any worker is constructed.
func New(deps Deps) (*Built, error) {
	logger := deps.Logger
	if logger == nil {
		logger = zap.NewNop()
	}

	if err := prepareConfig(deps.Config); err != nil {
		return nil, err
	}
	tenantGov, err := wireTenantGovernance(deps, logger)
	if err != nil {
		return nil, err
	}

	allowedOrigins, err := loadAllowedOrigins(deps.Config, logger)
	if err != nil {
		return nil, err
	}
	returnAllow, err := loadReturnAllowlist(deps.Config, logger)
	if err != nil {
		return nil, err
	}

	trustedProxies, err := middleware.ParseTrustedProxies(deps.Config.TrustedProxies)
	if err != nil {
		logger.Error("trusted_proxies_invalid", zap.Error(err))
	}
	rateLimits := buildRateLimits(deps.Config)

	// The audit logger is a boot-scoped singleton, but each write is scoped to
	// the request's project at Log time via the injected ProjectScoper: it
	// resolves the project from the request's ProjectScope (falling back to the
	// boot default) and binds the writer to that project's storage partition
	// (ADR-0002 — the Project is the data-plane shard). This keeps audit writes
	// under the SAME project ProfileService.ListAuditEvents reads from, so
	// events round-trip in a multi-project deployment. deps.DB is captured by
	// the closure so the scoper rebinds the live boot DB per request.
	bootDB := deps.DB
	defaultProjectID := deps.Config.DefaultProjectID
	auditLog := audit.NewLogger(bootDB, defaultProjectID, logger).
		WithProjectScoper(func(ctx context.Context) (audit.NodeWriter, string) {
			scopedDB, projectID := service.ScopedDB(ctx, bootDB, defaultProjectID)
			if scopedDB == nil {
				// Preserve audit.Logger's nil-writer contract: hand back a
				// typed nil so the logger's nil check fires, rather than a
				// non-nil interface wrapping a nil *DB.
				return nil, projectID
			}
			return scopedDB, projectID
		})

	// Garbage-collection sweeper for expired ephemeral rows (#94) plus the
	// self-service account-deletion purge and the audit-log retention sweep
	// (GDPR Art 5(1)(e)). Disabled when SweeperIntervalSeconds <= 0 — deployers
	// who already run their own GC, and the unit-test harness, both flip it off
	// via GATEWAY_SWEEPER_INTERVAL_SECONDS=0. Constructed below once adminSvc
	// (the account purger) exists.
	var sweep *sweeper

	// Background-worker lifecycle. The audit flusher and sweeper do NOT
	// start in New — they start when the consumer calls (*Built).Start,
	// so an embedding host controls when goroutines run, and drain when
	// it calls (*Built).Stop. Until Start runs, audit writes happen
	// synchronously on the calling goroutine (audit.Logger falls back to
	// sync mode), so a never-started Built is still correct, just slower.
	var stopAudit, stopSweeper func()
	// Event-worker lifecycle hooks; populated below only when outbound
	// eventing is enabled (else they stay nil and the worker never runs).
	var startEvents, stopEvents func()
	startWork := func() {
		// Move audit writes off the auth hot path. Drops are counted and
		// surfaced via auditLog.DroppedCount().
		stopAudit = auditLog.StartAsync(deps.Config.AuditQueueSize)
		if sweep != nil {
			stopSweeper = sweep.start()
		}
		if startEvents != nil {
			startEvents()
		}
	}
	stopWork := func() {
		if stopEvents != nil {
			stopEvents()
		}
		if stopSweeper != nil {
			stopSweeper()
		}
		if stopAudit != nil {
			stopAudit()
		}
	}

	// Session cache + metric for mode=session. mode=ttl returns a nil
	// cache (and the middleware wrapper falls back to the zero-cost
	// AuthMiddleware). The Repository wrapper invalidates the cache on
	// same-process revokes so a forced revoke is visible on the very
	// next request rather than at the next TTL boundary.
	var sessionCache *middleware.SessionCache
	repo := deps.Repo
	if deps.Config.RevocationMode == config.RevocationModeSession {
		sessionMetrics, err := middleware.NewSessionMetricsWithMeter(deps.MetricsRegistry, deps.MeterProvider)
		if err != nil {
			return nil, fmt.Errorf("session metrics: %w", err)
		}
		sessionCache = middleware.NewSessionCache(repo, deps.Config.SessionCacheTTL(), sessionMetrics)
		repo = middleware.WrapSessionRepository(repo, sessionCache)
	}

	senders, err := buildOutboundSenders(deps, auditLog, logger)
	if err != nil {
		return nil, err
	}
	mailer := senders.mailer

	// An embedder's registry is opaque, so only an env-built one can be rebuilt
	// with a host's own client (ADR-0019).
	oauthRegistry := deps.OAuthRegistry
	var envOAuthBuilder service.EnvOAuthProviderBuilder
	if oauthRegistry == nil {
		oauthRegistry = buildOAuthRegistry(deps.Config, logger)
		envOAuthBuilder = envOAuthProviderBuilder(deps.Config)
	}
	oauthRegistry = wrapOAuthRegistry(oauthRegistry)

	nativeVerifier := nativeOAuthVerifier(deps, logger)

	// User-lifecycle eventing (#261): webhooks disabled yields a nil publisher
	// (the service treats nil as the no-op path) and nil lifecycle hooks; enabled,
	// an outbox-backed publisher plus a background worker deliver signed webhooks.
	// Extracted to buildEventing so New's wiring stays flat.
	// Each project's webhook subscriptions and SCIM token, read the one way
	// this driver allows; with a control plane, the environment's values are
	// imported into their projects once, here.
	regs, err := buildProjectRegistrations(deps, auditLog, logger)
	if err != nil {
		return nil, err
	}
	eventPublisher, startEvents, stopEvents, drainEvents, err := buildEventing(deps, regs, logger)
	if err != nil {
		return nil, err
	}

	authSvc := service.NewAuthServiceWithOAuth(
		repo, deps.Config, deps.Signer, deps.Passkeys,
		auditLog, deps.TOTPKey, deps.TOTPRecoveryPepper, mailer, senders.sms, logger,
		oauthRegistry,
	).WithTenantAutoFormer(deps.TenantAutoFormer).
		WithLoginGovernance(deps.LoginGovernance).
		// A nil reader refuses every tenant selection: the switch is off,
		// or the driver has no governance stores (memory, SQLite).
		WithTenantSelection(tenantGov.selection).
		// The reach rule reads tenant roles whether or not selection is on.
		WithTenantReach(tenantReachReader(deps)).
		WithOpenInvitations(deps.InvitationStore).
		WithManagedAccounts(deps.ManagedSetups, deps.TenantStore).
		WithManagedMemberships(managedMembershipReader(deps), managedTenantStatusReader(deps)).
		WithManagedHelp(deps.ManagedHelp).
		WithDomainJoin(deps.DomainStore, deps.TenantStore).
		WithMailDelivery(senders.mailDelivers).
		WithTemplateMessages(senders.templates).
		WithProjectSecretVault(service.NewProjectSecretVault(deps.ProjectSecretsKey)).
		WithEventPublisher(eventPublisher).
		WithActiveProjects(deps.ActiveProjects).
		WithNativeProductRoutes(deps.NativeProducts).
		WithNativeOAuth(nativeVerifier).
		WithProjectOAuthSecrets(deps.ProjectSecretsKey, observability.WrapOAuthExchanger).
		WithEnvOAuthProviders(envOAuthBuilder).
		WithHostReturnAllowlist(returnAllow).
		WithNonHumanIdentityLimiter(nonHumanIdentityLimiter(deps.Config))
	if authSvc, err = withAuthDispatch(authSvc, deps); err != nil {
		return nil, err
	}
	if deps.Clock != nil {
		authSvc = authSvc.WithClock(deps.Clock)
	}
	adminSvc := service.NewAdminService(repo, deps.DB, deps.Config.DefaultProjectID, auditLog, deps.Config, mailer, logger).
		WithEventPublisher(eventPublisher).
		WithManagedSetups(deps.ManagedSetups)
	// Guardian-initiated erasure of a managed child account runs the admin
	// service's hard-delete cascade rather than a second copy of it.
	authSvc = authSvc.WithAccountPurger(adminSvc)

	// Now that the account purger (adminSvc) exists, build the sweeper. It runs
	// the ephemeral-row GC AND the account-deletion purge on the same tick.
	sweep = newSweeper(
		deps.Repo,
		adminSvc,
		deps.Config.SweeperIntervalSeconds,
		deps.Config.SweeperBatchSize,
		deps.Config.SweeperGraceSeconds,
		deps.Config.AuditRetentionDays,
		deps.Config.AssuranceDeviceRetentionDays,
		logger,
	).withMeterProvider(deps.MeterProvider)
	configureAnonymousRetentionSweep(sweep, deps)
	configureNonHumanIdentityDelegationSweep(sweep, deps)
	configureOIDCProviderSweep(sweep, deps)
	configureNonHumanIdentitySweep(sweep, deps, authSvc)
	groupsSvc := service.NewGroupService(deps.DB, deps.Config.DefaultProjectID, auditLog, logger)
	helpSvc := service.NewHelpService(deps.DB, deps.Config.DefaultProjectID, auditLog, logger).WithAdminHelpRouter(authSvc)
	// COPPA data-minimization: one minimizer derived from the age gate +
	// GATEWAY_MINOR_DATA_MINIMIZATION, shared by the profile and IDV services
	// so the "is this a minimized child?" rule lives in one place. A no-op
	// when either toggle is off.
	minorData := service.NewMinorDataMinimizer(
		deps.Config.MinorDataMinimization,
		service.BuildAgeGate(deps.Config, logger),
		nil,
	)

	profileSvc := service.NewProfileService(repo, deps.DB, deps.Config.DefaultProjectID, auditLog, logger).
		WithMinorDataMinimizer(minorData).
		WithLoginGovernance(deps.LoginGovernance).
		WithServerConfig(deps.Config).
		WithActiveProjects(deps.ActiveProjects).
		WithHostBounds(service.NewHostBounds(deps.Config)).
		WithManagedStanding(managedMembershipReader(deps), managedTenantStatusReader(deps))

	idvSvc, err := buildIdentityVerification(deps, repo, minorData, logger)
	if err != nil {
		return nil, err
	}

	if err := wireHostIntegrations(deps, senders, oauthRegistry.Providers(), returnAllow, authSvc, auditLog, logger); err != nil {
		return nil, err
	}

	domainSvc := buildDomainService(deps, repo, auditLog, logger)
	users := service.RepositoryUserDirectory(repo)
	sessions := sessionInvalidator(sessionCache)
	membershipSvc := buildMembershipService(deps, repo, users, mailer, senders.mailDelivers, auditLog, logger, sessions)
	if membershipSvc != nil {
		membershipSvc = membershipSvc.WithNoticeDispatch(authSvc).WithNonHumanIdentityReach(authSvc)
	}
	if err := importNativeProducts(deps, auditLog, logger); err != nil {
		return nil, err
	}
	controlAdminSvc := buildControlPlaneAdminService(deps, users, auditLog, logger, sessions)
	if controlAdminSvc != nil {
		controlAdminSvc.WithTenantSetup(domainSvc, membershipSvc, deps.ProjectScopes)
	}
	configureStaff(controlAdminSvc, deps, repo, logger)
	configureNonHumanIdentityOperator(controlAdminSvc, authSvc, membershipSvc, deps)
	oidcProvider, err := buildOIDCProvider(deps, authSvc, groupsSvc, membershipSvc, controlAdminSvc)
	if err != nil {
		return nil, err
	}
	directorySvc := buildDirectoryService(deps, repo, auditLog, logger)
	handler := identityconnect.NewIdentityHandler(authSvc, adminSvc, groupsSvc, helpSvc, profileSvc, idvSvc, domainSvc, membershipSvc, controlAdminSvc, directorySvc, deps.Config)
	handler.WithManagedChildAuthorization(buildManagedChildAuthorization(deps, authSvc, logger))
	handler.WithOIDCProvider(oidcProvider)
	consoleSvc := buildProjectConsole(deps, consoleAccounts{repo: repo, users: users, admin: adminSvc, auth: authSvc}, senders.mailDelivers, auditLog, logger)
	handler.WithProjectConsole(consoleSvc)
	linkProjectConsole(consoleSvc, oidcProvider, authSvc, controlAdminSvc)
	handler.WithAccountClassification(buildAccountClassification(deps, authSvc, logger))

	resourceServers, err := wireProjectRecords(deps, regs, controlAdminSvc, consoleSvc, auditLog, logger)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	if err := mountIdentityService(mux, deps, authSvc, handler, resourceServers.resolver); err != nil {
		return nil, err
	}

	// Default auth UI (login/signup). Rendered per request so it offers
	// exactly the sign-in options the resolved project enables server-side.
	mux.Handle("/auth/", ui.Handler(authSvc))
	mountProjectConsole(mux, deps.Config, consoleSvc, authSvc)
	mountOIDCProvider(mux, deps.Config, oidcProvider, authSvc)
	hostedServed := hostedOAuthServed(returnAllow, deps.ProjectResolver)
	logHostedOAuthFlow(logger, returnAllow, hostedServed)
	if hostedServed {
		(&hostedOAuthHandler{auth: authSvc, logger: logger}).register(mux)
	}

	warnMergeWithoutWebhooks(deps.Config, logger)
	// Inbound SCIM 2.0 provisioning (#260); see mountSCIM.
	if err := mountSCIM(mux, deps, regs.scimTokens, repo, auditLog, eventPublisher, logger); err != nil {
		return nil, err
	}

	// SAML 2.0 IdP surface (#255). Mounted only when GATEWAY_SAML_IDP_ENABLED
	// is set with valid signing material; a disabled deployment registers no
	// routes, so /saml/* returns 404 (unchanged behavior). Each project then
	// serves its own identity, and only once it turned SAML on.
	samlIssuer, err := buildSAMLIssuer(deps.Config, logger)
	if err != nil {
		return nil, fmt.Errorf("saml issuer: %w", err)
	}
	(&samlHandler{resolver: service.NewSAMLIDPResolver(deps.Config, samlIssuer, service.NewProjectSecretVault(deps.ProjectSecretsKey)), logger: logger}).register(mux)

	rpcMetrics, err := middleware.NewRPCMetricsWithMeter(deps.MetricsRegistry, deps.MeterProvider)
	if err != nil {
		return nil, fmt.Errorf("rpc metrics: %w", err)
	}

	// Order (outermost runs first on request path):
	//   logging → recover → health → project → CORS → product → client-IP → rate-limit → JWKS → auth → project-guard → metrics → Connect
	// client-IP must precede rate-limit (the limiter keys on the resolved
	// IP). health is the outermost functional hop so liveness/readiness
	// probes short-circuit before any per-request work — including the
	// project resolver's Host lookup, which must not run on probe traffic.
	// The project resolver runs just OUTSIDE CORS (and thus outside auth,
	// rate-limit and the rest) so the resolved project is in context for the
	// CORS middleware — including the unauthenticated OPTIONS preflight,
	// which carries no credential key and so resolves by Host. CORS layers
	// the resolved project's per-project allow-list on top of the global
	// floor and short-circuits the preflight before rate-limit, so a
	// preflight is never rate-limited. The resolver still precedes auth and
	// the service layer, and pins the default project when no control-plane
	// resolver is wired. product resolution sits just INSIDE CORS, so it is
	// skipped for a short-circuited preflight but stamps every real request —
	// including the ones the rate limiter or auth will reject — with the
	// X-Product slug the session-issuing paths gate on. metrics sits just
	// outside the Connect mux so it observes every RPC's final status,
	// including any failure synthesized by the otelconnect interceptor.
	var chain http.Handler = mux
	chain = middleware.MetricsMiddleware(rpcMetrics)(chain)
	// Project-scope guard runs just after auth (which surfaces the verified
	// project), rejecting an access token replayed across projects.
	chain = middleware.NewProjectScopeGuard(logger)(chain)
	chain = middleware.NonHumanIdentityGate(authSvc, logger)(chain)
	chain = middleware.SessionAuthMiddleware(
		deps.Signer, tenantGov.tokens, deps.Config.JWTAudience,
		deps.Config.JWTRequireAudience, sessionCache,
	)(chain)
	chain = middleware.JWKSMiddleware(deps.Signer)(chain)
	chain = middleware.RateLimitMiddleware(rateLimits, logger)(chain)
	chain = middleware.ClientIPMiddleware(trustedProxies)(chain)
	chain = middleware.NewProductResolver(deps.Config.DefaultProduct)(chain)
	chain = middleware.CORSMiddleware(allowedOrigins)(chain)
	defaultProject, err := buildDefaultProject(deps, logger)
	if err != nil {
		return nil, err
	}
	projectResolver := service.NewCachingProjectResolver(deps.ProjectResolver, deps.Config.ProjectResolutionCacheTTL(), deps.Config.ProjectResolutionCacheMaxEntries)
	chain = middleware.NewProjectResolver(defaultProject, projectResolver, logger)(chain)
	chain = nonHumanIdentityDelegationRequestBounds(deps.Config, chain)
	chain = oidcProviderRequestBounds(deps.Config, chain)
	chain = middleware.HealthMiddleware(newDBReadinessProbe(deps.DB), chain)
	chain = middleware.RecoverMiddleware(logger)(chain)
	chain = middleware.RequestTelemetryMiddleware(middleware.RequestTelemetryConfig{
		Logger:          logger,
		TracerProvider:  deps.TracerProvider,
		TrustedCallers:  deps.Config.TraceTrustedCallerList(),
		TrustAllCallers: deps.Config.TraceTrustAllCallers,
		ResolveCaller:   buildCallerResolver(deps),
	})(chain)

	return &Built{
		Handler:         chain,
		ConnectHandler:  handler,
		RateLimits:      rateLimits,
		TrustedProxies:  trustedProxies,
		ProjectResolver: projectResolver,

		DefaultProjectID: deps.Config.DefaultProjectID,
		startWork:        startWork,
		stopWork:         stopWork,
		repairEmails:     emailRepair(deps, adminSvc),
		drainEvents:      drainEvents,
	}, nil
}

// buildDefaultProject is the pin the project resolver stamps on a request that
// resolves to the default project, which has no config_json: what the
// operator's GATEWAY_* settings say about it.
func buildDefaultProject(deps Deps, logger *zap.Logger) (middleware.DefaultProject, error) {
	// Build the env-configured default project's access policy once, failing the
	// boot loudly if the operator supplied an invalid mode/allowlist. The
	// resolver stamps it onto the default-project pin so the access guard is
	// deny-by-default until GATEWAY_DEFAULT_PROJECT_ACCESS_MODE opens it.
	defaultAccess, err := service.NewDefaultProjectAccess(deps.Config)
	if err != nil {
		// Name the knobs the operator actually set: the shared validator speaks
		// config_json ("access.blocked_domains"), which is the right wording for
		// a project's stored config and the wrong one for a container that just
		// died holding only GATEWAY_* variables.
		return middleware.DefaultProject{}, fmt.Errorf(
			"default project access config (check GATEWAY_DEFAULT_PROJECT_ACCESS_MODE, "+
				"GATEWAY_DEFAULT_PROJECT_ADMIT_TENANT_INVITATIONS, GATEWAY_DEFAULT_PROJECT_ADMIT_DOMAIN_JOIN, "+
				"GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS, GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS_SELF_SERVICE, "+
				"GATEWAY_DEFAULT_PROJECT_ALLOWED_EMAILS, GATEWAY_DEFAULT_PROJECT_ALLOWED_DOMAINS, "+
				"GATEWAY_DEFAULT_PROJECT_BLOCK_PUBLIC_EMAIL_DOMAINS, "+
				"GATEWAY_DEFAULT_PROJECT_BLOCKED_EMAIL_DOMAINS, "+
				"GATEWAY_DEFAULT_PROJECT_EXEMPT_EMAILS): %w", err,
		)
	}
	defaultAccounts, err := buildDefaultProjectAccounts(deps.Config, defaultAccess, logger)
	if err != nil {
		return middleware.DefaultProject{}, err
	}
	logBootNotices(deps.Config, defaultAccess, logger)
	return middleware.DefaultProject{
		ProjectID:         deps.Config.DefaultProjectID,
		StorageScopeID:    deps.Config.DefaultTenantID,
		PrimaryAuthDomain: deps.Config.DefaultPrimaryAuthDomain(),
		Access:            defaultAccess,
		// The default project has no config_json, so its anonymous
		// policy comes from GATEWAY_ANONYMOUS_* — in the same shape a
		// control-plane project parses out of its own config, so the
		// resolver stamps one type either way. Deliberately NOT derived
		// from the access mode: the two gate different things.
		Anonymous: service.ProjectAnonymousConfig{Enabled: deps.Config.AnonymousEnabled},
		Accounts:  defaultAccounts,
		Tenants:   service.ProjectTenantsConfig{SelfService: deps.Config.SelfServiceTenantsEnabled},
		Host:      deps.Config,
	}, nil
}

// nativeOAuthVerifier resolves the native-OAuth verifier into the
// service-layer seam: an embedder's, else one built from config. Only a
// non-nil concrete verifier is assigned, so the interface stays a true nil
// when native login is disabled — boxing a typed-nil *oauth.NativeVerifier
// would make WithNativeOAuth's "nil disables the RPC" guard read non-nil.
func nativeOAuthVerifier(deps Deps, logger *zap.Logger) service.NativeIDTokenVerifier {
	if v := deps.NativeOAuthVerifier; v != nil {
		return v
	}
	if v := buildNativeOAuthVerifier(deps.Config, logger); v != nil {
		return v
	}
	return nil
}

// withAuthDispatch sets how the auth service sends: credential emails are
// dispatched asynchronously in the served deployment so SMTP latency cannot
// time the gated send/no-send decision (tests that read the mailer
// synchronously opt out via Deps.SynchronousEmailSend), and managed-account
// help requests are counted where managed accounts are on.
func withAuthDispatch(authSvc *service.AuthService, deps Deps) (*service.AuthService, error) {
	var err error
	if !deps.SynchronousEmailSend {
		if authSvc, err = authSvc.WithAsyncEmailDispatchWithMeter(deps.MetricsRegistry, deps.MeterProvider); err != nil {
			return nil, err
		}
	}
	if deps.Config.ManagedAccountsEnabled {
		if authSvc, err = authSvc.WithManagedHelpMetricsWithMeter(deps.MetricsRegistry, deps.MeterProvider); err != nil {
			return nil, err
		}
	}
	return authSvc, nil
}

// wireProjectRecords gives the operator and console services, where they
// exist, each project's webhook subscriptions, SCIM token and resource
// servers, and returns the resource servers for the delegation endpoints.
func wireProjectRecords(
	deps Deps, regs projectRegistrations, controlAdminSvc *service.ControlPlaneAdminService, consoleSvc *service.ProjectConsoleService,
	auditLog *audit.Logger, logger *zap.Logger,
) (projectResourceServers, error) {
	resourceServers, err := buildResourceServers(deps, auditLog, logger)
	if err != nil {
		return projectResourceServers{}, err
	}
	if controlAdminSvc != nil {
		controlAdminSvc.WithProjectRegistrations(regs.webhooks, regs.scim, deps.ProjectScopes)
		controlAdminSvc.WithResourceServers(resourceServers.manager, deps.ProjectScopes)
	}
	if consoleSvc != nil {
		consoleSvc.WithProjectRegistrations(regs.webhooks, regs.scim)
		consoleSvc.WithResourceServers(resourceServers.manager)
	}
	return resourceServers, nil
}

// linkProjectConsole connects the project console, when there is one, to the
// services that hand its links and invitations to it.
func linkProjectConsole(consoleSvc *service.ProjectConsoleService, oidcProvider *service.OIDCProviderService, authSvc *service.AuthService, controlAdminSvc *service.ControlPlaneAdminService) {
	if consoleSvc == nil {
		return
	}
	if oidcProvider != nil {
		consoleSvc.WithOIDCProvider(oidcProvider)
	}
	// An invitation that appoints a project's owner is accepted like any
	// account invitation, and the console decides what it grants.
	authSvc.WithOwnerInvitations(consoleSvc)
	// The console is the developer project's app, so the reset and
	// verification links that project mails go to it.
	authSvc.WithConsoleLinks(consoleSvc)
	if controlAdminSvc != nil {
		controlAdminSvc.WithProjectConsole(consoleSvc)
	}
}

// outboundSenders are the transports New hands the services: mail, with
// whether its Send reports delivery (buildEmailTransport), SMS, and template
// messages (nil when no provider is wired, which leaves that channel
// unavailable).
type outboundSenders struct {
	mailer       email.Transport
	mailDelivers bool
	sms          sms.Sender
	templates    templatemsg.Sender
}

// smtpDialTimeout bounds how long the connection to a project's own SMTP
// server may take to open.
const smtpDialTimeout = 10 * time.Second

// projectSMTPDialer is the dialer for a project's own SMTP server: the one the
// deployment injected, else the outbound guard on the operator's policy, which
// resolves the host itself and refuses any address that policy does not allow,
// so a project cannot aim the server's connections at its own network.
func projectSMTPDialer(deps Deps) (email.Dialer, error) {
	if deps.SMTPDialer != nil {
		return deps.SMTPDialer, nil
	}
	policy, err := deps.Config.OutboundPolicy()
	if err != nil {
		return nil, fmt.Errorf("outbound policy: %w", err)
	}
	return policy.NewDialer(smtpDialTimeout), nil
}

// buildOutboundSenders takes each sender the embedder wired in deps and
// builds the others from the config. The message channel's sender is the one
// GATEWAY_TEMPLATEMSG_PROVIDER names; no provider builds none, and neither
// does local_capture, since the service mails those codes itself.
func buildOutboundSenders(deps Deps, auditLog *audit.Logger, logger *zap.Logger) (outboundSenders, error) {
	out := outboundSenders{
		mailer: deps.EmailTransport, mailDelivers: deps.EmailTransport != nil,
		sms: deps.SMSSender, templates: deps.TemplateMessageSender,
	}
	if out.mailer == nil {
		out.mailer, out.mailDelivers = buildEmailTransport(deps.Config, logger)
	}
	smtpDialer, err := projectSMTPDialer(deps)
	if err != nil {
		return outboundSenders{}, err
	}
	out.mailer = service.NewProjectMailTransport(service.ProjectMailTransportDeps{
		Config:           deps.Config,
		Host:             observability.WrapMailer(out.mailer),
		HostDelivers:     out.mailDelivers,
		DefaultProjectID: deps.Config.DefaultProjectID,
		Projects:         deps.ActiveProjects,
		Vault:            service.NewProjectSecretVault(deps.ProjectSecretsKey),
		Dialer:           smtpDialer,
		Audit:            auditLog,
		Logger:           logger,
	})
	if out.sms == nil {
		if out.sms, err = buildSMSSender(deps.Config, logger); err != nil {
			return outboundSenders{}, fmt.Errorf("sms sender: %w", err)
		}
	}
	smsProvider := deps.Config.SMSProvider
	if smsProvider == "" {
		smsProvider = "custom"
	}
	out.sms = observability.WrapSMSSender(smsProvider, out.sms)
	if out.templates == nil && deps.Config.TemplateMessageProvider == config.TemplateMessageProviderWhatsAppCloud {
		if out.templates, err = buildWhatsAppCloudSender(deps.Config, logger); err != nil {
			return outboundSenders{}, fmt.Errorf("template message sender: %w", err)
		}
	}
	if out.templates != nil {
		tmProvider := deps.Config.TemplateMessageProvider
		if tmProvider == "" {
			tmProvider = "custom"
		}
		out.templates = observability.WrapTemplateMessageSender(tmProvider, out.templates)
	}
	return out, nil
}

// logBootNotices logs what an operator should know about the config at boot
// without it failing the boot.
func logBootNotices(cfg *config.Config, defaultAccess service.ProjectAccessConfig, logger *zap.Logger) {
	// Surface the retention adjustment Load makes when the operator never
	// chose a window: silent is wrong (the effective value differs from the
	// documented default), but failing the boot is worse — see Load.
	if from := cfg.AnonymousRetentionRaisedFrom; from > 0 {
		logger.Info("anonymous_retention_raised",
			zap.Int("from_days", from),
			zap.Int("to_days", cfg.AnonymousRetentionDays),
			zap.String("reason", "the default window did not outlive GATEWAY_REFRESH_EXPIRY_SECONDS; "+
				"anonymous users would have been reaped while their only credential was still valid"),
			zap.String("hint", "set GATEWAY_ANONYMOUS_RETENTION_DAYS explicitly to choose the window"))
	}
	if cfg.PasskeyRelyingPartiesConfigured() {
		logger.Info("passkey_relying_parties_per_host",
			zap.Strings("hosts", cfg.PasskeyRelyingPartyHosts()))
	}
	// Default-DENY is safe but easy to trip into unknowingly: warn loudly when
	// the default project denies all auth, so a fresh deployment that forgot to
	// open it isn't silently locked out with no signal.
	if defaultAccess.Mode == service.AccessModeClosed || defaultAccess.Mode == "" {
		logger.Warn("default_project_access_closed",
			zap.String("hint", "default project denies all authentication; set GATEWAY_DEFAULT_PROJECT_ACCESS_MODE=open (or allowlist/invite) to admit users"))
	}
}

// emailRepair binds the stored-email repair to every project: the control
// plane's, or the default project alone on a driver without one.
func emailRepair(deps Deps, adminSvc *service.AdminService) func(ctx context.Context, apply bool) (*service.EmailRepairReport, error) {
	return func(ctx context.Context, apply bool) (*service.EmailRepairReport, error) {
		projectIDs := []string{deps.Config.DefaultProjectID}
		if deps.Projects != nil {
			ids, err := deps.Projects.ListProjectIDs(ctx)
			if err != nil {
				return nil, fmt.Errorf("list projects: %w", err)
			}
			projectIDs = ids
		}
		return adminSvc.RepairStoredEmails(ctx, projectIDs, apply)
	}
}

// RepairStoredEmails runs the stored-email repair over every project (see
// service.AdminService.RepairStoredEmails). With apply false it writes nothing
// and reports what it would do.
func (b *Built) RepairStoredEmails(ctx context.Context, apply bool) (*service.EmailRepairReport, error) {
	return b.repairEmails(ctx, apply)
}

// DrainEvents delivers the webhook events already queued, retrying as the
// worker does, until none is left or ctx ends, and returns how many were not
// delivered: still queued, or abandoned after the worker's last attempt. It is for a process that emits events and then exits, such as
// a one-shot repair run, which would otherwise drop what its in-memory outbox
// holds; a serving process delivers with the background worker Start runs.
// With webhooks off there is nothing to deliver.
func (b *Built) DrainEvents(ctx context.Context) (int, error) {
	if b.drainEvents == nil {
		return 0, nil
	}
	return b.drainEvents(ctx)
}

// buildConnectHandlerOptions returns the Connect outcome/tracing interceptor
// plus any Connect-level options.
func buildConnectHandlerOptions(tp trace.TracerProvider) ([]connect.HandlerOption, error) {
	if tp == nil {
		tp = otel.GetTracerProvider()
	}
	interceptor := identityconnect.NewOutcomeInterceptor(tp)
	return []connect.HandlerOption{connect.WithInterceptors(interceptor)}, nil
}

func buildCallerResolver(deps Deps) func(r *http.Request) (string, []string, []string) {
	checkMachine := !deps.Config.TraceTrustAllCallers && len(deps.Config.TraceTrustedCallerList()) > 0
	adminSecret := ""
	if deps.Config != nil {
		adminSecret = deps.Config.AdminAPISecret
	}
	return func(r *http.Request) (string, []string, []string) {
		if adminSecret != "" {
			if presented := r.Header.Get(middleware.AdminAPISecretHeader); presented != "" &&
				subtle.ConstantTimeCompare([]byte(presented), []byte(adminSecret)) == 1 {
				return "admin", []string{"service:admin"}, []string{"admin", "service:admin"}
			}
		}
		if deps.Signer != nil && deps.Config != nil {
			if raw := r.Header.Get("Authorization"); strings.HasPrefix(raw, "Bearer ") {
				tok := strings.TrimPrefix(raw, "Bearer ")
				if tok != "" {
					if claims, err := jwt.VerifyAccessToken(tok, deps.Signer, "", deps.Config.JWTAudience, deps.Config.JWTRequireAudience); err == nil {
						ids, keys := observability.VerifiedIDsFromJWT(claims)
						return "", ids, keys
					}
				}
			}
		}
		if checkMachine {
			machineHeaders := []struct {
				header string
				kind   string
				store  service.DirectoryCredentialStore
			}{
				{identityconnect.DirectoryKeyHeader, service.CredentialKindDirectoryReader, deps.DirectoryCredentials},
				{identityconnect.AccountClassifierKeyHeader, service.CredentialKindAccountClassifier, deps.DirectoryCredentials},
				{identityconnect.ManagedChildKeyHeader, service.CredentialKindManagedChildReader, deps.DirectoryCredentials},
				{middleware.TenantOperatorKeyHeader, service.CredentialKindTenantOperator, deps.ControlPlaneStore},
			}
			for _, h := range machineHeaders {
				if h.store == nil {
					continue
				}
				raw := r.Header.Get(h.header)
				if raw == "" {
					continue
				}
				if cred, ok := service.VerifyMachineCredential(r.Context(), h.store, h.kind, raw); ok && cred != nil {
					ids := []string{"credential:" + cred.ID, "project:" + cred.ProjectID}
					keys := []string{cred.Kind, cred.ID, cred.PublicID, "credential:" + cred.ID, "project:" + cred.ProjectID}
					return cred.Kind, ids, keys
				}
			}
		}
		return "", nil, nil
	}
}

// buildEventing wires user-lifecycle eventing (#261). Webhooks disabled returns
// a nil publisher — the service treats nil as the no-op events.Discard — and nil
// start/stop hooks so no worker runs. Enabled, it returns an outbox-backed
// publisher plus start/stop hooks that gate a background webhook worker
// (retry/backoff), so the embedding host controls when its goroutine runs, and
// a drain that delivers what is queued without that goroutine (Built.DrainEvents).
// The in-memory outbox backs the single-node tier; a durable SQL outbox is a
// follow-up. An event reaches only its own project's subscriptions, read
// from regs, and each delivery connects through the outbound guard.
func buildEventing(deps Deps, regs projectRegistrations, logger *zap.Logger) (events.Publisher, func(), func(), func(context.Context) (int, error), error) {
	if !deps.Config.WebhooksEnabled {
		return nil, nil, nil, nil, nil
	}
	outbox := events.NewMemoryOutbox()
	pub := events.NewOutboxPublisher(outbox, regs.subscriptions, randomEventID, time.Now, logger)
	worker := events.NewWorker(events.WorkerConfig{
		Store:         outbox,
		Subscriptions: regs.subscriptions,
		Sender:        regs.sender,
		Policy: events.RetryPolicy{
			MaxAttempts: deps.Config.WebhooksMaxAttempts,
			BaseDelay:   time.Duration(deps.Config.WebhooksBackoffBaseSeconds) * time.Second,
			MaxDelay:    time.Duration(deps.Config.WebhooksBackoffMaxSeconds) * time.Second,
		},
		Interval:    time.Duration(deps.Config.WebhooksWorkerIntervalSeconds) * time.Second,
		Batch:       deps.Config.WebhooksBatchSize,
		Logger:      logger,
		FailureHook: newWebhookFailureHook(logger),
	})
	ctx, cancel := context.WithCancel(context.Background())
	start := func() {
		go func() {
			if err := worker.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				logger.Warn("events_worker_stopped", zap.Error(err))
			}
		}()
	}
	// undelivered counts what is still queued and what the worker gave up on:
	// either way the receiver never got it.
	undelivered := func() int { return outbox.Pending() + outbox.Failed() }
	drain := func(ctx context.Context) (int, error) {
		for {
			if err := worker.ProcessOnce(ctx); err != nil {
				return undelivered(), err
			}
			if outbox.Pending() == 0 {
				return undelivered(), nil
			}
			select {
			case <-ctx.Done():
				return undelivered(), ctx.Err()
			case <-time.After(drainPollInterval):
			}
		}
	}
	return pub, start, cancel, drain, nil
}

// drainPollInterval is how often DrainEvents looks for deliveries whose retry
// is due.
const drainPollInterval = time.Second

// checkTenantFeatures refuses a boot whose tenant switches are on without
// the stores that serve them, which a host injecting its own repository may
// leave out (Config.Validate refuses the other drivers by name), and logs
// once, as SCIM and LookupUsers do, whether each feature is served and under
// which limits.
// prepareConfig validates the config invariants that can't be expressed as
// per-field defaults (most importantly the mode=ttl access-token TTL cap),
// before any goroutine starts, so a misconfigured deploy never serves a
// single request, and normalizes an empty DefaultProjectID to a non-empty
// default. The env loader (config.Load) already defaults
// GATEWAY_DEFAULT_PROJECT_ID, but struct-literal Configs — every test
// harness and every embedding caller that builds Config directly — bypass
// that. This value becomes the boot-default project shard id for the audit
// logger and every service (and, via requestProjectID, the graph partition
// key / postgres WHERE project_id), so it must never be "": the graph
// transport rejects an empty partition key outright, and a data-plane row
// written under "" has no valid project. Default it rather than reject it,
// mirroring how the env loader defaults DefaultTenantID, so embedding
// ergonomics hold.
func prepareConfig(cfg *config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.DefaultProjectID == "" {
		cfg.DefaultProjectID = config.DefaultProjectIDFallback
	}
	return nil
}

// tenantGovernance is what the tenant switches wire into the build: the
// reader RefreshToken resolves a selected tenant through, and the rule the
// access-token check holds a token's tenant claim to.
type tenantGovernance struct {
	selection service.UserTenantReader
	tokens    middleware.TokenTenants
}

// wireTenantGovernance refuses a tenant switch the build cannot serve, then
// wires what the switches turn on.
func wireTenantGovernance(deps Deps, logger *zap.Logger) (tenantGovernance, error) {
	if err := checkTenantFeatures(deps, logger); err != nil {
		return tenantGovernance{}, err
	}
	tokens, err := tokenTenants(deps, logger)
	if err != nil {
		return tenantGovernance{}, err
	}
	return tenantGovernance{selection: tenantSelectionReader(deps), tokens: tokens}, nil
}

func checkTenantFeatures(deps Deps, logger *zap.Logger) error {
	cfg := deps.Config
	if cfg.TenantSelectionEnabled && !tenantSelectionServed(deps) {
		return errors.New("app: GATEWAY_TENANT_SELECTION_ENABLED needs the tenant and membership stores, which only the postgres driver provides")
	}
	if cfg.SelfServiceTenantsEnabled && !membershipServiceServed(deps) {
		return errors.New("app: GATEWAY_SELF_SERVICE_TENANTS_ENABLED needs the tenant, membership and invitation stores, which only the postgres driver provides")
	}
	if cfg.TenantSelectionEnabled {
		logger.Info("tenant_selection_enabled", zap.Duration("status_cache_ttl", cfg.TenantStatusCacheTTL()))
	} else {
		logger.Info("tenant_selection_disabled",
			zap.String("hint", "set GATEWAY_TENANT_SELECTION_ENABLED=true (postgres only) once every replica runs this release and resource servers accept a selected tenant"))
	}
	if cfg.DefaultProjectAdmitTenantInvitations && !membershipServiceServed(deps) {
		return errors.New("app: GATEWAY_DEFAULT_PROJECT_ADMIT_TENANT_INVITATIONS needs the tenant, membership and invitation stores, which only the postgres driver provides")
	}
	switch {
	case cfg.DefaultProjectAdmitTenantInvitations:
		logger.Info("invited_signup_enabled")
	case strings.EqualFold(strings.TrimSpace(cfg.DefaultProjectAccessMode), "invite"):
		logger.Info("invited_signup_disabled",
			zap.Bool("other_projects_may_enable", membershipServiceServed(deps)),
			zap.String("hint", "set GATEWAY_DEFAULT_PROJECT_ADMIT_TENANT_INVITATIONS=true (postgres only) to let the default project create the account a tenant invitation names; other projects set access.admit_tenant_invitations in their config_json"))
	default:
		logger.Info("invited_signup_disabled",
			zap.Bool("other_projects_may_enable", membershipServiceServed(deps)))
	}
	if cfg.ManagedAccountsEnabled && (managedMembershipReader(deps) == nil || managedTenantStatusReader(deps) == nil) {
		return errors.New("app: GATEWAY_MANAGED_ACCOUNTS_ENABLED needs the membership and tenant stores to judge a managed account's standing; without them every managed account would answer UNAVAILABLE where a personal one does not")
	}
	if cfg.DefaultProjectAdmitManagedAccounts && !membershipServiceServed(deps) {
		return errors.New("app: GATEWAY_DEFAULT_PROJECT_ADMIT_MANAGED_ACCOUNTS needs the tenant, membership and invitation stores, which only the postgres driver provides")
	}
	if cfg.DefaultProjectAdmitDomainJoin && !domainJoinServed(deps) {
		return errors.New("app: GATEWAY_DEFAULT_PROJECT_ADMIT_DOMAIN_JOIN needs the domain and tenant stores, which only the postgres driver provides")
	}
	if cfg.DefaultProjectAdmitDomainJoin {
		logger.Info("domain_join_signup_enabled")
	} else {
		logger.Info("domain_join_signup_disabled", zap.Bool("other_projects_may_enable", domainJoinServed(deps)))
	}
	if cfg.SelfServiceTenantsEnabled {
		logger.Info("self_service_tenants_enabled",
			zap.Int("max_per_user", cfg.SelfServiceTenantsLimit()),
			zap.Duration("window", cfg.SelfServiceTenantsWindow()))
	} else {
		logger.Info("self_service_tenants_disabled",
			zap.Bool("other_projects_may_enable", membershipServiceServed(deps)),
			zap.String("hint", "set GATEWAY_SELF_SERVICE_TENANTS_ENABLED=true (postgres only) for the default project; other projects set tenants.self_service in their config_json"))
	}
	return nil
}

// tenantSelectionServed reports whether the build has what tenant selection
// reads: the membership store RefreshToken checks a selection against, and
// the tenant store the access-token check reads a selected tenant's status
// from.
func tenantSelectionServed(deps Deps) bool {
	return deps.MembershipStore != nil && deps.TenantStore != nil
}

// membershipServiceServed reports whether the build has the stores the
// MembershipService is built from, and so serves the invitation RPCs and
// CreateTenant.
func membershipServiceServed(deps Deps) bool {
	return deps.InvitationStore != nil && deps.MembershipStore != nil && deps.TenantStore != nil
}

// domainJoinServed reports whether the build has what access.admit_domain_join
// reads at sign-up: the domain and tenant stores.
func domainJoinServed(deps Deps) bool {
	return deps.DomainStore != nil && deps.TenantStore != nil
}

// tenantSelectionReader is what RefreshToken resolves a selected tenant
// through: the membership store when GATEWAY_TENANT_SELECTION_ENABLED is on,
// nil otherwise. A nil interface, never a typed nil, so the service refuses.
func tenantSelectionReader(deps Deps) service.UserTenantReader {
	if !deps.Config.TenantSelectionEnabled || !tenantSelectionServed(deps) {
		return nil
	}
	return deps.MembershipStore
}

// tenantReachReader is what the reach rule reads a non-human identity's
// tenant roles through: the membership store wherever there is one, whatever
// GATEWAY_TENANT_SELECTION_ENABLED says, since the rule holds on a project that
// selects no tenant. A nil interface, never a typed nil, in a build with no
// tenants.
func tenantReachReader(deps Deps) service.UserTenantReader {
	if deps.MembershipStore == nil {
		return nil
	}
	return deps.MembershipStore
}

// tokenTenants is the rule the access-token check holds a token's "tenant"
// claim to: the internal storage tenant key (DefaultTenantID), or a claimed
// tenant of the token's project that RefreshToken selected for a member,
// read through a TTL cache. With selection off, or without its stores
// (memory, SQLite), only the default is accepted.
func tokenTenants(deps Deps, logger *zap.Logger) (middleware.TokenTenants, error) {
	tenants := middleware.TokenTenants{Default: deps.Config.DefaultTenantID, Logger: logger}
	if !deps.Config.TenantSelectionEnabled || !tenantSelectionServed(deps) {
		return tenants, nil
	}
	metrics, err := middleware.NewTenantStatusMetricsWithMeter(deps.MetricsRegistry, deps.MeterProvider)
	if err != nil {
		return middleware.TokenTenants{}, fmt.Errorf("tenant status metrics: %w", err)
	}
	tenants.Selectable = middleware.NewTenantStatusCache(deps.TenantStore, deps.Config.TenantStatusCacheTTL(), metrics)
	return tenants, nil
}

// buildDomainService returns the wired DomainService backing the tenant
// domain-verification RPCs, or nil when the governance stores are absent
// (the memory driver has no control plane). The Connect handler treats nil as
// "disabled" and returns CodeUnimplemented. A nil deps.DNSResolver lets
// NewDomainService default to net.DefaultResolver. accounts is the account
// store a recovery hold on the caller is read from. auditLog receives the
// SetDomainJoin trail.
func buildDomainService(deps Deps, accounts service.Repository, auditLog *audit.Logger, logger *zap.Logger) *service.DomainService {
	if deps.DomainStore == nil || deps.TenantStore == nil || deps.MembershipStore == nil {
		return nil
	}
	return service.NewDomainService(
		deps.DomainStore,
		deps.TenantStore,
		deps.MembershipStore,
		deps.DNSResolver,
		deps.Config,
		logger,
	).WithAudit(auditLog).WithAccounts(accounts)
}

// buildMembershipService returns the wired MembershipService backing the
// tenant invitation/membership RPCs, or nil when the governance stores are
// absent (the memory driver has no control plane). The Connect handler treats nil
// as "disabled" and returns CodeUnimplemented.
//
// mailDelivers tells the service whether mailer's Send reports delivery (an
// injected transport or a configured provider chain, even one with no valid
// provider) rather than being the log-only fallback for a server with no SMTP
// settings. For that fallback alone CreateTenantInvitation returns the raw
// token in its response, so a headless deployment can still complete the
// flow. users resolves a caller in the request's project
// (RepositoryUserDirectory over the boot repository), as accounts are
// partitioned by project, and accounts is that repository, which a recovery
// hold on the caller is read from. deps.DomainStore, when present, backs
// joining by domain. auditLog receives the CreateTenant, ownership-transfer
// and join trail.
func buildMembershipService(deps Deps, accounts service.Repository, users service.UserDirectory, mailer email.Transport, mailDelivers bool, auditLog *audit.Logger, logger *zap.Logger, sessions service.SessionInvalidator) *service.MembershipService {
	if !membershipServiceServed(deps) {
		return nil
	}
	return service.NewMembershipService(
		deps.InvitationStore,
		deps.MembershipStore,
		deps.TenantStore,
		users,
		mailer,
		mailDelivers,
		deps.Config,
		logger,
	).WithAudit(auditLog).WithDomains(deps.DomainStore).WithAccounts(accounts).WithActiveProjects(deps.ActiveProjects).
		WithManagedSetups(deps.ManagedSetups).
		WithManagedAddressCheckBudget(deps.Config.RateLimitManagedAddressCheckPerTenant, deps.Config.RateLimitWindow().Milliseconds()).
		WithManagedMembers(deps.ManagedMembers, sessions)
}

// sessionInvalidator is cache as a service.SessionInvalidator, or a true nil
// when there is no session cache (GATEWAY_REVOCATION_MODE=ttl).
func sessionInvalidator(cache *middleware.SessionCache) service.SessionInvalidator {
	if cache == nil {
		return nil
	}
	return cache
}

// buildControlPlaneAdminService returns the wired ControlPlaneAdminService
// backing the platform-operator admin RPCs, or nil when the control-plane
// stores are absent (the memory driver has no control plane). The Connect handler
// treats nil as "disabled" and returns CodeUnimplemented.
//
// The service is constructed even when no admin secret is configured: in that
// case every admin RPC returns Unimplemented (the secret check short-circuits
// on an empty secret), except the tenant operations called with a
// tenant_operator credential and no secret (see ControlPlaneAdminService).
// This keeps the "off by default" guarantee in the service's authorization
// (authorize, and authorizeTenantOperator for TenantOperatorProcedures) rather
// than splitting it across the wiring. users resolves an account in a named
// project, as for buildMembershipService; the service requires it, so without
// one there is no service.
// configureStaff lets the operator RPCs admit platform admins of the staff
// project (ADR-0023) when GATEWAY_STAFF_PROJECT_ID is set and the build has a
// control plane. Without one the setting is refused at boot by
// Config.Validate, so reaching here without a service means memory.
func configureStaff(svc *service.ControlPlaneAdminService, deps Deps, repo service.Repository, logger *zap.Logger) {
	if svc == nil || deps.Config == nil || deps.Config.StaffProjectID == "" {
		return
	}
	svc.WithStaff(service.StaffAccess{
		ProjectID:    deps.Config.StaffProjectID,
		ReauthMaxAge: deps.Config.StaffReauthMaxAge(),
		Accounts:     repo,
		Config:       deps.Config,
	})
	logger.Info("platform_admins_enabled",
		zap.String("staff_project_id", deps.Config.StaffProjectID),
		zap.Duration("reauth_max_age", deps.Config.StaffReauthMaxAge()))
}

func buildControlPlaneAdminService(deps Deps, users service.UserDirectory, auditLog *audit.Logger, logger *zap.Logger, sessions service.SessionInvalidator) *service.ControlPlaneAdminService {
	if deps.ControlPlaneStore == nil || deps.TenantStore == nil || deps.MembershipStore == nil || users == nil {
		return nil
	}
	secret := ""
	disableBootstrap := false
	if deps.Config != nil {
		secret = deps.Config.AdminAPISecret
		disableBootstrap = deps.Config.DisableFirstAdminBootstrap
	}
	return service.NewControlPlaneAdminService(
		secret,
		disableBootstrap,
		deps.ProjectSecretsKey,
		deps.ControlPlaneStore,
		deps.TenantStore,
		deps.MembershipStore,
		users,
		deps.LoginPolicyStore,
		deps.PlatformAdminStore,
		deps.DNSResolver,
		auditLog,
		logger,
	).WithServerConfig(deps.Config).WithSessionInvalidator(sessions).WithProjectSecrets(buildProjectSecrets(deps, auditLog)).WithSAMLSigningKeys(buildSAMLSigningKeys(deps, auditLog)).WithNativeProducts(deps.NativeProducts)
}

// buildProjectSecrets returns the writer of a project's integration secrets
// (ADR-0027), or nil without a control plane, where there is no per-project
// config to hold them.
func buildProjectSecrets(deps Deps, auditLog *audit.Logger) *service.ProjectSecrets {
	if deps.ControlPlaneStore == nil {
		return nil
	}
	return service.NewProjectSecrets(deps.ControlPlaneStore, service.NewProjectSecretVault(deps.ProjectSecretsKey), auditLog)
}

// buildSAMLSigningKeys returns the writer of projects' SAML signing keys, or
// nil without a control plane, which leaves the rotation RPC unimplemented.
func buildSAMLSigningKeys(deps Deps, auditLog *audit.Logger) *service.SAMLSigningKeys {
	secrets := buildProjectSecrets(deps, auditLog)
	if secrets == nil {
		return nil
	}
	return service.NewSAMLSigningKeys(secrets, auditLog)
}

// consoleAccounts is the account-side wiring the project console is built
// from: where console accounts are read, and the services whose logic it
// runs on a project's users.
type consoleAccounts struct {
	repo  service.Repository
	users service.UserDirectory
	admin *service.AdminService
	auth  *service.AuthService
}

// buildProjectConsole builds the project console service (ADR-0022,
// ADR-0023), or returns nil when GATEWAY_CONSOLE_ENABLED is off or the build
// has no control plane (memory), in which case its RPCs answer Unimplemented
// and its page is not mounted. Console accounts are the developer project's
// accounts, so that project's id is the one the service admits tokens of.
func buildProjectConsole(deps Deps, accounts consoleAccounts, mailDelivers bool, auditLog *audit.Logger, logger *zap.Logger) *service.ProjectConsoleService {
	if deps.Config == nil || !deps.Config.ConsoleEnabled {
		return nil
	}
	if deps.ProjectMemberStore == nil || deps.ControlPlaneStore == nil || deps.ProjectScopes == nil || deps.ActiveProjects == nil || accounts.users == nil {
		logger.Info("project_console_disabled", zap.String("hint", "GATEWAY_CONSOLE_ENABLED needs the postgres control plane"))
		return nil
	}
	logger.Info("project_console_enabled", zap.String("developer_project_id", deps.Config.DeveloperProjectID))
	return service.NewProjectConsoleService(service.ProjectConsoleDeps{
		DeveloperProjectID: deps.Config.DeveloperProjectID,
		StaffProjectID:     deps.Config.StaffProjectID,
		Members:            deps.ProjectMemberStore,
		Settings:           deps.ControlPlaneStore,
		Projects:           deps.ActiveProjects,
		Scopes:             deps.ProjectScopes,
		AuthDomains:        deps.ControlPlaneStore,
		Users:              accounts.users,
		Accounts:           accounts.admin,
		Resets:             accounts.auth,
		NonHumanIdentities: accounts.auth,
		Repo:               accounts.repo,
		MailDelivers:       mailDelivers,
		Secrets:            buildProjectSecrets(deps, auditLog),
		ServerConfig:       deps.Config,
		Notifier:           accounts.auth,
		Audit:              auditLog,
		Logger:             logger,
	})
}

// mountProjectConsole serves the console page when the console is built. The
// page is the door to the developer project's accounts, so it answers only on
// a request that resolved to that project: by the project's auth domain, or
// by its publishable key in the project_key query parameter. On any other
// project's address there is no console, as its RPCs would refuse that
// project's tokens anyway. signIn says whether the developer project lets
// people sign up, read for each page as the hosted sign-in page reads it.
func mountProjectConsole(mux *http.ServeMux, cfg *config.Config, console *service.ProjectConsoleService, signIn ui.OptionsSource) {
	if console == nil {
		return
	}
	page := ui.ConsoleHandler(func(r *http.Request) (ui.ConsoleOptions, error) {
		// Read for each page, so a key the operator replaces is the one the
		// next page load carries.
		key, err := console.PublishableKey(r.Context())
		if err != nil {
			return ui.ConsoleOptions{}, err
		}
		page := signIn.HostedUIOptions(r.Context(), ui.RequestOrigin(r).String())
		return ui.ConsoleOptions{
			ProjectKey:    key,
			SignUp:        ui.ConsoleSignUp(page.Captcha, page.PasswordSignupEnabled),
			PasswordReset: ui.ConsolePasswordReset(page.PasswordResetEnabled, page.Captcha),
			PolicyRanges:  ui.ConsolePolicyRanges(cfg),
			// A saved setting governs sign-ins once the project-resolution
			// cache has let go of the project's old config, so the page tells
			// its user that lifetime rather than letting a change look as if
			// it did nothing.
			SettingsApplyWithinSeconds: cfg.ProjectResolutionCacheTTLSeconds,
		}, nil
	})
	mux.Handle(middleware.ConsolePathPrefix, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope := service.ProjectScopeFromContext(r.Context())
		if scope == nil || scope.ProjectID != console.DeveloperProjectID() {
			http.NotFound(w, r)
			return
		}
		page.ServeHTTP(w, r)
	}))
}

func buildAccountClassification(deps Deps, auth *service.AuthService, logger *zap.Logger) *service.AccountClassificationService {
	if deps.ProjectResolver == nil || deps.DirectoryCredentials == nil {
		logger.Info("account_classification_disabled", zap.String("hint", "ClassifyAccounts requires a project resolver and account_classifier credentials from the postgres control plane"))
		return nil
	}
	logger.Info("account_classification_enabled", zap.Int("rate_limit_per_ip", deps.Config.RateLimitAccountClassificationPerIP), zap.Duration("rate_limit_window", deps.Config.RateLimitWindow()))
	return service.NewAccountClassificationService(deps.DirectoryCredentials, auth)
}

// buildManagedChildAuthorization keeps incomplete control-plane wiring disabled
// and exposes the effective per-operation budget to operators once at boot.
func buildManagedChildAuthorization(deps Deps, auth *service.AuthService, logger *zap.Logger) *service.ManagedChildAuthorizationService {
	if deps.ProjectResolver == nil || deps.DirectoryCredentials == nil {
		logger.Info("managed_child_authorization_disabled", zap.String("hint", "GetManagedChildAuthorization needs a project resolver and managed_child_reader credentials from the postgres control plane"))
		return nil
	}
	logger.Info("managed_child_authorization_enabled", zap.Int("rate_limit_per_ip", deps.Config.RateLimitManagedChildAuthPerIP), zap.Duration("rate_limit_window", deps.Config.RateLimitWindow()))
	return service.NewManagedChildAuthorizationService(deps.DirectoryCredentials, auth)
}

// buildDirectoryService returns the DirectoryService backing LookupUsers and,
// where tenant memberships are stored, MatchTenantMemberPhones, or nil when
// the build has no control plane to hold directory credentials. The Connect
// handler treats nil as "disabled" and returns CodeUnimplemented. Either way
// the outcome is logged once at boot, as SCIM's is.
func buildDirectoryService(deps Deps, users service.Repository, auditLog *audit.Logger, logger *zap.Logger) *service.DirectoryService {
	if deps.DirectoryCredentials == nil {
		logger.Info("directory_lookup_disabled",
			zap.String("hint", "LookupUsers and MatchTenantMemberPhones need directory_reader credentials, which only the postgres driver's control plane holds"))
		return nil
	}
	window := deps.Config.RateLimitWindow()
	logger.Info("directory_lookup_enabled",
		zap.Int("rate_limit_per_ip", deps.Config.RateLimitDirectoryPerIP),
		zap.Duration("rate_limit_window", window),
		zap.Bool("tenant_member_phone_match", deps.MembershipStore != nil),
		zap.Int("phone_match_per_tenant", deps.Config.RateLimitPhoneMatchPerTenant))
	directory := service.NewDirectoryService(deps.DirectoryCredentials, users, deps.Config, deps.ProjectScopes, auditLog)
	if deps.MembershipStore != nil {
		directory.WithTenantMemberPhones(deps.MembershipStore, deps.Config.RateLimitPhoneMatchPerTenant, window.Milliseconds())
	}
	return directory
}

// wrapOAuthRegistry returns a registry whose Exchangers are wrapped
// with an OTel client-kind span for the outbound token-endpoint POST.
// The wrapped registry shares no state with the input — the input is
// expected to be the freshly-built per-process registry, not a
// shared one.
func wrapOAuthRegistry(in *oauth.Registry) *oauth.Registry {
	if in == nil {
		return in
	}
	out := oauth.NewRegistry()
	for _, name := range in.Providers() {
		e, ok := in.Get(name)
		if !ok {
			continue
		}
		out.Register(name, observability.WrapOAuthExchanger(name, e))
	}
	return out
}

// newWebhookFailureHook returns the hook the events worker invokes when a
// delivery is abandoned after exhausting its retry budget. It surfaces the
// abandonment via the structured logger rather than swallowing it
// (acceptance criterion: failures surfaced, not hidden). Audit-event
// surfacing is a follow-up once the outbox is durable and per-tenant.
func newWebhookFailureHook(logger *zap.Logger) events.FailureHook {
	return func(d *events.Delivery) {
		logger.Error(
			"webhook_delivery_abandoned",
			zap.String("project_id", d.ProjectID),
			zap.String("event_id", d.EventID),
			zap.String("subscription_id", d.SubscriptionID),
			zap.Int("attempts", d.Attempts),
			zap.String("last_error", d.LastError),
		)
	}
}

// randomEventID generates a unique outbox/event id for at-least-once
// delivery idempotency. crypto/rand failure is unrecoverable, so it panics
// rather than returning a guessable or empty id.
func randomEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("app: crypto/rand failed generating event id: " + err.Error())
	}
	return "evt_" + hex.EncodeToString(b[:])
}

// buildDefaultProjectAccounts builds the env-configured default project's
// account policy, failing the boot on an invalid value, and logs what it
// turns on — and warns about a username setting the default project's access
// mode can never let anyone use.
func buildDefaultProjectAccounts(cfg *config.Config, access service.ProjectAccessConfig, logger *zap.Logger) (service.ProjectAccountsConfig, error) {
	accounts, err := service.NewDefaultProjectAccounts(cfg)
	if err != nil {
		return service.ProjectAccountsConfig{}, fmt.Errorf("default project accounts config (check GATEWAY_DEFAULT_EMAIL_DOMAIN, "+
			"GATEWAY_DEFAULT_PROJECT_EMAIL_SIGNUP, GATEWAY_DEFAULT_PROJECT_USERNAME_SIGNUP): %w", err)
	}
	switch {
	case accounts.UsernameSignup == service.SignupSelf && access.Mode != service.AccessModeOpen:
		logger.Warn("default_project_username_signup_unreachable",
			zap.String("hint", "username self-signup needs GATEWAY_DEFAULT_PROJECT_ACCESS_MODE=open; every UsernameSignup will be refused"))
	case accounts.UsernameSignup == service.SignupAdmin &&
		access.Mode != service.AccessModeOpen && access.Mode != service.AccessModeInvite:
		logger.Warn("default_project_username_accounts_unreachable",
			zap.String("hint", "admin-created username accounts sign in only under GATEWAY_DEFAULT_PROJECT_ACCESS_MODE=open or invite; CreateUser will refuse them"))
	}
	if accounts.Domain != "" {
		logger.Info("default_project_account_addresses_enabled", zap.String("domain", accounts.Domain))
	}
	return accounts, nil
}

// warnMergeWithoutWebhooks warns when self-service merging is on but
// outbound webhooks are off: a merge retires an account for good and
// announces it only through the user.merged webhook, so with webhooks off
// applications never learn that data under the retired id belongs elsewhere.
func warnMergeWithoutWebhooks(cfg *config.Config, logger *zap.Logger) {
	if cfg.AccountMergeEnabled && !cfg.WebhooksEnabled {
		logger.Warn("account_merge_without_webhooks",
			zap.String("hint", "GATEWAY_ACCOUNT_MERGE_ENABLED is on but GATEWAY_WEBHOOKS_ENABLED is off: applications will not receive user.merged"))
	}
}

// managedMembershipReader is the reader that decides whether a managed
// account may hold a session: the membership store wherever there is one,
// whatever the managed-account switch says, since accounts managed while it
// was on stay managed. nil (memory, SQLite) has no managed accounts.
func managedMembershipReader(deps Deps) service.ManagedMembershipReader {
	if deps.MembershipStore == nil {
		return nil
	}
	return deps.MembershipStore
}

// managedTenantStatusReader is the reader of a managed account's tenant's
// status, alongside managedMembershipReader: the tenant store wherever there
// is one.
func managedTenantStatusReader(deps Deps) service.ManagedTenantStatusReader {
	if deps.TenantStore == nil {
		return nil
	}
	return deps.TenantStore
}

// NonHumanIdentityAssertionProcedures are the calls a non-human identity
// makes on an assertion of its own key, with no token.
var NonHumanIdentityAssertionProcedures = []string{
	identityconnectgen.IdentityServiceSignInNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceRenewNonHumanIdentitySessionProcedure,
	identityconnectgen.IdentityServiceRotateNonHumanIdentityKeyProcedure,
}

// NonHumanIdentityControlProcedures are the calls that act on non-human
// identities: their owners' and project admins', a project's console
// members', and the operator's.
var NonHumanIdentityControlProcedures = []string{
	identityconnectgen.IdentityServiceAddNonHumanIdentityKeyProcedure,
	identityconnectgen.IdentityServiceListNonHumanIdentityKeysProcedure,
	identityconnectgen.IdentityServiceRevokeNonHumanIdentityKeyProcedure,
	identityconnectgen.IdentityServiceListNonHumanIdentitySessionsProcedure,
	identityconnectgen.IdentityServiceRevokeNonHumanIdentitySessionsProcedure,
	identityconnectgen.IdentityServiceSetNonHumanIdentityRoleProcedure,
	identityconnectgen.IdentityServiceSetNonHumanIdentityAllowedNetworksProcedure,
	identityconnectgen.IdentityServiceSuspendNonHumanIdentitiesProcedure,
	identityconnectgen.IdentityServiceAddNonHumanIdentityTenantMemberProcedure,
	identityconnectgen.IdentityServiceAdminCreateNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceAdminListNonHumanIdentitiesProcedure,
	identityconnectgen.IdentityServiceAdminGetNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceAdminUpdateNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceAdminDeactivateNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceAdminReactivateNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceAdminDeleteNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceAdminTransferNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceAdminAddNonHumanIdentityKeyProcedure,
	identityconnectgen.IdentityServiceAdminListNonHumanIdentityKeysProcedure,
	identityconnectgen.IdentityServiceAdminRevokeNonHumanIdentityKeyProcedure,
	identityconnectgen.IdentityServiceAdminListNonHumanIdentitySessionsProcedure,
	identityconnectgen.IdentityServiceAdminRevokeNonHumanIdentitySessionsProcedure,
	identityconnectgen.IdentityServiceAdminSetNonHumanIdentityRoleProcedure,
	identityconnectgen.IdentityServiceAdminSetNonHumanIdentityAllowedNetworksProcedure,
	identityconnectgen.IdentityServiceAdminSuspendNonHumanIdentitiesProcedure,
	identityconnectgen.IdentityServiceAdminAddNonHumanIdentityTenantMemberProcedure,
	identityconnectgen.IdentityServiceListProjectNonHumanIdentitiesProcedure,
	identityconnectgen.IdentityServiceGetProjectNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceCreateProjectNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceUpdateProjectNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceDeactivateProjectNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceReactivateProjectNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceDeleteProjectNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceTransferProjectNonHumanIdentityProcedure,
	identityconnectgen.IdentityServiceAddProjectNonHumanIdentityKeyProcedure,
	identityconnectgen.IdentityServiceListProjectNonHumanIdentityKeysProcedure,
	identityconnectgen.IdentityServiceRevokeProjectNonHumanIdentityKeyProcedure,
	identityconnectgen.IdentityServiceListProjectNonHumanIdentitySessionsProcedure,
	identityconnectgen.IdentityServiceRevokeProjectNonHumanIdentitySessionsProcedure,
	identityconnectgen.IdentityServiceSetProjectNonHumanIdentityRoleProcedure,
	identityconnectgen.IdentityServiceSetProjectNonHumanIdentityAllowedNetworksProcedure,
	identityconnectgen.IdentityServiceSuspendProjectNonHumanIdentitiesProcedure,
}

// nonHumanIdentityRateLimits holds every call of the non-human identity
// surface to GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IP per client address:
// one budget for the assertion calls, which anyone can reach without a
// token, and one for the controls. The per-identity limit is the service's.
func nonHumanIdentityRateLimits(window time.Duration, cfg *config.Config) []middleware.PathLimit {
	var limits []middleware.PathLimit
	for tag, procedures := range map[string][]string{
		"non_human_identity_assertion": NonHumanIdentityAssertionProcedures,
		"non_human_identity_control":   NonHumanIdentityControlProcedures,
	} {
		limiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitNonHumanIdentityPerIP, 0)
		for _, path := range procedures {
			limits = append(limits, middleware.PathLimit{PathPrefix: path, Tag: tag, Limiter: limiter})
		}
	}
	return limits
}
