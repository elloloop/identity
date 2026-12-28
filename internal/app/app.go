// Package app builds the identity service HTTP handler from injected
// dependencies. The server and the tests make it the same way, so both
// exercise the exact same wiring code: middleware chain, audit logger,
// service layer, and Connect-RPC handler registration.
package app

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"

	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app/ui"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/email"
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
// adapters and a test pass its own, without duplicating the wiring code.
type Deps struct {
	Config   *config.Config
	Logger   *zap.Logger
	Signer   jwt.Signer
	Repo     service.Repository
	Passkeys *passkeys.WebAuthnService
	TOTPKey  []byte

	// ProjectSecretsKey is the 32-byte AES-256 key that decrypts per-project
	// secrets at rest (hosted-flow OAuth provider secrets in a project's
	// config_json). Decoded from GATEWAY_PROJECT_SECRETS_KEY by the
	// composition root; empty where that is not set.
	ProjectSecretsKey []byte

	// ProjectResolver resolves a request's control-plane project from its
	// credential key or Host header (see middleware.NewProjectResolver).
	// When nil the project-resolution middleware pins every request to the
	// configured default project. The server wires the store of projects;
	// tests pass a fake or nil.
	ProjectResolver service.ProjectResolver

	TenantStore service.TenantStore

	// ControlPlaneStore is the project write-store backing the control-plane
	// admin RPCs (AdminCreateProject and friends). Who may call them is the
	// gate's to say: a platform admin who signed in, or for the tenant
	// operations a tenant_operator credential.
	ControlPlaneStore service.ControlPlaneProjectStore

	// UpgradeSteps records the data upgrades run once at boot.
	UpgradeSteps service.UpgradeStepStore

	// NativeProducts holds which project claimed each native product
	// selector, which a native sign-in routes by.
	NativeProducts service.NativeProductStore

	// DirectoryCredentials is the control-plane credential read the directory
	// reads (LookupUsers, MatchTenantMemberPhones) authenticate against.
	// When nil no DirectoryService is constructed and both return
	// Unimplemented.
	DirectoryCredentials service.DirectoryCredentialStore

	// ActiveProjects supplies authoritative project policy for guardian admission,
	// native sign-in and SCIM, regardless of which sign-in methods are enabled.
	ActiveProjects service.ActiveProjectStore

	// ProjectMemberStore records which console accounts manage which project
	// (ADR-0022).
	ProjectMemberStore service.ProjectMemberStore
	// ProjectScopes resolves a project by its id, which is how the console
	// acts on the users of a project its caller is a member of.
	ProjectScopes service.ProjectScopeReader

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

	// Clock is what the server reads the time from: how old a session, a
	// token or a budget is, and when a record was made. nil is the machine's.
	Clock func() time.Time

	// Outside says how the server reaches what is not part of it. The zero
	// value is the world as it is.
	Outside Outside

	// ByHand leaves the timers off: the server does by the clock only what its
	// Work is called for.
	ByHand bool

	// TracerProvider overrides the global OpenTelemetry TracerProvider when non-nil.
	TracerProvider trace.TracerProvider

	// MeterProvider overrides the global OpenTelemetry MeterProvider when non-nil.
	MeterProvider metric.MeterProvider
}

// guardianManagementPaths are the parental account-management RPCs. Every
// one of them verifies a step-up password (a bcrypt) before it does anything,
// the read-only profile view included, so a guardian holding a session can
// drive real CPU cost per call. They share ONE per-IP budget: the limiter key
// is tag+IP, so listing them under a single tag caps the surface as a whole
// rather than once for each of them.
var guardianManagementPaths = []string{
	"/identity.v1.IdentityService/GetManagedChildProfile",
	"/identity.v1.IdentityService/SetManagedChildPassword",
	"/identity.v1.IdentityService/SetManagedChildUsername",
	"/identity.v1.IdentityService/RevokeManagedChildSessions",
	"/identity.v1.IdentityService/DeactivateManagedChildAccount",
	"/identity.v1.IdentityService/ReactivateManagedChildAccount",
	"/identity.v1.IdentityService/DeleteManagedChildAccount",
	identityconnectgen.IdentityServiceResetManagedChildPasskeysProcedure,
	identityconnectgen.IdentityServiceInviteGuardianProcedure,
	identityconnectgen.IdentityServiceAcceptGuardianInvitationProcedure,
	identityconnectgen.IdentityServiceRemoveGuardianProcedure,
}

// guessedProcedures are the calls that compare what a caller typed with a
// password or a short code. One network has one budget for them all, so a second
// name for a way in is no second budget to guess by.
var guessedProcedures = []string{
	identityconnectgen.IdentityServiceFinishProofProcedure,
	identityconnectgen.IdentityServicePasswordLoginProcedure,
	identityconnectgen.IdentityServiceMergeAccountsProcedure,
	identityconnectgen.IdentityServiceVerifyEmailLoginCodeProcedure,
	identityconnectgen.IdentityServiceVerifyTotpProcedure,
	identityconnectgen.IdentityServiceVerifyEmailProcedure,
	identityconnectgen.IdentityServiceConfirmEmailChangeProcedure,
	identityconnectgen.IdentityServiceVerifyPhoneCodeProcedure,
	identityconnectgen.IdentityServiceGetAskingProgramProcedure,
}

// beginningProcedures are the calls that begin a proof. One network has one
// budget for them all, as large as the one for what is typed after them:
// whoever comes in with a passkey, a password or a provider begins one too, and
// a whole office may stand behind one address. How many codes go out for a
// network is counted where they are sent, whichever call asked (today.Sends).
var beginningProcedures = []string{
	identityconnectgen.IdentityServiceStartProofProcedure,
	identityconnectgen.IdentityServiceRequestEmailLoginCodeProcedure,
	identityconnectgen.IdentityServiceRequestEmailChangeProcedure,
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
	identityconnectgen.IdentityServiceAdminCreateTenantProcedure,
	identityconnectgen.IdentityServiceAdminAddTenantAdminProcedure,
	identityconnectgen.IdentityServiceAdminAddTenantMemberProcedure,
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
	// Asking for a reset and choosing the new password share one budget.
	resetLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitResetPerIP, 0)
	// An app that comes back from a provider's page brings an answer the provider is asked about.
	oauthFinishLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0)
	// One invitation of a tenant and many at once are mails to addresses the caller chose, and share one budget. So do
	// reading one by its token and reporting it.
	invitationLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitInvitationPerIP, 0)
	invitationTokenLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitVerifyPerIP, 0)
	proofLimiter := middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0)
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
			// AcceptInvitation makes an account with a password, as
			// SignUpWithTenantInvitation does.
			PathPrefix: identityconnectgen.IdentityServiceAcceptInvitationProcedure, Tag: "signup",
			Limiter: signupLimiter,
		},
		{
			// What an address may sign in with is asked before anybody is
			// known. Its own budget, so that typing an address spends none of
			// the tries at a password.
			PathPrefix: identityconnectgen.IdentityServiceFindWaysProcedure, Tag: "ways_find",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			PathPrefix: identityconnectgen.IdentityServiceRequestPasswordResetProcedure, Tag: "reset",
			Limiter: resetLimiter,
		},
		{
			PathPrefix: identityconnectgen.IdentityServiceConfirmPasswordResetProcedure, Tag: "reset",
			Limiter: resetLimiter,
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
			// Asking a tenant to allow a program mails its owners and admins.
			PathPrefix: identityconnectgen.IdentityServiceAskTenantForProgramProcedure, Tag: "program_ask",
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
			Limiter: invitationLimiter,
		},
		{
			PathPrefix: identityconnectgen.IdentityServiceCreateTenantInvitationsProcedure, Tag: "tenant_invitation",
			Limiter: invitationLimiter,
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
			// Reading an invitation by its token is unauthenticated, and so
			// is saying that it was not expected: the token is long enough
			// not to be guessed, and this bounds how fast one source can try.
			PathPrefix: identityconnectgen.IdentityServiceGetTenantInvitationProcedure, Tag: "tenant_invitation_read",
			Limiter: invitationTokenLimiter,
		},
		{
			PathPrefix: identityconnectgen.IdentityServiceReportInvitationProcedure, Tag: "tenant_invitation_read",
			Limiter: invitationTokenLimiter,
		},
		{
			// The same link to look after a child is read by whoever is
			// signed in, so it shares the budget.
			PathPrefix: identityconnectgen.IdentityServiceGetGuardianInvitationProcedure, Tag: "tenant_invitation_read",
			Limiter: invitationTokenLimiter,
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
			PathPrefix: identityconnectgen.IdentityServiceOAuthLoginProcedure, Tag: "oauth_finish",
			Limiter: oauthFinishLimiter,
		},
		{
			PathPrefix: identityconnectgen.IdentityServiceRedeemOAuthCodeProcedure, Tag: "oauth_finish",
			Limiter: oauthFinishLimiter,
		},
		{
			// Native mobile sign-in (Google/Apple ID-token verification) is a
			// login surface, with a budget of the login's size.
			PathPrefix: "/identity.v1.IdentityService/NativeOAuthLogin", Tag: "native_oauth",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			PathPrefix: "/identity.v1.IdentityService/BeginPasskeyLogin", Tag: "passkey_begin",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitLoginPerIP, 0),
		},
		{
			PathPrefix: identityconnectgen.IdentityServiceCompletePasskeyLoginProcedure, Tag: "passkey_finish",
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
			PathPrefix: identityconnectgen.IdentityServiceCompletePasskeySignupProcedure, Tag: "passkey_signup_finish",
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
			// A program's token made by hand is a credential, as a non-human
			// identity's key is: the size of the sign-up budget bounds how
			// fast one source makes them.
			PathPrefix: identityconnectgen.IdentityServiceCreateProgramTokenProcedure, Tag: "program_token_create",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitSignupPerIP, 0),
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
		{
			// A mail relay says which messages bounced, with a credential
			// that is read on every call, as a directory reader's is.
			PathPrefix: identityconnectgen.IdentityServiceReportDeliveryProcedure, Tag: "delivery_report",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitDirectoryPerIP, 0),
		},
		{
			// A help request about a managed account mails the tenant's owners
			// and admins, so requests get the passwordless code's per-IP budget
			// on top of the tenant's and each source's daily caps.
			PathPrefix: identityconnectgen.IdentityServiceRequestAdminHelpProcedure, Tag: "admin_help",
			Limiter: middleware.NewFixedWindowLimiter(window, cfg.RateLimitPasswordlessPerIP, 0),
		},
	}
	for _, path := range guessedProcedures {
		limits = append(limits, middleware.PathLimit{PathPrefix: path, Tag: "login", Limiter: loginLimiter})
	}
	for _, path := range beginningProcedures {
		limits = append(limits, middleware.PathLimit{PathPrefix: path, Tag: "proof_begin", Limiter: proofLimiter})
	}
	limits = append(limits, programRateLimits(window, cfg)...)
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

// programServiceAsksPerIP is how often in a window one address may ask what a token is worth. A service asks for every
// call that it is shown one in, so the number is far above what a person's requests come to.
const programServiceAsksPerIP = 1200

// programRateLimits are the per-address budgets of what a program and its service call: one for the calls where a
// secret or a code could be guessed, one for the pages a browser is sent to, one for what makes something new without a
// sign-in, and one for services that ask about tokens.
func programRateLimits(window time.Duration, cfg *config.Config) []middleware.PathLimit {
	var limits []middleware.PathLimit
	add := func(tag string, perIP int, paths ...string) {
		limiter := middleware.NewFixedWindowLimiter(window, perIP, 0)
		for _, path := range paths {
			limits = append(limits, middleware.PathLimit{PathPrefix: path, Tag: tag, Limiter: limiter})
		}
	}
	add("program_token", cfg.OIDCProviderTokenPerIP, grant.TokenPath, grant.RevokePath)
	add("program_page", cfg.OIDCProviderPerIP, grant.AuthorizePath, grant.AskPage, grant.CodePage)
	add("program_register", cfg.RateLimitSignupPerIP, grant.RegisterPath, grant.DevicePath)
	add("program_introspect", programServiceAsksPerIP, grant.IntrospectPath)
	return limits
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
		Tenants:   service.ProjectTenantsConfig{},
		Host:      deps.Config,
	}, nil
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
// GATEWAY_TEMPLATEMSG_PROVIDER names; no provider builds none. A text that is
// caught on a developer's own machine goes by the host's mail, whatever mail
// server a project has of its own.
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
	hostMail := observability.WrapMailer(out.mailer)
	out.mailer = service.NewProjectMailTransport(service.ProjectMailTransportDeps{
		Config:           deps.Config,
		Host:             hostMail,
		HostDelivers:     out.mailDelivers,
		DefaultProjectID: deps.Config.DefaultProjectID,
		Projects:         deps.ActiveProjects,
		Vault:            service.NewProjectSecretVault(deps.ProjectSecretsKey),
		Dialer:           smtpDialer,
		Audit:            auditLog,
		Logger:           logger,
	})
	if out.sms == nil {
		if out.sms, err = buildSMSSender(deps.Config, hostMail, logger); err != nil {
			return outboundSenders{}, fmt.Errorf("sms sender: %w", err)
		}
	}
	smsProvider := deps.Config.SMSProvider
	if smsProvider == "" {
		smsProvider = "custom"
	}
	out.sms = observability.WrapSMSSender(smsProvider, out.sms)
	if out.templates == nil && deps.Config.TemplateMessageProvider != "" {
		if out.templates, err = buildTemplateMessageSender(deps.Config, hostMail, logger); err != nil {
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
	for _, name := range cfg.UnreadVariables() {
		logger.Warn("variable_not_read", zap.String("variable", name),
			zap.String("hint", "take it out: nothing reads it, see docs/UPGRADE.md"))
	}
	// Default-DENY is safe but easy to trip into unknowingly: warn loudly when
	// the default project denies all auth, so a fresh deployment that forgot to
	// open it isn't silently locked out with no signal.
	if defaultAccess.Mode == service.AccessModeClosed || defaultAccess.Mode == "" {
		logger.Warn("default_project_access_closed",
			zap.String("hint", "default project denies all authentication; set GATEWAY_DEFAULT_PROJECT_ACCESS_MODE=open (or allowlist/invite) to admit users"))
	}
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

// prepareConfig validates the config invariants that can't be expressed as
// per-field defaults (most importantly the mode=ttl access-token TTL cap),
// before any goroutine starts, so a misconfigured deploy never serves a
// single request, and normalizes an empty DefaultProjectID to a non-empty
// default. The env loader (config.Load) already defaults
// GATEWAY_DEFAULT_PROJECT_ID, but struct-literal Configs — every test
// harness and every embedding caller that builds Config directly — bypass
// that. It is the project of the audit logger and of every service where a
// request names none, so it must never be "": a row written under "" has no
// valid project. Default it rather than reject it, mirroring how the env
// loader defaults DefaultTenantID, so embedding ergonomics hold.
func prepareConfig(cfg *config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.DefaultProjectID == "" {
		cfg.DefaultProjectID = config.DefaultProjectIDFallback
	}
	return nil
}

// tokenTenants is the rule the access-token check holds a token's "tenant"
// claim to: the internal storage tenant key (DefaultTenantID), or a claimed
// tenant of the token's project that RefreshToken selected for a member,
// read through a TTL cache. With selection off, only the default is accepted.
func tokenTenants(deps Deps, logger *zap.Logger) (middleware.TokenTenants, error) {
	tenants := middleware.TokenTenants{Default: deps.Config.DefaultTenantID, Logger: logger}
	if !deps.Config.TenantSelectionEnabled {
		return tenants, nil
	}
	metrics, err := middleware.NewTenantStatusMetricsWithMeter(deps.MetricsRegistry, deps.MeterProvider)
	if err != nil {
		return middleware.TokenTenants{}, fmt.Errorf("tenant status metrics: %w", err)
	}
	tenants.Selectable = middleware.NewTenantStatusCache(deps.TenantStore, deps.Config.TenantStatusCacheTTL(), deps.clock(), metrics)
	return tenants, nil
}

// configureStaff has a change to the staff project (ADR-0023) refused where it
// would end its author's own sign-in, when GATEWAY_STAFF_PROJECT_ID is set and
// the build has a control plane. Without one the setting is refused at boot by
// Config.Validate.
//
// staysIn is service.StaffAccess.StaysIn.
func configureStaff(
	svc *service.ControlPlaneAdminService, deps Deps, logger *zap.Logger,
	staysIn func(ctx context.Context, userID string, next service.ProjectConfig) (bool, error),
) {
	if svc == nil || deps.Config == nil || deps.Config.StaffProjectID == "" {
		return
	}
	svc.WithStaff(service.StaffAccess{ProjectID: deps.Config.StaffProjectID, StaysIn: staysIn})
	logger.Info("platform_admins_enabled", zap.String("staff_project_id", deps.Config.StaffProjectID))
}

// buildControlPlaneAdminService returns the wired ControlPlaneAdminService
// behind the operator's calls.
func buildControlPlaneAdminService(deps Deps, auditLog *audit.Logger, logger *zap.Logger) *service.ControlPlaneAdminService {
	return service.NewControlPlaneAdminService(
		deps.ProjectSecretsKey,
		deps.ControlPlaneStore,
		deps.DNSResolver,
		auditLog,
		logger,
	).WithServerConfig(deps.Config).WithProjectSecrets(buildProjectSecrets(deps, auditLog)).WithNativeProducts(deps.NativeProducts)
}

// buildProjectSecrets returns the writer of a project's integration secrets
// (ADR-0027).
func buildProjectSecrets(deps Deps, auditLog *audit.Logger) *service.ProjectSecrets {
	return service.NewProjectSecrets(deps.ControlPlaneStore, service.NewProjectSecretVault(deps.ProjectSecretsKey), auditLog)
}

// buildSAMLSigningKeys returns the writer of projects' SAML signing keys.
func buildSAMLSigningKeys(deps Deps, auditLog *audit.Logger) *service.SAMLSigningKeys {
	return service.NewSAMLSigningKeys(buildProjectSecrets(deps, auditLog))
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
	// Mail of the developer project links to the pages of any project, right
	// under its look.link_base, and to the one the older calls name. The page
	// opens three of them; at the others somebody signs in, or types the code
	// of the same mail.
	linked := append(words.Pages(), older.PageVerify)
	page := ui.ConsoleHandler(linked, func(r *http.Request) (ui.ConsoleOptions, error) {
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

// oidcProviderProcedures are the OpenID Connect provider's RPCs, which share
// its per-address budget with its browser-facing HTTP endpoints.
var oidcProviderProcedures = []string{
	identityconnectgen.IdentityServiceGetOIDCAuthorizationProcedure,
	identityconnectgen.IdentityServiceDecideOIDCAuthorizationProcedure,
	identityconnectgen.IdentityServiceAdminCreateOIDCClientProcedure,
	identityconnectgen.IdentityServiceAdminGetOIDCClientProcedure,
	identityconnectgen.IdentityServiceAdminListOIDCClientsProcedure,
	identityconnectgen.IdentityServiceAdminUpdateOIDCClientProcedure,
	identityconnectgen.IdentityServiceAdminRotateOIDCClientSecretProcedure,
	identityconnectgen.IdentityServiceCreateProjectOIDCClientProcedure,
	identityconnectgen.IdentityServiceGetProjectOIDCClientProcedure,
	identityconnectgen.IdentityServiceListProjectOIDCClientsProcedure,
	identityconnectgen.IdentityServiceUpdateProjectOIDCClientProcedure,
	identityconnectgen.IdentityServiceRotateProjectOIDCClientSecretProcedure,
}

// oidcProviderRateLimits are the provider's per-address budgets: the token
// endpoint's own, where a secret or a code could be guessed, and one shared
// by the browser-facing endpoints and the provider's RPCs.
func oidcProviderRateLimits(window time.Duration, cfg *config.Config) []middleware.PathLimit {
	if !cfg.OIDCProviderEnabled {
		return nil
	}
	token := middleware.NewFixedWindowLimiter(window, cfg.OIDCProviderTokenPerIP, 0)
	browser := middleware.NewFixedWindowLimiter(window, cfg.OIDCProviderPerIP, 0)
	limits := []middleware.PathLimit{{PathPrefix: apps.TokenPath, Tag: "oidc_provider_token", Limiter: token}}
	for _, path := range append([]string{apps.AuthorizePath, apps.UserInfoPath, apps.EndSessionPath}, oidcProviderProcedures...) {
		limits = append(limits, middleware.PathLimit{PathPrefix: path, Tag: "oidc_provider", Limiter: browser})
	}
	return limits
}
