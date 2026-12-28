// Package service holds what the staff and a project's owners do in the
// console: projects and their members, the settings and secrets of a project,
// the relays and providers of its mail, texts and sign-in, and the attested
// devices. It uses plain Go structs, not the messages of the contract, and
// returns errors that the handler turns into a refusal. No password, secret or
// token is ever logged, and what somebody changes is written to the audit
// trail.
package service

import (
	"context"
	"errors"
	"net/http"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// ── Domain types ───────────────────────────────────────────────────────

// User is an account. The type, its statuses and its kinds live in internal/identity, which the parts beside this
// package share.
type User = identity.User

// DefaultUserListLimit and MaxUserListLimit bound a Repository.ListUsers
// page so a caller (e.g. the SCIM list surface) cannot request an
// unbounded scan. Every driver clamps to these identically.
const (
	MaxUserListLimit = 500
)

// Repository is what this package keeps of its own beside the stores of the
// projects: the attested devices and their challenges, and the session a
// request came with.
type Repository interface {
	// WithProject returns a Repository bound to projectID (its storage
	// shard): every read and write through it carries that project's
	// `WHERE project_id = $1` boundary. It is part of the interface, not an
	// optional capability, because a Repository that cannot be rebound would
	// silently serve whatever project it was built for. A decorator must
	// implement it itself and re-wrap the bound inner Repository — an
	// embedded one's promoted WithProject returns the undecorated inner.
	WithProject(projectID string) Repository

	// Users

	GetSessionBySid(ctx context.Context, sid string) (*SessionRecord, error)

	// Assurance: hardware-attested devices and their one-shot challenges.
	// CreateAttestedDevice returns ErrAlreadyExists when the project
	// already holds the KeyID (one hardware key, one record).
	// GetAttestedDeviceByKeyID returns (nil, nil) when absent.
	// UpdateAttestedDeviceCounter is a compare-and-swap: it advances
	// SignCount from fromCount to toCount (stamping LastUsedAt) and
	// returns ErrCounterStale when the stored count is no longer
	// fromCount, or ErrNotFound when the device is gone — the CAS is what
	// keeps the App Attest counter strictly increasing under concurrent
	// assertions. ConsumeAssuranceChallenge atomically deletes and
	// returns the challenge so a nonce can never be redeemed twice;
	// (nil, nil) when absent or already consumed.
	CreateAttestedDevice(ctx context.Context, r *AttestedDeviceRecord) (string, error)
	GetAttestedDeviceByKeyID(ctx context.Context, keyID string) (*AttestedDeviceRecord, error)
	UpdateAttestedDeviceCounter(ctx context.Context, nodeID string, fromCount, toCount, lastUsedAtMs int64) error
	CreateAssuranceChallenge(ctx context.Context, r *AssuranceChallengeRecord) (string, error)
	ConsumeAssuranceChallenge(ctx context.Context, nodeID string) (*AssuranceChallengeRecord, error)
}

// ── Record types for persistence ───────────────────────────────────────

type SessionRecord = identity.SessionRecord

type PasskeyCredRecord = identity.PasskeyCredRecord

// InvitationRecord represents a user invitation.
type InvitationRecord struct {
	NodeID    string
	Email     string
	InvitedBy string
}

// ── Sentinel errors ────────────────────────────────────────────────────

var (
	ErrUnauthenticated  = errors.New("unauthenticated")
	ErrPermissionDenied = errors.New("permission denied")
	ErrInvalidArgument  = errors.New("invalid argument")
	ErrNotFound         = errors.New("not found")
	// ErrUnavailable is a transient failure of the store that a step the
	// request cannot skip depends on, so it fails rather than proceeding
	// without that step. Maps to CodeUnavailable: the caller may try again.
	// The message is generic; the store's error is logged, not returned.
	ErrUnavailable = errors.New("temporarily unavailable; try again")
	// ErrAccessNotAllowed is returned when a project's access mode denies the
	// authenticating email: an allowlist mode whose list omits the email, a
	// closed mode, or an unset/unrecognized mode (the default-DENY posture). It
	// is a membership denial, distinct from ErrPermissionDenied (a login-method
	// policy denial) so the two can be told apart; both map to
	// CodePermissionDenied. The message is deliberately generic — it discloses
	// neither whether an account exists nor the allowlist's contents.
	ErrAccessNotAllowed = errors.New("access not allowed for this project")
	// ErrSignupByInvitationOnly is returned when a project's access mode is
	// "invite": self-signup is blocked, but login for an existing user and
	// admin-issued invitation acceptance still work. It is distinct from
	// ErrAccessNotAllowed so a client can route the user to request an invite
	// rather than show a generic denial. Both map to CodePermissionDenied, and
	// the denial is uniform across every email (invite-only is a project
	// property, not a per-account signal), so it discloses no account existence.
	ErrSignupByInvitationOnly = errors.New("this project is invitation-only; self-signup is disabled")

	// ErrAccountKindOff is returned when a project has turned off the kind
	// of account a request would create — accounts.email_signup or
	// accounts.username_signup is "off" — whether a human or an admin asks.
	ErrAccountKindOff = errors.New("this project does not create accounts of this kind")

	// ErrSignupThrottled is returned when one identifier, or one client IP,
	// has made too many sign-up attempts in the throttle window. Email sign-up hides
	// its throttle behind the duplicate-signup decoy; a username is a public
	// handle with no such decoy, so its throttle says so.
	ErrSignupThrottled = errors.New("too many sign-up attempts; try again later")
	// ErrProjectSecretsKeyMissing is returned when an admin write carries a
	// plaintext project secret to encrypt but GATEWAY_PROJECT_SECRETS_KEY is
	// not configured, so the server cannot encrypt it for storage. It is a
	// server-configuration precondition (mapped to FailedPrecondition), not a
	// bad client argument. In a postgres control plane the key is required, so
	// this only fires on a misconfigured or non-control-plane build.
	ErrProjectSecretsKeyMissing = errors.New("GATEWAY_PROJECT_SECRETS_KEY is not configured; cannot store per-project secrets")
	ErrAlreadyExists            = errors.New("already exists")
	// ErrEmailVerificationRequired is returned when GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL
	// is enabled and the account's email is not yet verified. Like ErrIDVRequired
	// it is a "do something else first" precondition (verify your email, then
	// retry), mapped to CodeFailedPrecondition by the Connect layer.
	ErrEmailVerificationRequired = errors.New("email verification required")
	ErrTokenExpired              = errors.New("token expired")
	ErrInvitationUsed            = errors.New("invitation has already been accepted")
	ErrInvitationExpired         = errors.New("invitation has expired")
	// ErrUnimplemented signals that the requested RPC is intentionally
	// disabled for the active repository driver (e.g. the redesign
	// Domain/Tenant RPCs are postgres-only; memory returns this).
	// The Connect handler layer maps it to CodeUnimplemented.
	ErrUnimplemented = errors.New("operation unimplemented for this repository driver")
	// ErrAuthDomainNotVerified is returned by SetPrimaryAuthDomain when the
	// target custom auth-domain has not proven ownership (verified_at_ms == 0).
	// Only a DNS-verified domain may be promoted to a project's primary serving
	// host, so this is a state precondition mapped to CodeFailedPrecondition.
	ErrAuthDomainNotVerified = errors.New("auth domain is not verified")
	// ErrProjectConfigConflict is returned by the control-plane project store
	// when an optimistic-concurrency config_json write loses its version
	// compare-and-swap — a concurrent writer advanced the row's config_version
	// between the read and the write. The service retries the read-modify-write a
	// bounded number of times, so a caller only observes it when retries are
	// exhausted under sustained contention. The Connect layer maps it to
	// CodeAborted — gRPC's documented, retryable code for a concurrency/sequencer
	// conflict.
	ErrProjectConfigConflict = errors.New("project config write conflicted with a concurrent update")
)

// ── AuthService ────────────────────────────────────────────────────────

// AuthService implements authentication and token management business logic.
type AuthService struct {
	defaultRepo Repository
	signer      jwt.Signer
	audit       *audit.Logger
	cfg         *config.Config
	smsSender   sms.Sender
	logger      *zap.Logger
	// oauthResolver resolves the OAuth Exchanger for a request's project and
	// provider (per-project providers from config_json, env providers for the
	// default project). Always non-nil once the constructor runs; OAuthLogin
	// returns ErrOAuthDisabled when no provider is available for the project.
	oauthResolver *OAuthResolver
	// activeProjects supplies authoritative active-project policy for guardian
	// admission and validates that a native login's resolved product→project
	// id names a real, active control-plane project. With nil NativeOAuthLogin
	// accepts only the product that resolves to cfg.DefaultProjectID. Set
	// independently of nativeVerifier.
	activeProjects ActiveProjectStore
	// nativeProducts holds the product selectors the operator claimed for
	// projects, which a native login resolves its product through. With nil a
	// native login names its project by id.
	nativeProducts NativeProductRoutes
	// assuranceResolver resolves per-project attestation verifiers and
	// webAssurance is the deployment-global captcha verifier; both are set
	// via WithAssurance when GATEWAY_ASSURANCE_ENABLED. nil resolver/web
	// disables the corresponding assurance surface (ErrAssuranceDisabled).
	assuranceResolver *AssuranceResolver
	webAssurance      assurance.Verifier
	// replayedRefusalAudits paces the audit rows of refusals a caller can
	// replay at will (replayedRefusalAuditWindow).
	replayedRefusalAudits *keyCooldown
	// templateSender is the host's default sender of the message channel's
	// verification codes, which only a project that chose it uses; nil when
	// the host has none (WithTemplateMessages).
	templateSender templatemsg.Sender
	// secretVault opens a project's own secrets, such as the access token of
	// its WhatsApp number (WithProjectSecretVault).
	secretVault *ProjectSecretVault
	// newWhatsAppSender builds the sender of a project's own WhatsApp
	// number, the one place a send leaves the process for the provider.
	newWhatsAppSender func(templatemsg.WhatsAppCloudConfig) (templatemsg.Sender, error)
	// newProjectSMSSender builds the sender of a project's own SMS provider
	// account, over outboundClient.
	newProjectSMSSender func(projectSMSAccount) (sms.Sender, error)
	// outboundClient is the HTTP client every call made on behalf of a
	// project goes through, dialled through the outbound address guard.
	outboundClient *http.Client
	// hostReturnAllow is the host's default return_to allowlist
	// (GATEWAY_OAUTH_ALLOWED_RETURN_URLS), which only the projects that take
	// the host default use (ReturnAllowlist). Injected with
	// WithHostReturnAllowlist.
	hostReturnAllow ReturnAllowlist
	nowFunc         func() time.Time // overridable for testing
}

// WithProjectOAuthSecrets wires the per-project OAuth secret-decryption key and
// the Exchanger observability wrapper into the OAuth resolver, and returns the
// service for chaining. app.New calls it once at construction with the decoded
// GATEWAY_PROJECT_SECRETS_KEY and observability.WrapOAuthExchanger. Without it,
// a project that stores encrypted provider secrets cannot be built (only the
// default project's env providers work).
func (s *AuthService) WithProjectOAuthSecrets(secretsKey []byte, wrap func(provider string, e oauth.Exchanger) oauth.Exchanger) *AuthService {
	s.oauthResolver.withSecrets(secretsKey, wrap)
	return s
}

// OAuthResolver returns what finds the sign-in providers of a request's
// project, with everything wired into the service.
func (s *AuthService) OAuthResolver() *OAuthResolver { return s.oauthResolver }

// WithOutboundClient sets the client that everything outside is called with on
// behalf of a project, its own sign-in providers and its own accounts for
// texts, and returns the service for chaining. client has to refuse the
// addresses the outbound policy refuses, as the one the service makes for
// itself does. Called once at construction, before any request.
func (s *AuthService) WithOutboundClient(client *http.Client) *AuthService {
	s.outboundClient = client
	s.oauthResolver.outbound = client
	return s
}

// WithEnvOAuthProviders wires the builder that rebuilds an env provider with a
// host's own client (ADR-0019), and returns the service for chaining. With a
// nil builder, a host override whose base is an env provider is unavailable.
func (s *AuthService) WithEnvOAuthProviders(build EnvOAuthProviderBuilder) *AuthService {
	s.oauthResolver.envProvider = build
	return s
}

// WithActiveProjects wires authoritative project policy independently of sign-in
// features. app.New always calls it; nil denotes a driver without a control plane.
func (s *AuthService) WithActiveProjects(projects ActiveProjectStore) *AuthService {
	s.activeProjects = projects
	return s
}

// WithNativeProductRoutes wires the product selectors a native login resolves
// its project through. app.New always calls it; nil denotes a driver without a
// control plane.
func (s *AuthService) WithNativeProductRoutes(routes NativeProductRoutes) *AuthService {
	s.nativeProducts = routes
	return s
}

// WithAssurance wires the client-assurance layer: the per-project
// attestation resolver and the deployment-global web verifier. Called by
// app wiring when GATEWAY_ASSURANCE_ENABLED; without it every assurance
// RPC returns ErrAssuranceDisabled.
func (s *AuthService) WithAssurance(resolver *AssuranceResolver, web assurance.Verifier) *AuthService {
	s.assuranceResolver = resolver
	s.webAssurance = web
	return s
}

// NewAuthServiceWithOAuth is the extended constructor that injects an
// oauth.Registry. Pass nil to disable OAuth login.
func NewAuthServiceWithOAuth(
	repo Repository,
	cfg *config.Config,
	signer jwt.Signer,
	auditLogger *audit.Logger,
	smsSender sms.Sender,
	logger *zap.Logger,
	oauthRegistry *oauth.Registry,
) *AuthService {
	if logger == nil {
		logger = zap.NewNop()
	}
	if smsSender == nil {
		smsSender = sms.NewLogOnly(logger)
	}
	if !cfg.PasswordSignupEnabled {
		logger.Warn("password_signup_disabled")
	}
	if !cfg.PasswordResetEnabled {
		logger.Warn("password_reset_disabled")
	}
	warnPhoneCodeCapture(cfg, logger)
	outboundPolicy, err := cfg.OutboundPolicy()
	if err != nil {
		// cfg.Validate refuses this at boot; only a Config built by hand
		// reaches here, and it must not silently fall back to another policy.
		panic(err)
	}
	return &AuthService{
		defaultRepo:           repo,
		signer:                signer,
		audit:                 auditLogger,
		cfg:                   cfg,
		smsSender:             smsSender,
		logger:                logger,
		oauthResolver:         newOAuthResolver(cfg, oauthRegistry, logger).withOutboundPolicy(outboundPolicy),
		replayedRefusalAudits: newKeyCooldown(0),
		newWhatsAppSender:     templatemsg.NewWhatsAppCloud,
		newProjectSMSSender:   newProjectSMSSender,
		outboundClient:        outboundPolicy.NewHTTPClient(projectProviderTimeout),
		nowFunc:               time.Now,
	}
}

// WithHostReturnAllowlist sets the host's default return_to allowlist. app.New
// parses GATEWAY_OAUTH_ALLOWED_RETURN_URLS once, refuses to start on an
// invalid list, and injects the result here. It is a set-once construction
// option that returns the receiver for chaining.
func (s *AuthService) WithHostReturnAllowlist(a ReturnAllowlist) *AuthService {
	s.hostReturnAllow = a
	return s
}

// ── Storage tenant + project scoping ────────────────────────────────────

// projectID returns the control-plane project the request resolved to (set
// by the project-resolution middleware), falling back to the configured
// default project. Empty only when no default project is configured (the
// memory deployments with no control plane), in which case the token
// simply carries no project claim.
func (s *AuthService) projectID(ctx context.Context) string {
	return ProjectIDFromContext(ctx, s.cfg.DefaultProjectID)
}

// repo returns the Repository bound to the request's project (ADR-0002):
// the per-request ProjectScope when the project-resolution middleware
// injected one, else the boot-default project. Every data-plane read/write
// is filtered by the resolved project's id at the repository boundary.
func (s *AuthService) repo(ctx context.Context) Repository {
	return scopedRepository(ctx, s.defaultRepo, s.cfg.DefaultProjectID)
}

// ── Internal helpers ───────────────────────────────────────────────────

func (s *AuthService) nowMs() int64 { return s.nowFunc().UnixMilli() }

// WithClock sets the clock every rule of the service reads, and the services
// built on it, such as the OpenID Connect provider, so a test outside the
// package can move time instead of waiting for it.
func (s *AuthService) WithClock(now func() time.Time) *AuthService {
	s.nowFunc = now
	s.oauthResolver.now = now
	return s
}

// replayedRefusalAuditWindow is how often one account's refusal for one
// reason at a replayable step (a refresh, a QR approval or poll) is audited.
// A refusal that keeps the refresh token, the approver's access token or the
// approved hand-off (an unproven address, a missing date of birth, a
// lockout) can be replayed at will, and every replay would otherwise write a
// row.
const replayedRefusalAuditWindow = 10 * time.Minute

// validateEmailFormat lives in email_canonicalize.go and the canonical form in
// pkg/emailaddr, so each rule (format, length, reserved TLDs, disposable
// providers; Gmail-style normalization) is in one place.

// ── GetCurrentUser ─────────────────────────────────────────────────────

// ── RefreshToken ───────────────────────────────────────────────────────

// ── Logout ─────────────────────────────────────────────────────────────
