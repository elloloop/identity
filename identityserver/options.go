package identityserver

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/idv"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

// Config is the full identity configuration, re-exported so embedding
// programs can build it field-by-field without importing internal
// packages. It is the same struct cmd/identity loads from the
// environment; OptionsFromEnv populates it the same way the container
// binary does.
type Config = config.Config

// Options is the programmatic form of the configuration plus the
// adapters identity needs to run. The zero value is not usable; supply
// at least a Config (via OptionsFromEnv, or a hand-built one) and either
// let New build the persistence/signer adapters from Config (the
// container path) or inject your own.
//
// Two construction modes:
//
//   - Env/container parity: take OptionsFromEnv() and tweak fields. New
//     builds the Postgres repository, the JWT signer, the WebAuthn
//     service, the IDV provider, and OpenTelemetry from Config exactly as
//     cmd/identity does.
//
//   - Injected adapters: set Repo+DB (and optionally Signer, Passkeys,
//     EmailTransport, OAuthRegistry, IDVProvider). New uses whatever is
//     supplied and only builds the adapters left nil. This is how a host
//     that already owns a database, or a test, mounts identity without a
//     a real Postgres database.
type Options struct {
	// Config holds every env-driven setting (ports, tenant, JWT,
	// revocation mode, OAuth credentials, OTel, sweeper, etc.). Required.
	Config Config

	// Logger receives identity's structured logs. nil installs a no-op
	// logger; the container passes a zap production logger.
	Logger *zap.Logger

	// LocalLogger receives local-only background OpenTelemetry export error
	// diagnostics without re-entering an OTLP log bridge. nil uses Logger.
	LocalLogger *zap.Logger

	// TracerProvider optionally overrides the OpenTelemetry TracerProvider
	// built from standard OTEL_* environment variables.
	TracerProvider trace.TracerProvider

	// MeterProvider optionally overrides the OpenTelemetry MeterProvider built
	// from standard OTEL_* environment variables.
	MeterProvider metric.MeterProvider

	// GRPCTrustAuthTime lets the native-gRPC bridge pass
	// x-authenticated-auth-time through to the handlers. Set it only when
	// the host's gRPC auth interceptor deletes any value the client sent and
	// sets it from the verified token's auth_time claim (see the embedding
	// guide). Left false, the bridge drops it, and MergeAccounts and the
	// recovery-email changes over native gRPC are refused
	// reauthentication_required: a host interceptor written before the key
	// existed cannot let a client vouch for its own recent sign-in.
	GRPCTrustAuthTime bool
	// GRPCTrustAMR lets the native-gRPC bridge pass x-authenticated-amr and
	// x-authenticated-recovery-email-id through to the handlers. Set it only
	// when the host's gRPC auth interceptor deletes any value the client sent
	// for either and sets them from the verified token's amr claim, its values
	// separated by spaces, and its recovery_email_id claim (see the embedding
	// guide). Every handler that limits a session by how it was opened reads
	// them. Left false, the bridge replaces the amr with "unvouched" and drops
	// the id, so every session over native gRPC is treated as one a recovery
	// email may have opened, which cannot name its address: in a project
	// whose recovery emails sign in (recovery_emails.sign_in) it makes no
	// account security change, approves no QR sign-in and ListMyTenants lists
	// its explicit memberships only, hold or not; elsewhere it makes no
	// account security change and approves no QR sign-in while a recovery
	// hold is in force on its account. Without it a client could say no
	// recovery email opened its session, or name an address its account still
	// holds, and an interceptor that forwards no amr would say the first for
	// every session. RegisterGRPC logs grpc_amr_not_trusted when another key
	// is trusted and this one is not.
	GRPCTrustAMR bool
	// GRPCTrustSessionID requires the host interceptor to strip caller metadata
	// and supply X-Authenticated-Session-Id from a verified human token.
	GRPCTrustSessionID bool

	// MetricsRegistry is where identity records its Prometheus RED
	// metrics. nil uses prometheus.DefaultRegisterer (what the container
	// wants). Tests pass an isolated registry to avoid collisions.
	MetricsRegistry prometheus.Registerer

	// ── Injected adapters (optional) ─────────────────────────────────
	// Any field left nil is built from Config by New. Supplying one
	// overrides the Config-driven construction for that adapter.

	// Signer mints and verifies access tokens. nil builds the
	// Config.JWTSigner backend (file or kms_aws), including the dev
	// fallback key when no keys file is configured.
	Signer jwt.Signer

	// Repo and DB are the persistence adapters. They must be supplied
	// together: either both nil (New builds them from Config.RepoDriver)
	// or both set (New uses them and skips driver construction).
	Repo service.Repository
	DB   service.DB

	// EmailTransport delivers outbound mail. nil builds a transport from
	// the SMTP settings in Config (falling back to log-only). A supplied
	// transport is taken to deliver: Send returning nil reports a tenant
	// invitation's email as sent, and an error as failed.
	EmailTransport email.Transport

	// SMSSender delivers outbound SMS for phone verification. nil builds a
	// sender from the GATEWAY_SMS_* settings in Config (log-only when SMS
	// is disabled).
	SMSSender sms.Sender

	// TemplateMessageSender delivers phone verification codes as
	// messaging-app template messages, for projects whose phone.channels
	// lists "message". nil builds one from GATEWAY_TEMPLATEMSG_* (the
	// WhatsApp Business Cloud API), and leaves the channel unavailable when
	// no provider is named.
	TemplateMessageSender templatemsg.Sender

	// OAuthRegistry holds the per-provider exchangers. nil builds one
	// from the OAuth client credentials in Config. A supplied registry
	// cannot be rebuilt with another client, so a per-host client
	// (ADR-0019) whose base is one of its providers is unavailable.
	OAuthRegistry *oauth.Registry

	// IDVProvider drives document/selfie identity verification. nil
	// builds the Config.IDVProvider backend (which may itself be
	// disabled, leaving the IDV RPCs Unimplemented).
	IDVProvider idv.Provider

	// AssuranceWebVerifier is the web (captcha) arm of the client-assurance
	// layer, gating the unauthenticated auth endpoints. nil builds the
	// backend named by GATEWAY_ASSURANCE_WEB_PROVIDER (Turnstile or
	// reCAPTCHA v3); when no web provider is configured there is no web
	// verifier at all, so browser clients cannot obtain an assurance token
	// and only the mobile-attestation arms apply. Used only while
	// GATEWAY_ASSURANCE_ENABLED is set — a disabled deployment ignores any
	// verifier supplied here.
	AssuranceWebVerifier assurance.Verifier

	// DNSResolver is the TXT-lookup boundary VerifyDomain uses to confirm a
	// custom domain's ownership challenge. nil defaults to net.DefaultResolver
	// — the production behaviour. A host (or a full-stack test) supplies its
	// own resolver to verify domains without touching real DNS. Has effect
	// only on the postgres control-plane driver, where the DomainService is
	// wired; other drivers leave the domain RPCs Unimplemented.
	DNSResolver service.DNSResolver

	// SynchronousEmailSend forces request-phase credential emails to send
	// inline rather than on a detached goroutine, for full-stack tests that
	// read the recording mailer immediately after a request. Never set it in a
	// deployment: inline, a password-reset, email-code or magic-link request
	// takes as long as the account lookup, token write and SMTP send it
	// triggers, so its response time tells a caller whether the address has an
	// account (or, for a code, whether the project would mail it).
	SynchronousEmailSend bool

	// Clock overrides wall-clock time in AuthService when non-nil (for tests).
	Clock func() time.Time
}

// OptionsFromEnv loads Options from the environment exactly as the
// container binary does: it reads every GATEWAY_* variable into Config
// and leaves all adapter fields nil so New builds them from that Config.
// This keeps cmd/identity a thin shim and gives env-driven deployers an
// identical entry point.
func OptionsFromEnv() Options {
	return Options{
		Config:          *config.Load(),
		MetricsRegistry: prometheus.DefaultRegisterer,
	}
}
