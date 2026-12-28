package identityserver

import (
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/app"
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

	// EmailTransport delivers outbound mail. nil builds a transport from
	// the SMTP settings in Config (falling back to log-only). A supplied
	// transport is taken to deliver: Send returning nil reports a tenant
	// invitation's email as sent, and an error as failed.
	EmailTransport email.Transport

	// SMSSender delivers outbound SMS for phone verification. nil builds a
	// sender from the GATEWAY_SMS_* settings in Config (log-only when SMS
	// is disabled). A project that sends by the host's account sends
	// nothing, here too, unless Config.SMSEnabled says that there is one.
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
	// own resolver to verify domains without touching real DNS.
	DNSResolver service.DNSResolver

	// Clock is what the server reads the time from: how old a session, a token
	// or a budget is, and when a record was made. nil is the machine's.
	Clock func() time.Time

	// Outside says how the server reaches what is not part of it. The zero
	// value is the world as it is.
	Outside Outside

	// ByHand leaves the timers off: the server does by the clock only what
	// Server.Work is called for.
	ByHand bool

	// DatabasePool changes the settings of the pool of connections before New
	// opens it, for a host that traces its statements or reaches its database
	// in a way of its own. Every setting has its value when it is called; one
	// it sets wins. PrepareConn is what holds each statement to its own
	// project, so a hook of the host calls the one it finds there.
	DatabasePool func(*pgxpool.Config)
}

// handTo puts what the host says of the world and of the time into what the
// server is made from.
func (o Options) handTo(deps *app.Deps) {
	deps.Outside = app.Outside(o.Outside)
	deps.Clock = o.Clock
	deps.ByHand = o.ByHand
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
