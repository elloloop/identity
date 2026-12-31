// Package identityserver is identity's embeddable public API. It lets a
// Go program import identity and mount it into an existing server
// instead of running the dedicated container.
//
// Two mount surfaces are exposed, and a call meets the same handler by
// either:
//
//	srv, err := identityserver.New(ctx, identityserver.OptionsFromEnv())
//	mux.Handle("/", srv.Handler())   // Connect (gRPC, gRPC-Web, Connect)
//	srv.RegisterGRPC(grpcServer)     // native registration on a *grpc.Server
//	srv.Start(ctx)                   // background workers (audit, sweeper, signer reload)
//	defer srv.Shutdown(ctx)
//
// Handler returns the full middleware chain (CORS, auth, rate-limit,
// metrics, health, JWKS) wrapping the Connect handler — mount it on any
// HTTP/2 (or h2c) server. RegisterGRPC hands each call of a host's
// *grpc.Server to that handler inside the process. The host owns the
// listener, and a call says who makes it by its own bearer token: nothing
// that an interceptor of the host adds stands for one.
//
// cmd/identity is a thin shim over this package: it calls New with
// OptionsFromEnv and serves Handler, so the container behaves
// identically to embedding identity over HTTP.
package identityserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"go.uber.org/zap"
	"google.golang.org/grpc"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/service"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/passkeys"
)

// Server is a constructed, mountable identity service. Build it with
// New, expose it via Handler and/or RegisterGRPC, run its background
// workers with Start, and tear everything down with Shutdown.
type Server struct {
	built  *app.Built
	logger *zap.Logger

	// shutdownFns run in Shutdown, in reverse construction order, to
	// release everything New acquired (signer watcher,
	// OTel exporter). Each is wrapped to bound and log its own failure.
	shutdownFns []func(context.Context) error
}

// New assembles the identity service from opts. It builds the
// persistence, signer, WebAuthn, IDV and OpenTelemetry adapters that are
// not already injected, validates the configuration, and wires the
// service layer. It does NOT start background workers or bind any
// listener — call Start once you are ready to serve and Shutdown to
// drain.
//
// ctx scopes the construction-time setup (AWS config load,
// OTel exporter init); it is not retained.
func New(ctx context.Context, opts Options) (*Server, error) {
	a, err := assemble(ctx, opts)
	if err != nil {
		return nil, err
	}
	if err := a.begin(ctx); err != nil {
		a.server.cleanupOnError(ctx)
		return nil, err
	}
	return a.server, nil
}

// CheckSettings refuses the settings New would refuse, and neither migrates the database nor writes to it. A deploy
// step that migrates asks first, so that a server that will not start has changed nothing.
func CheckSettings(ctx context.Context, opts Options) error {
	a, err := assemble(ctx, opts)
	if err != nil {
		return err
	}
	a.server.cleanupOnError(ctx)
	return nil
}

// assembled is a server that has taken its settings, and has not touched the database's schema or rows.
type assembled struct {
	server *Server
	cfg    *Config
	built  *repo.Built
	made   *app.Made
	now    func() time.Time
	logger *zap.Logger
}

func assemble(ctx context.Context, opts Options) (*assembled, error) {
	logger := opts.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	cfg := opts.Config
	if cfg.DefaultProjectID == "" {
		// app.New does the same, but the database is bound to the project before that.
		cfg.DefaultProjectID = config.DefaultProjectIDFallback
	}

	now := opts.Clock
	if now == nil {
		now = time.Now
	}
	s := &Server{logger: logger}

	localLogger := opts.LocalLogger
	if localLogger == nil {
		localLogger = logger
	}
	tp := opts.TracerProvider
	mp := opts.MeterProvider
	if tp == nil || mp == nil {
		tel, err := observability.Setup(ctx, localLogger)
		if err != nil {
			return nil, fmt.Errorf("otel setup: %w", err)
		}
		s.shutdownFns = append(s.shutdownFns, tel.Shutdown)
		if tp == nil {
			tp = tel.TracerProvider
		}
		if mp == nil {
			mp = tel.MeterProvider
		}
	}

	signer := opts.Signer
	if signer == nil {
		var stopSigner func()
		var err error
		signer, stopSigner, err = buildSigner(ctx, &cfg, now, logger)
		if err != nil {
			s.cleanupOnError(ctx)
			return nil, fmt.Errorf("jwt signer: %w", err)
		}
		s.shutdownFns = append(s.shutdownFns, func(context.Context) error {
			stopSigner()
			return nil
		})
	}
	if err := jwtpkg.AssertJWKSIncludesActiveKIDs(signer, now().UTC()); err != nil {
		s.cleanupOnError(ctx)
		return nil, fmt.Errorf("jwks active kid drift: %w", err)
	}

	webauthnSvc, err := passkeys.NewWebAuthnService(passkeys.Config{
		RPID:   cfg.PasskeyRPID,
		RPName: cfg.PasskeyRPName,
		Origin: cfg.PasskeyOrigin,
	})
	if err != nil {
		s.cleanupOnError(ctx)
		return nil, fmt.Errorf("webauthn: %w", err)
	}

	totpKey, err := decodeTOTPKey(&cfg, logger)
	if err != nil {
		s.cleanupOnError(ctx)
		return nil, err
	}
	totpRecoveryPepper, err := decodeTOTPRecoveryPepper(&cfg, logger)
	if err != nil {
		s.cleanupOnError(ctx)
		return nil, err
	}
	projectSecretsKey, err := decodeProjectSecretsKey(&cfg)
	if err != nil {
		s.cleanupOnError(ctx)
		return nil, err
	}

	built, err := repo.Build(ctx, repo.Config{
		// The repository binds to the default project (ADR-0002): the Project
		// is the storage shard, so the data-plane partition is
		// DefaultProjectID, NOT the DefaultTenantID storage scope.
		// ensureDefaultProject (below) seeds a Project row whose id equals
		// DefaultProjectID so rows written under this binding are readable and
		// the FK to projects(id) is satisfied.
		ProjectID:                 cfg.DefaultProjectID,
		PostgresDSN:               cfg.PostgresDSN,
		PostgresMaxConns:          cfg.PostgresMaxConns,
		PostgresConnTimeoutMs:     cfg.PostgresConnTimeoutMs,
		PostgresAutoMigrate:       cfg.PostgresAutoMigrate,
		PostgresSchemaLater:       true,
		RequireVerifiedAuthDomain: cfg.RequireVerifiedAuthDomain,
		DatabasePool:              opts.DatabasePool,
	}, logger)
	if err != nil {
		s.cleanupOnError(ctx)
		return nil, fmt.Errorf("repo build: %w", err)
	}
	// Shutdown closes the connection pool, or a process that builds and shuts
	// down servers (tests, an embedder that restarts identity) leaks one each.
	s.shutdownFns = append(s.shutdownFns, func(context.Context) error {
		built.Close()
		return nil
	})

	idvProvider := opts.IDVProvider
	if idvProvider == nil {
		idvProvider, err = buildIDVProvider(&cfg, logger)
		if err != nil {
			s.cleanupOnError(ctx)
			return nil, fmt.Errorf("idv provider: %w", err)
		}
	}

	deps := app.Deps{
		Config:                &cfg,
		Logger:                logger,
		Signer:                signer,
		Repo:                  built.Repository,
		Passkeys:              webauthnSvc,
		TOTPKey:               totpKey,
		TOTPRecoveryPepper:    totpRecoveryPepper,
		ProjectSecretsKey:     projectSecretsKey,
		EmailTransport:        opts.EmailTransport,
		SMSSender:             opts.SMSSender,
		TemplateMessageSender: opts.TemplateMessageSender,
		OAuthRegistry:         opts.OAuthRegistry,
		IDVProvider:           idvProvider,
		AssuranceWebVerifier:  opts.AssuranceWebVerifier,
		MetricsRegistry:       opts.MetricsRegistry,
		ProjectResolver:       built.ProjectStore,
		TenantStore:           built.TenantStore,
		ControlPlaneStore:     built.ProjectStore,
		UpgradeSteps:          built.ProjectStore,
		NativeProducts:        built.ProjectStore,
		ActiveProjects:        built.ProjectStore,
		DirectoryCredentials:  built.ProjectStore,
		ProjectMemberStore:    built.ProjectStore,
		ProjectScopes:         built.ProjectStore,
		DNSResolver:           opts.DNSResolver,
		TracerProvider:        tp,
		MeterProvider:         mp,
	}
	opts.handTo(&deps)
	made, err := app.Make(ctx, deps)
	if err != nil {
		s.cleanupOnError(ctx)
		return nil, err
	}
	return &assembled{server: s, cfg: &cfg, built: built, made: made, now: now, logger: logger}, nil
}

// begin migrates the database, seeds the projects of the settings and starts the server on them.
func (a *assembled) begin(ctx context.Context) error {
	cfg, built, now, logger := a.cfg, a.built, a.now, a.logger
	if err := built.PrepareSchema(ctx); err != nil {
		return fmt.Errorf("repo build: %w", err)
	}

	// Seed the default project. The project is the zero-config isolation
	// entity later slices pin requests to, and maps onto the
	// DefaultTenantID storage scope. Its table comes from migration 0013,
	// so a deployment must
	// have run `identity migrate` (or set GATEWAY_POSTGRES_AUTO_MIGRATE)
	// before first boot: surfaced fail-fast below rather than as a
	// confusing error on the first request.
	if err := ensureDefaultProject(ctx, built, cfg, logger); err != nil {
		return err
	}
	if err := ensureStaffProject(ctx, built, cfg, logger); err != nil {
		return err
	}

	// Seed the project console accounts belong to
	// (GATEWAY_DEVELOPER_PROJECT_ID), beside the default project.
	if err := ensureDeveloperProject(ctx, built, cfg, logger); err != nil {
		return err
	}

	// Seed the default project's branded serving hostnames from config
	// (GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS) so the Host→project resolver
	// maps them to the default project. Deployer-owned, so seeded verified.
	if err := ensureProjectAuthDomains(ctx, built, cfg, now, logger); err != nil {
		return err
	}

	served, err := a.made.Begin(ctx)
	if err != nil {
		return err
	}
	a.server.built = served
	return nil
}

// defaultProjectName is the human-readable name stamped on the
// auto-seeded default project.
const defaultProjectName = "Default Project"

// ensureDefaultProject idempotently seeds the control-plane default
// project. It is a no-op when DefaultProjectID is explicitly blank. The
// project's id is
// DefaultProjectID; it maps onto the DefaultTenantID storage scope. Any
// error fails boot (fail-fast) with a hint to run migrations, since a
// missing projects table means migration 0013 was never applied.
func ensureDefaultProject(ctx context.Context, built *repo.Built, cfg *Config, logger *zap.Logger) error {
	if cfg.DefaultProjectID == "" {
		return nil
	}
	proj, err := built.ProjectStore.EnsureDefaultProject(
		ctx, cfg.DefaultProjectID, cfg.DefaultTenantID, defaultProjectName,
	)
	if err != nil {
		return fmt.Errorf(
			"default project bootstrap (run `identity migrate` if the projects table is missing): %w",
			err,
		)
	}
	logger.Info("default_project_ensured",
		zap.String("project_id", proj.ID),
		zap.String("storage_scope_id", proj.StorageScopeID))
	return nil
}

// developerProjectName is the human-readable name stamped on the developer
// project when the server creates it.
const developerProjectName = "Developers"

// ensureDeveloperProject seeds the project console accounts belong to
// (GATEWAY_DEVELOPER_PROJECT_ID). It is a no-op when none is configured.
//
// A project that already has the id is adopted unchanged, so a host can
// point the setting at a project it already runs. A new one is its own
// storage scope and has an empty config: no access mode, so nobody signs in
// to the console until the operator chooses one. Either way the project ends
// up with a publishable key, which the console page sends to reach it. A
// storage scope by that name that another project holds fails boot, like any
// other error here.
func ensureDeveloperProject(ctx context.Context, built *repo.Built, cfg *Config, logger *zap.Logger) error {
	if cfg.DeveloperProjectID == "" {
		return nil
	}
	proj, err := built.ProjectStore.EnsureDeveloperProject(
		ctx, cfg.DeveloperProjectID, developerProjectName, service.NewPublishableKey(),
	)
	if err != nil {
		return fmt.Errorf(
			"developer project bootstrap (GATEWAY_DEVELOPER_PROJECT_ID=%q; run `identity migrate` if the projects table is missing): %w",
			cfg.DeveloperProjectID, err,
		)
	}
	// The key is the public lookup key the console is opened with
	// (/console/?project_key=…) where the project has no address of its own.
	key, err := built.ProjectStore.ProjectPublishableKey(ctx, proj.ID)
	if err != nil {
		return fmt.Errorf("developer project bootstrap: %w", err)
	}
	logger.Info("developer_project_ensured",
		zap.String("project_id", proj.ID),
		zap.String("storage_scope_id", proj.StorageScopeID),
		zap.String("publishable_key", key))
	return nil
}

// ensureStaffProject creates the staff project (GATEWAY_STAFF_PROJECT_ID,
// ADR-0023) at boot when no project has that id, signing up by invitation
// only. A project that already has the id is left exactly as it is, so a host
// may point the setting at a project of its own. A no-op with the setting
// unset; any error fails boot.
func ensureStaffProject(ctx context.Context, built *repo.Built, cfg *Config, logger *zap.Logger) error {
	if cfg.StaffProjectID == "" {
		return nil
	}
	_, created, err := built.ProjectStore.EnsureStaffProject(ctx, cfg.StaffProjectID, app.StaffProjectName)
	if err != nil {
		return fmt.Errorf("staff project bootstrap: %w", err)
	}
	if created {
		// Its key is said once the project has one: staff_project_ensured, when the server is put together.
		logger.Info("staff_project_created", zap.String("project_id", cfg.StaffProjectID))
	}
	return nil
}

// ensureProjectAuthDomains idempotently seeds the default project's branded
// serving hostnames from GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS — the first
// entry is the primary (drives branded link/cookie building), the rest are
// additional serving hosts. All are seeded VERIFIED: they are deployer-owned
// (a customer-supplied custom domain goes through DNS verification instead).
// A no-op when there is no default project, or no domains are configured. Any
// error fails boot, like the project bootstrap.
func ensureProjectAuthDomains(ctx context.Context, built *repo.Built, cfg *Config, now func() time.Time, logger *zap.Logger) error {
	if cfg.DefaultProjectID == "" {
		return nil
	}
	hosts := cfg.DefaultProjectAuthDomainList()
	if len(hosts) == 0 {
		return nil
	}
	verifiedAt := now().UnixMilli()
	for i, host := range hosts {
		isPrimary := i == 0
		if err := built.ProjectStore.EnsureAuthDomain(ctx, cfg.DefaultProjectID, host, isPrimary, verifiedAt); err != nil {
			return fmt.Errorf("seed auth domain %q: %w", host, err)
		}
		logger.Info("project_auth_domain_seeded",
			zap.String("project_id", cfg.DefaultProjectID),
			zap.String("hostname", host),
			zap.Bool("primary", isPrimary))
	}
	return nil
}

// Handler returns the identity HTTP handler: the full middleware chain
// wrapping the Connect-RPC mux. It serves the Connect, gRPC, and
// gRPC-Web protocols, plus /health, /readyz and /.well-known/jwks.json.
// Mount it on any HTTP/2 (or h2c) server.
func (s *Server) Handler() http.Handler {
	return s.built.Handler
}

// RegisterGRPC registers identity onto an existing *grpc.Server (any
// grpc.ServiceRegistrar). The host owns the listener and any gRPC-side
// interceptors.
//
// Each call is handed to Handler inside the process, so it meets what a call
// over HTTP meets: the project of its key, the limits of the address it comes
// from, the bearer token in its authorization, and the gate. A host's
// interceptor vouches for nobody: no x-authenticated-… key is read, whoever
// set it.
//
// A panic in a handler is answered with codes.Internal and logged, not
// propagated into the host's process.
func (s *Server) RegisterGRPC(reg grpc.ServiceRegistrar) {
	recoveringRegistrar{ServiceRegistrar: reg, logger: s.logger}.
		RegisterService(newGRPCBridge(s.built.Handler).service(), identitypb.UnimplementedIdentityServiceServer{})
}

// Start begins the timers: what is due by the clock is done from here on, and
// for the file signer SIGHUP reads its key again. It is idempotent, and does
// nothing after Shutdown or with Options.ByHand. ctx is accepted for symmetry;
// what Start begins ends with Shutdown.
func (s *Server) Start(_ context.Context) error {
	s.built.Start() //nolint:contextcheck // what this begins ends with Shutdown, not with ctx
	return nil
}

// Shutdown ends the timers, waits for what is under way, and then releases
// every resource New acquired (signer watcher, OTel exporter, the database),
// in reverse order. Call it after the last request was answered: what a call
// left to be done after its answer, a message above all, is done before the
// database closes. When ctx ends first, the error names what is left. It is
// safe to call without a preceding Start and safe to call more than once.
func (s *Server) Shutdown(ctx context.Context) error {
	return errors.Join(s.built.Stop(ctx), s.runShutdownFns(ctx))
}

// cleanupOnError releases whatever New already acquired when a later
// construction step fails, so a failed New leaks nothing.
func (s *Server) cleanupOnError(ctx context.Context) {
	_ = s.runShutdownFns(ctx)
}

func (s *Server) runShutdownFns(ctx context.Context) error {
	var firstErr error
	for i := len(s.shutdownFns) - 1; i >= 0; i-- {
		if err := s.shutdownFns[i](ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	s.shutdownFns = nil
	return firstErr
}
