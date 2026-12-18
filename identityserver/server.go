// Package identityserver is identity's embeddable public API. It lets a
// Go program import identity and mount it into an existing server
// instead of running the dedicated container.
//
// Two mount surfaces are exposed, both backed by one service-layer
// wiring:
//
//	srv, err := identityserver.New(ctx, identityserver.OptionsFromEnv())
//	mux.Handle("/", srv.Handler())   // Connect (gRPC, gRPC-Web, Connect)
//	srv.RegisterGRPC(grpcServer)     // native registration on a *grpc.Server
//	srv.Start(ctx)                   // background workers (audit, sweeper, signer reload)
//	defer srv.Shutdown(ctx)
//
// Handler returns the full middleware chain (CORS, auth, rate-limit,
// metrics, health, JWKS) wrapping the Connect handler — mount it on any
// HTTP/2 (or h2c) server. RegisterGRPC bridges identity's Connect
// service implementation onto a host *grpc.Server; the host owns the
// listener and any gRPC-side auth interceptors.
//
// cmd/identity is a thin shim over this package: it calls New with
// OptionsFromEnv and serves Handler, so the container behaves
// identically to embedding identity over HTTP.
package identityserver

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
	"google.golang.org/grpc"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/app"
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
	built     *app.Built
	logger    *zap.Logger
	grpcTrust grpcTrust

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
	logger := opts.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	cfg := opts.Config

	s := &Server{logger: logger, grpcTrust: grpcTrust{
		authTime: opts.GRPCTrustAuthTime, amr: opts.GRPCTrustAMR, sessionID: opts.GRPCTrustSessionID,
	}}

	localLogger := opts.LocalLogger
	if localLogger == nil {
		localLogger = logger
	}
	tp := opts.TracerProvider
	mp := opts.MeterProvider
	if tp == nil || mp == nil {
		gatherer, _ := opts.MetricsRegistry.(prometheus.Gatherer)
		tel, err := observability.Setup(ctx, localLogger, gatherer)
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
		signer, stopSigner, err = buildSigner(ctx, &cfg, logger)
		if err != nil {
			s.cleanupOnError(ctx)
			return nil, fmt.Errorf("jwt signer: %w", err)
		}
		s.shutdownFns = append(s.shutdownFns, func(context.Context) error {
			stopSigner()
			return nil
		})
	}
	if err := jwtpkg.AssertJWKSIncludesActiveKIDs(signer, time.Now().UTC()); err != nil {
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

	authRepo, dbAdapter := opts.Repo, opts.DB
	var projectResolver service.ProjectResolver
	var tenantAutoFormer service.TenantAutoFormStore
	var domainStore service.DomainStore
	var tenantStore service.TenantStore
	var membershipStore service.MembershipStore
	var invitationStore service.InvitationStore
	var managedSetups service.ManagedSetupStore
	var managedMembers service.ManagedMemberStore
	var managedHelp service.ManagedHelpStore
	var controlPlaneStore service.ControlPlaneProjectStore
	var upgradeSteps service.UpgradeStepStore
	var webhookSubscriptions service.WebhookSubscriptionStore
	var scimTokens service.SCIMTokenStore
	var resourceServers service.ResourceServerStore
	var nativeProducts service.NativeProductStore
	var activeProjects service.ActiveProjectStore
	var projectLister service.ProjectLister
	var directoryCredentials service.DirectoryCredentialStore
	var platformAdminStore service.PlatformAdminStore
	var projectMembers service.ProjectMemberStore
	var projectScopes service.ProjectScopeReader
	var loginPolicyStore service.LoginPolicyStore
	var loginGovernance *service.LoginGovernance
	if authRepo == nil || dbAdapter == nil {
		built, buildErr := repo.Build(ctx, repo.Config{
			Driver: repo.Driver(cfg.RepoDriver),
			// The boot-default Repository/DB binds to the default project
			// (ADR-0002): the Project is the storage shard, so the data-plane
			// partition is DefaultProjectID, NOT the DefaultTenantID storage
			// scope. ensureDefaultProject (below) seeds a Project row whose id
			// equals DefaultProjectID so rows written under this binding are
			// readable and the FK to projects(id) is satisfied.
			ProjectID:                 cfg.DefaultProjectID,
			PostgresDSN:               cfg.PostgresDSN,
			PostgresMaxConns:          cfg.PostgresMaxConns,
			PostgresConnTimeoutMs:     cfg.PostgresConnTimeoutMs,
			PostgresAutoMigrate:       cfg.PostgresAutoMigrate,
			SQLitePath:                cfg.SQLitePath,
			SQLiteMaxConns:            cfg.SQLiteMaxConns,
			RequireVerifiedAuthDomain: cfg.RequireVerifiedAuthDomain,
		}, logger)
		if buildErr != nil {
			s.cleanupOnError(ctx)
			return nil, fmt.Errorf("repo build: %w", buildErr)
		}
		authRepo, dbAdapter = built.Repository, built.DB
		// A repository New built is New's to release: Shutdown closes its
		// connection pool, or a process that builds and shuts down servers
		// (tests, an embedder that restarts identity) leaks one pool each.
		// One the embedder supplied is the embedder's.
		if closer, ok := built.Repository.(interface{ Close() }); ok {
			s.shutdownFns = append(s.shutdownFns, func(context.Context) error {
				closer.Close()
				return nil
			})
		}
		projectResolver = built.ProjectResolver()
		tenantAutoFormer = built.TenantAutoFormer()
		domainStore = built.DomainStoreIface()
		tenantStore = built.TenantStoreIface()
		membershipStore = built.MembershipStoreIface()
		invitationStore = built.InvitationStoreIface()
		managedSetups = built.ManagedSetupStore()
		managedMembers = built.ManagedMemberStore()
		managedHelp = built.ManagedHelpStore()
		controlPlaneStore = built.ControlPlaneStore()
		upgradeSteps = built.UpgradeSteps()
		webhookSubscriptions = built.WebhookSubscriptionStore()
		scimTokens = built.SCIMTokenStore()
		resourceServers = built.ResourceServerStore()
		nativeProducts = built.NativeProducts()
		activeProjects = built.ActiveProjects()
		projectLister = built.ProjectLister()
		directoryCredentials = built.DirectoryCredentialStore()
		platformAdminStore = built.PlatformAdminStoreIface()
		projectMembers = built.ProjectMembers()
		projectScopes = built.ProjectScopes()
		loginPolicyStore = built.LoginPolicyStoreIface()
		loginGovernance = built.LoginGovernance()

		// Seed the control-plane default project (postgres only; the
		// memory driver has no control plane, so built.ProjectStore is nil). The
		// project is the zero-config isolation entity later slices pin
		// requests to, and maps onto the DefaultTenantID storage scope. Its
		// table comes from migration 0013, so a postgres deployment must
		// have run `identity migrate` (or set GATEWAY_POSTGRES_AUTO_MIGRATE)
		// before first boot — surfaced fail-fast below rather than as a
		// confusing error on the first request.
		if err := ensureDefaultProject(ctx, built, &cfg, logger); err != nil {
			s.cleanupOnError(ctx)
			return nil, err
		}
		if err := ensureStaffProject(ctx, built, &cfg, logger); err != nil {
			s.cleanupOnError(ctx)
			return nil, err
		}

		// Seed the project console accounts belong to
		// (GATEWAY_DEVELOPER_PROJECT_ID), beside the default project.
		if err := ensureDeveloperProject(ctx, built, &cfg, logger); err != nil {
			s.cleanupOnError(ctx)
			return nil, err
		}

		// Seed the default project's branded serving hostnames from config
		// (GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS) so the Host→project resolver
		// maps them to the default project. Deployer-owned, so seeded verified.
		if err := ensureProjectAuthDomains(ctx, built, &cfg, logger); err != nil {
			s.cleanupOnError(ctx)
			return nil, err
		}
	}

	idvProvider := opts.IDVProvider
	if idvProvider == nil {
		idvProvider, err = buildIDVProvider(&cfg, logger)
		if err != nil {
			s.cleanupOnError(ctx)
			return nil, fmt.Errorf("idv provider: %w", err)
		}
	}

	// app.New starts no goroutines; its background workers (sweeper, audit
	// flusher) own their root context, created and cancelled by
	// Start/Shutdown, not the construction ctx.
	built, err := app.New(app.Deps{ //nolint:contextcheck // workers own their context, not New's ctx
		Config:                &cfg,
		Logger:                logger,
		Signer:                signer,
		Repo:                  authRepo,
		DB:                    dbAdapter,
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
		ProjectResolver:       projectResolver,
		TenantAutoFormer:      tenantAutoFormer,
		DomainStore:           domainStore,
		TenantStore:           tenantStore,
		MembershipStore:       membershipStore,
		InvitationStore:       invitationStore,
		ManagedSetups:         managedSetups,
		ManagedMembers:        managedMembers,
		ManagedHelp:           managedHelp,
		ControlPlaneStore:     controlPlaneStore,
		UpgradeSteps:          upgradeSteps,
		WebhookSubscriptions:  webhookSubscriptions,
		SCIMTokens:            scimTokens,
		ResourceServers:       resourceServers,
		NativeProducts:        nativeProducts,
		ActiveProjects:        activeProjects,
		Projects:              projectLister,
		DirectoryCredentials:  directoryCredentials,
		PlatformAdminStore:    platformAdminStore,
		ProjectMemberStore:    projectMembers,
		ProjectScopes:         projectScopes,
		LoginPolicyStore:      loginPolicyStore,
		LoginGovernance:       loginGovernance,
		DNSResolver:           opts.DNSResolver,
		SynchronousEmailSend:  opts.SynchronousEmailSend,
		Clock:                 opts.Clock,
		TracerProvider:        tp,
		MeterProvider:         mp,
	})
	if err != nil {
		s.cleanupOnError(ctx)
		return nil, err
	}
	s.built = built
	return s, nil
}

// defaultProjectName is the human-readable name stamped on the
// auto-seeded default project.
const defaultProjectName = "Default Project"

// ensureDefaultProject idempotently seeds the control-plane default
// project when identity built a postgres-backed repository. It is a no-op
// for memory (built.ProjectStore is nil) and when
// DefaultProjectID is explicitly blank. The project's id is
// DefaultProjectID; it maps onto the DefaultTenantID storage scope. Any
// error fails boot (fail-fast) with a hint to run migrations, since a
// missing projects table means migration 0013 was never applied.
func ensureDefaultProject(ctx context.Context, built *repo.Built, cfg *Config, logger *zap.Logger) error {
	if built.ProjectStore == nil || cfg.DefaultProjectID == "" {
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
	observability.LoggerFor(ctx, logger).Info("default_project_ensured",
		zap.String("project_id", proj.ID),
		zap.String("storage_scope_id", proj.StorageScopeID))
	return nil
}

// developerProjectName is the human-readable name stamped on the developer
// project when the server creates it.
const developerProjectName = "Developers"

// ensureDeveloperProject idempotently seeds the project whose accounts are
// console accounts when GATEWAY_DEVELOPER_PROJECT_ID names one and identity
// built a postgres-backed repository. It is a no-op for memory (no control
// plane) and when no developer project is configured.
//
// A project that already has the id is adopted unchanged, so a host can
// point the setting at a project it already runs. A new one is its own
// storage scope and has an empty config: no access mode, so nobody signs in
// to the console until the operator chooses one. Either way the project ends
// up with a publishable key, which the console page sends to reach it. A
// storage scope by that name that another project holds fails boot, like any
// other error here.
func ensureDeveloperProject(ctx context.Context, built *repo.Built, cfg *Config, logger *zap.Logger) error {
	if built.ProjectStore == nil || cfg.DeveloperProjectID == "" {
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
	observability.LoggerFor(ctx, logger).Info("developer_project_ensured",
		zap.String("project_id", proj.ID),
		zap.String("storage_scope_id", proj.StorageScopeID),
		zap.String("publishable_key", key))
	return nil
}

// staffProjectName is the name stamped on a staff project the server
// creates.
const staffProjectName = "Staff"

// ensureStaffProject creates the staff project (GATEWAY_STAFF_PROJECT_ID,
// ADR-0023) at boot when no project has that id, signing up by invitation
// only. A project that already has the id is left exactly as it is, so a host
// may point the setting at a project of its own. A no-op without a control
// plane or with the setting unset; any error fails boot.
func ensureStaffProject(ctx context.Context, built *repo.Built, cfg *Config, logger *zap.Logger) error {
	if built.ProjectStore == nil || cfg.StaffProjectID == "" {
		return nil
	}
	proj, created, err := built.ProjectStore.EnsureStaffProject(ctx, cfg.StaffProjectID, staffProjectName)
	if err != nil {
		return fmt.Errorf("staff project bootstrap: %w", err)
	}
	observability.LoggerFor(ctx, logger).Info("staff_project_ensured",
		zap.String("project_id", proj.ID),
		zap.Bool("created", created))
	return nil
}

// ensureProjectAuthDomains idempotently seeds the default project's branded
// serving hostnames from GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS — the first
// entry is the primary (drives branded link/cookie building), the rest are
// additional serving hosts. All are seeded VERIFIED: they are deployer-owned
// (a customer-supplied custom domain goes through DNS verification instead).
// A no-op when there is no control plane, no default project, or no domains
// configured. Any error fails boot, like the project bootstrap.
func ensureProjectAuthDomains(ctx context.Context, built *repo.Built, cfg *Config, logger *zap.Logger) error {
	if built.ProjectStore == nil || cfg.DefaultProjectID == "" {
		return nil
	}
	hosts := cfg.DefaultProjectAuthDomainList()
	if len(hosts) == 0 {
		return nil
	}
	verifiedAt := time.Now().UnixMilli()
	for i, host := range hosts {
		isPrimary := i == 0
		if err := built.ProjectStore.EnsureAuthDomain(ctx, cfg.DefaultProjectID, host, isPrimary, verifiedAt); err != nil {
			return fmt.Errorf("seed auth domain %q: %w", host, err)
		}
		observability.LoggerFor(ctx, logger).Info("project_auth_domain_seeded",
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
// interceptors. The registered service delegates to the same Connect
// service implementation Handler serves, so both surfaces share one
// wiring.
//
// Note: the HTTP middleware chain (CORS, rate-limit, the JWT auth
// middleware that populates X-Authenticated-User-Id, health, JWKS) is
// HTTP-only. Over native gRPC the host is responsible for authentication
// — supply a server interceptor that verifies the bearer token and
// forwards identity's expected metadata (see docs/embedding.md) — and for
// every per-IP limit except those of the calls a machine credential makes
// (the directory reads, the tenant operations and the account proofs),
// which the bridge enforces from the same budgets as the HTTP surface.
//
// A panic in a handler is answered with codes.Internal and logged, not
// propagated into the host's process.
func (s *Server) RegisterGRPC(reg grpc.ServiceRegistrar) {
	if (s.grpcTrust.authTime || s.grpcTrust.sessionID) && !s.grpcTrust.amr {
		s.logger.Warn("grpc_amr_not_trusted",
			zap.String("hint", "the interceptor forwards the verified token's other keys but GRPCTrustAMR is unset, "+
				"so every native-gRPC session is treated as one a recovery email may have opened; "+
				"forward the token's amr as x-authenticated-amr and its recovery_email_id as "+
				"x-authenticated-recovery-email-id and set GRPCTrustAMR (see the embedding guide)"))
	}
	identitypb.RegisterIdentityServiceServer(recoveringRegistrar{ServiceRegistrar: reg, logger: s.logger}, newGRPCBridge(s.built, s.logger, s.grpcTrust))
}

// Start launches the background workers: the async audit flusher, the
// expired-row sweeper, and (for the file signer) SIGHUP-driven key
// reload. It is idempotent. ctx is accepted for symmetry and future use;
// the workers manage their own lifetimes and stop on Shutdown.
func (s *Server) Start(_ context.Context) error {
	s.built.Start()
	return nil
}

// Shutdown drains the background workers and releases every resource New
// acquired (signer watcher, OTel exporter), in reverse
// order. It is safe to call without a preceding Start and safe to call
// more than once. The first non-nil release error is returned after all
// releases run.
func (s *Server) Shutdown(ctx context.Context) error {
	s.built.Stop()
	return s.runShutdownFns(ctx)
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
