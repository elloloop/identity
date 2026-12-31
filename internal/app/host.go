package app

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/idv"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/samlidp"
)

// host is what the server itself brings and no area makes: its database, its clock, its keys, and its ways to the world
// outside. It is made once, before the areas, and nothing in it changes afterwards but kept and own, which need the
// first area and are set right after it.
type host struct {
	cfg *config.Config
	log *zap.Logger
	db  *store.DB

	// now is the one clock, in milliseconds. Every area, every signer and every check of a token reads it, so whoever
	// gives another one moves the whole server.
	now func() int64

	// signer signs access tokens, the tokens other apps get, and the word that a session ended.
	signer signing
	// secrets seals and opens the secrets kept in records and in the settings of projects.
	secrets *service.ProjectSecretVault
	// secretKey opens the secrets of authenticators, and pepper goes into the digests of recovery codes, reset links
	// and what the mail keeps.
	secretKey []byte
	pepper    []byte

	// records looks up the text records of domains. It is the only resolver that is asked for them.
	records service.DNSResolver
	// out calls hosts that somebody else named: a listener, an app that is told, a company's provider. It refuses
	// addresses inside the host's own network.
	out    *netguard.Dialer
	client *http.Client
	// issuers are the providers that companies sign in with, and native checks what the kits in phones bring.
	issuers *oauth.Issuers
	native  ways.NativeTokens

	senders outboundSenders
	// audit writes the lines of the services that go on as they are, into the table the event area reads.
	audit *audit.Logger
	// events signs an event and posts it.
	events events.Sender

	metrics prometheus.Registerer
	meters  metric.MeterProvider

	// defaults are the sections of settings a project starts with where the host says so.
	defaults settings.Sections

	// resolver finds the project of a request, and projects a project by its id. Both remember for a short while.
	resolver service.ProjectResolver
	projects service.ProjectScopeReader
	// cache is what this server remembers of live sessions. nil where every session lasts as long as its token.
	cache *middleware.SessionCache
	// windows counts tries, and errands runs what a call leaves to be done after its answer.
	windows *windows
	errands *errands

	kept kept
	// own answers what areas ask about sections of a project's settings that no area keeps.
	own *identityconnect.ProjectSettings
}

// signing is a signer that can sign everything this server gives out.
type signing interface {
	grant.Signer
	jwt.Signer
	jwt.OIDCLogoutSigner
	jwt.LogoutTokenSigner
}

// kept are the services that no area takes over, which go on as they are and read accounts and settings through the
// areas.
type kept struct {
	auth     *service.AuthService
	console  *service.ProjectConsoleService
	admin    *service.ControlPlaneAdminService
	checks   *service.IdentityVerificationService
	projects *checkedProjects
	servers  serviceRows
	texts    ways.Senders
	samlKeys *service.SAMLSigningKeys
	oauth    *service.OAuthResolver
}

// serviceRows reads the services of a project, which ask this server what a token they are shown is worth.
type serviceRows interface {
	Get(ctx context.Context, id string) (*identity.ResourceServer, error)
	At(ctx context.Context, resource string) (*identity.ResourceServer, error)
}

// outsideTimeout bounds one call to a host that somebody else named, and the opening of a connection to it. An event
// that waits longer would run into the end of the time its delivery is held.
const outsideTimeout = 10 * time.Second

// addressesDigested is the word of ways.addresses_kept under which a work address is kept as a digest only. The digest is
// made with a key of the project, which is itself kept sealed.
const addressesDigested = "digest_of_work"

// hostOf makes the host's part from what the caller of New gave and what the configuration says. It stops the start
// where something every area needs cannot be made, and names the setting. It reads no database and calls nobody.
func hostOf(deps Deps, db *store.DB) (*host, error) {
	if db == nil {
		return nil, errors.New("the server keeps everything in PostgreSQL: " +
			"set GATEWAY_POSTGRES_DSN to its address")
	}
	if deps.ProjectResolver == nil {
		return nil, errors.New("the server was given nothing that finds the project of a request (Deps.ProjectResolver)")
	}
	signer, can := deps.Signer.(signing)
	if !can {
		return nil, fmt.Errorf("the signer %T cannot sign that a session ended", deps.Signer)
	}
	cfg := deps.Config
	defaults, err := settings.ReadHost(cfg.ProjectWaysJSON, cfg.ProjectLookJSON, words.CheckLook)
	if err != nil {
		return nil, fmt.Errorf("reading the settings a project starts with: %w", err)
	}
	clock := deps.clock()
	h := &host{
		cfg:       cfg,
		log:       deps.Logger,
		db:        db,
		now:       func() int64 { return clock().UnixMilli() },
		signer:    signer,
		secrets:   service.NewProjectSecretVault(deps.ProjectSecretsKey),
		secretKey: deps.TOTPKey,
		pepper:    deps.TOTPRecoveryPepper,
		records:   deps.DNSResolver,
		metrics:   deps.MetricsRegistry,
		meters:    deps.MeterProvider,
		defaults:  defaults,
	}
	if defaults.Ways.AddressesKept == addressesDigested && !h.secrets.HasKey() {
		return nil, errors.New("GATEWAY_PROJECT_WAYS keeps addresses as " + addressesDigested +
			", which needs a key to digest them with: set GATEWAY_PROJECT_SECRETS_KEY")
	}
	if h.log == nil {
		h.log = zap.NewNop()
	}
	if h.records == nil {
		h.records = net.DefaultResolver
	}
	if h.meters == nil {
		h.meters = otel.GetMeterProvider()
	}
	h.audit = auditLogOf(h.db, h.cfg.DefaultProjectID, h.log)
	h.windows, h.errands = newWindows(h.now), newErrands(h.log, errandsMost)
	h.resolver = projectResolver(deps, h.now)
	h.projects = h.resolver
	if err := h.reachOutside(deps); err != nil {
		return nil, err
	}
	if err := h.rememberSessions(deps.Repo); err != nil {
		return nil, err
	}
	return h, nil
}

// reachOutside makes the one dialer and the one client of the host, and everything that calls somebody with them.
func (h *host) reachOutside(deps Deps) error {
	policy, err := h.cfg.OutboundPolicy()
	if err != nil {
		return fmt.Errorf("reading which private networks may be called: %w", err)
	}
	if policy, err = policy.Allowing(deps.Outside.Networks); err != nil {
		return fmt.Errorf("reading which private networks the host lets be called: %w", err)
	}
	h.out = policy.NewDialer(outsideTimeout)
	if deps.Outside.Resolver != nil {
		h.out = h.out.WithResolver(deps.Outside.Resolver)
	}
	h.client = observability.WrapHTTPClient(h.out.HTTPClientTrusting(outsideTimeout, deps.Outside.Roots))
	h.events = observability.WrapEventSender(events.NewHTTPSender(h.client))
	h.issuers = oauth.NewIssuers(oauth.IssuersConfig{
		HTTPClient: h.client,
		CheckURL: func(address string) error {
			return netguard.ValidateHTTPSURL(address, "the address of the sign-in provider")
		},
		Now: clocked(h.now),
	})
	h.native = nativeTokens(deps, h)
	if deps.SMTPDialer == nil {
		deps.SMTPDialer = h.out
	}
	h.senders, err = buildOutboundSenders(deps, h.audit, h.log)
	return err
}

// rememberSessions makes the memory of live sessions, where a token is good for only as long as its session is.
func (h *host) rememberSessions(source middleware.SessionSource) error {
	if h.cfg.RevocationMode != config.RevocationModeSession {
		return nil
	}
	metrics, err := middleware.NewSessionMetricsWithMeter(h.metrics, h.meters)
	if err != nil {
		return fmt.Errorf("counting the questions about sessions: %w", err)
	}
	h.cache = middleware.NewSessionCache(source, h.cfg.SessionCacheTTL(), clocked(h.now), metrics)
	return nil
}

// projectResolver remembers what the store of projects answers for as long as the configuration says.
func projectResolver(deps Deps, now func() int64) service.ProjectResolver {
	resolver := service.NewCachingProjectResolver(deps.ProjectResolver,
		deps.Config.ProjectResolutionCacheTTL(), deps.Config.ProjectResolutionCacheMaxEntries)
	if remembers, is := resolver.(*service.CachingProjectResolver); is {
		return remembers.WithClock(clocked(now))
	}
	return resolver
}

// auditLogOf writes the audit lines of the services that go on as they are, each into the project of its request, and
// once what it tells of is kept.
func auditLogOf(db *store.DB, project string, log *zap.Logger) *audit.Logger {
	return audit.NewLogger(auditLines{store.NewAuditEvents(db)}, project, log).
		WithDeferral(store.After).
		WithProjectScoper(func(ctx context.Context) string {
			if scope := service.ProjectScopeFromContext(ctx); scope != nil {
				return scope.ProjectID
			}
			return ""
		})
}

// auditLines keeps the lines of those services in the list the areas write to.
type auditLines struct{ events *store.AuditEvents }

// WriteAudit writes one line.
func (a auditLines) WriteAudit(ctx context.Context, r audit.Record) error {
	return a.events.Insert(identity.WithProject(ctx, identity.Project{ID: r.ProjectID}), []identity.AuditEvent{{
		ID: identity.NewID(), ProjectID: r.ProjectID, EventType: string(r.Event), Actor: r.ActorUserID,
		Target: r.TargetUserID, IPAddress: r.IPAddress, UserAgent: event.KeptUserAgent(r.UserAgent), Success: r.Success,
		Details: json.RawMessage(r.Details), OccurredAtMs: r.AtMs,
	}})
}

// nativeTokens checks what a provider's own kit gave a phone app, or takes none where the host switched that off.
func nativeTokens(deps Deps, h *host) ways.NativeTokens {
	if !h.cfg.NativeOAuthEnabled {
		return noNativeTokens{}
	}
	if own := deps.NativeOAuthVerifier; own != nil {
		return own
	}
	return buildNativeOAuthVerifier(h.cfg, h.client, deps.Outside.Providers, clocked(h.now), h.log)
}

// noNativeTokens stands where the host takes no token of a provider's own kit. It answers as where a project has no app
// at the provider.
type noNativeTokens struct{}

func (noNativeTokens) Verify(context.Context, oauth.NativeVerifyParams) (*oauth.NativeVerification, error) {
	return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.ProviderNotOffered,
		"This server takes no sign-in from a provider's own app kit.")
}

// makeKept makes the services that go on as they are and hands them the areas in place of what they read by
// themselves. It comes right after the settings, which they need, and before everything that asks them. It calls no area
// and reads no table.
func makeKept(_ context.Context, deps Deps, h *host, a *areas) error {
	if a.settings.Service == nil {
		return errors.New("the services that go on read a project's settings, which are not made yet")
	}
	if h.own != nil {
		return errors.New("the services that go on are made already")
	}
	if none := notGiven(deps); len(none) > 0 {
		return fmt.Errorf("the services that go on were not given: %s", strings.Join(none, ", "))
	}
	// Whatever is made of deps from here on saves a project's settings through the area that keeps them, and reads the
	// clock of the host.
	projects := &checkedProjects{ControlPlaneProjectStore: deps.ControlPlaneStore, settings: a.settings.Service}
	deps.ControlPlaneStore, deps.Clock = projects, clocked(h.now)

	k := kept{projects: projects, servers: store.NewResourceServers(h.db)}
	var err error
	if k.auth, err = keptAuth(deps, h, deps.Repo); err != nil {
		return err
	}
	k.oauth, k.texts = k.auth.OAuthResolver(), k.auth.ProjectSenders()
	if k.samlKeys, err = keptSAMLKeys(deps, h); err != nil {
		return err
	}
	k.checks = keptChecks(deps, h)
	k.console = keptConsole(deps, h, a)
	k.admin = keptAdmin(deps, h, a, k)
	h.kept = k
	h.own = identityconnect.NewProjectSettings(a.settings.Service, h.cfg, k.auth, k.console)
	return nil
}

// notGiven names the parts of deps that the database gives, and that are missing.
func notGiven(deps Deps) []string {
	var none []string
	for _, part := range []struct {
		name  string
		given bool
	}{
		{"Repo", deps.Repo != nil},
		{"Passkeys", deps.Passkeys != nil},
		{"ControlPlaneStore", deps.ControlPlaneStore != nil},
		{"TenantStore", deps.TenantStore != nil},
		{"ProjectMemberStore", deps.ProjectMemberStore != nil},
		{"ProjectScopes", deps.ProjectScopes != nil},
		{"ActiveProjects", deps.ActiveProjects != nil},
		{"UpgradeSteps", deps.UpgradeSteps != nil},
		{"NativeProducts", deps.NativeProducts != nil},
	} {
		if !part.given {
			none = append(none, part.name)
		}
	}
	return none
}

// keptAuth makes what stays of the older service of accounts: the policies of a project, who may come in, the word of an
// app that a person is there, and a project's own clients of providers and senders of texts. It gets no mailer, no
// limits and nobody to tell of an event, as nothing of it that stays writes to anybody.
func keptAuth(deps Deps, h *host, repo service.Repository) (*service.AuthService, error) {
	returns, err := loadReturnAllowlist(h.cfg, h.log)
	if err != nil {
		return nil, err
	}
	// A registry that the caller of New brought cannot be made again with another client for one host.
	registry, again := deps.OAuthRegistry, service.EnvOAuthProviderBuilder(nil)
	if registry == nil {
		registry = buildOAuthRegistry(h.cfg, h.client, deps.Outside.Providers, clocked(h.now), h.log)
		again = envOAuthProviderBuilder(h.cfg, h.client, deps.Outside.Providers, clocked(h.now))
	}
	auth := service.NewAuthServiceWithOAuth(
		repo, h.cfg, h.signer, h.audit, h.senders.sms, h.log,
		wrapOAuthRegistry(registry),
	).WithClock(clocked(h.now)).
		WithOutboundClient(h.client).
		WithTemplateMessages(h.senders.templates).
		WithProjectSecretVault(h.secrets).
		WithActiveProjects(deps.ActiveProjects).
		WithNativeProductRoutes(deps.NativeProducts).
		WithProjectOAuthSecrets(deps.ProjectSecretsKey, observability.WrapOAuthExchanger).
		WithEnvOAuthProviders(again).
		WithProviderEndpoints(deps.Outside.Providers).
		WithHostReturnAllowlist(returns)
	if err := wireAssurance(deps, auth, h.log); err != nil {
		return nil, err
	}
	return auth, nil
}

// keptConsole makes the console, in which the people who own a project look after it. nil where the host has none.
func keptConsole(deps Deps, h *host, a *areas) *service.ProjectConsoleService {
	if !h.cfg.ConsoleEnabled {
		return nil
	}
	other := otherProject{h, a}
	console := service.NewProjectConsoleService(service.ProjectConsoleDeps{
		DeveloperProjectID: h.cfg.DeveloperProjectID,
		StaffProjectID:     h.cfg.StaffProjectID,
		Members:            deps.ProjectMemberStore,
		Settings:           deps.ControlPlaneStore,
		Tries:              a.settings.Service,
		Starts:             a.settings.Service,
		Leavers:            &a.nonHuman,
		InProject:          other.Do,
		Projects:           deps.ActiveProjects,
		Scopes:             deps.ProjectScopes,
		AuthDomains:        deps.ControlPlaneStore,
		Users:              consolePeople{a},
		Owners:             consolePeople{a},
		MailDelivers:       h.senders.mailDelivers,
		Secrets:            buildProjectSecrets(deps, h.audit),
		ServerConfig:       h.cfg,
		Audit:              h.audit,
		Logger:             h.log,
		Now:                clocked(h.now),
	})
	h.log.Info("project_console_enabled", zap.String("developer_project_id", h.cfg.DeveloperProjectID))
	return console
}

// otherProject lets the console work with the areas. Its requests come for the project of the console's own accounts,
// and what it does is in another one, which is all the areas may see.
type otherProject struct {
	h *host
	a *areas
}

// Do runs do in one transaction, with the project it names and that one's settings in the context.
func (o otherProject) Do(ctx context.Context, projectID string, do func(ctx context.Context) error) error {
	ctx, err := o.a.settings.With(ctx, projectID)
	if err != nil {
		return err
	}
	return o.h.db.InTx(ctx, do)
}

// Emit hands an event to the area that writes events, in the project the event names.
func (o otherProject) Emit(ctx context.Context, e events.Event) error {
	ctx, err := o.a.settings.With(ctx, e.ProjectID)
	if err != nil {
		return fmt.Errorf("reading the project of %s: %w", e.Type, err)
	}
	return o.a.event.Emit(ctx, e)
}

// keptAdmin makes what the host's own staff and its scripts call, and joins the console to it.
func keptAdmin(deps Deps, h *host, a *areas, k kept) *service.ControlPlaneAdminService {
	admin := buildControlPlaneAdminService(deps, h.audit, h.log).
		WithClock(clocked(h.now)).
		WithProjectStarts(a.settings.Service)
	configureStaff(admin, deps, h.log, staffStaysIn(h, a))
	// The apps area answers for the clients of the provider, so neither is given what answers for them today.
	if k.console != nil {
		admin.WithProjectConsole(k.console)
	}
	return admin
}

// keptChecks makes what finds the provider that checks identities for a project: the project's own, or the host's.
func keptChecks(deps Deps, h *host) *service.IdentityVerificationService {
	var own idv.Provider
	if deps.IDVProvider != nil {
		own = observability.WrapIDVProvider(deps.IDVProvider)
	}
	return service.NewIdentityVerificationService(own, h.cfg.DefaultProjectID, h.log).
		WithProjectProviders(h.cfg, deps.ActiveProjects, h.secrets, h.projectChecker)
}

// projectChecker makes the provider that a project named for itself, at the project's own account there.
func (h *host) projectChecker(provider, endpoint, key string) (idv.Provider, error) {
	if provider != service.IDVProviderAzure {
		return nil, fmt.Errorf("%w: idv provider %q", service.ErrUnavailable, provider)
	}
	made, err := idv.NewAzureProvider(idv.AzureConfig{
		Endpoint:   endpoint,
		Key:        key,
		SessionTTL: time.Duration(h.cfg.IDVAzureSessionTTLSec) * time.Second,
		HTTPClient: h.client,
	})
	if err != nil {
		return nil, err
	}
	return observability.WrapIDVProvider(made), nil
}

// keptSAMLKeys keeps the keys that projects sign their SAML answers with, and knows the host's own.
func keptSAMLKeys(deps Deps, h *host) (*service.SAMLSigningKeys, error) {
	pair, err := hostSAMLPair(h.cfg)
	if err != nil {
		return nil, err
	}
	if pair != nil {
		if err := noteSAMLCertificate(pair.CertDER, clocked(h.now)(), h.log); err != nil {
			return nil, err
		}
	}
	return buildSAMLSigningKeys(deps, h.audit).WithHostKey(h.cfg, pair, h.log), nil
}

// hostSAMLPair reads the key and the certificate the host signs with for its own projects and for those that chose its
// key. nil where the host serves no SAML.
func hostSAMLPair(cfg *config.Config) (*samlidp.KeyPair, error) {
	if !cfg.SAMLIDPEnabled {
		return nil, nil //nolint:nilnil // a host without a key is an answer
	}
	key, _ := pem.Decode([]byte(cfg.SAMLSigningKey))
	cert, _ := pem.Decode([]byte(cfg.SAMLSigningCert))
	if key == nil || cert == nil {
		return nil, errors.New("GATEWAY_SAML_SIGNING_KEY and GATEWAY_SAML_SIGNING_CERT must each hold PEM")
	}
	pair := samlidp.KeyPair{KeyDER: key.Bytes, CertDER: cert.Bytes}
	if older, err := x509.ParsePKCS1PrivateKey(key.Bytes); err == nil {
		if pair.KeyDER, err = x509.MarshalPKCS8PrivateKey(older); err != nil {
			return nil, fmt.Errorf("GATEWAY_SAML_SIGNING_KEY: %w", err)
		}
	}
	if err := pair.Check(); err != nil {
		return nil, fmt.Errorf("GATEWAY_SAML_SIGNING_KEY and GATEWAY_SAML_SIGNING_CERT: %w", err)
	}
	return &pair, nil
}

// StaffProjectName is what the project of the host's staff is called until somebody names it.
const StaffProjectName = "Staff"

// adoptDefaults writes the host's defaults into the settings of the host's own projects, the ones that were made before
// the host had defaults, and gives its staff project a name to show. A project that has a value keeps it, so a second
// start changes nothing.
func adoptDefaults(ctx context.Context, deps Deps, h *host, a *areas) error {
	filled := 0
	for _, id := range hostProjects(h.cfg) {
		did, err := a.settings.Fill(ctx, id)
		var refused *identity.Refusal
		switch _, rest := identity.SetAside(err); {
		case errors.As(err, &refused) && refused.Reason != refusal.ProjectUnknown:
			// What it set before fits no more. It keeps that, and nobody else is to wait for it.
			h.log.Warn("host_project_not_filled", zap.String("project_id", id), zap.String("reason", string(refused.Reason)), zap.Error(err))
		case rest != nil:
			return fmt.Errorf("giving the host's own projects its defaults: %w", rest)
		}
		filled += did
	}
	if filled > 0 {
		h.log.Info("host_defaults_adopted", zap.Int("projects", filled))
	}
	// A staff project that is one of the others too is not named here: that name would stand on everybody's mail.
	if staff := h.cfg.StaffProjectID; staff != "" && staff != h.cfg.DefaultProjectID && staff != h.cfg.DeveloperProjectID {
		var refused *identity.Refusal
		named, err := a.settings.Name(ctx, staff, StaffProjectName)
		_, rest := identity.SetAside(err)
		switch {
		case errors.As(err, &refused):
			// Its look has something from before that fits no more. Nobody else is to wait for that.
			h.log.Warn("staff_project_not_named", zap.String("project_id", staff), zap.String("reason", string(refused.Reason)), zap.Error(err))
		case rest != nil:
			return fmt.Errorf("giving the staff project a name: %w", rest)
		case named:
			h.log.Info("staff_project_named", zap.String("project_id", staff))
		}
	}
	// What the list leaves out was said when the kept services were made.
	returns, err := loadReturnAllowlist(h.cfg, zap.NewNop())
	if err != nil {
		return err
	}
	deps.ControlPlaneStore = h.kept.projects
	//nolint:contextcheck // the adoption bounds itself, and stops at no other end of the start
	if err := adoptHostDefaults(deps, h.senders, hostProviders(deps), returns, h.audit, h.log); err != nil {
		return err
	}
	warnHostIDVRequirement(h.cfg, h.log)
	return nil
}

// hostProjects are the projects the host itself runs, each once.
func hostProjects(cfg *config.Config) []string {
	var ids []string
	for _, id := range []string{cfg.DefaultProjectID, cfg.DeveloperProjectID, cfg.StaffProjectID} {
		if id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// hostProviders names the sign-in providers the host has a client at.
func hostProviders(deps Deps) []string {
	if deps.OAuthRegistry != nil {
		return deps.OAuthRegistry.Providers()
	}
	var names []string
	for _, provider := range envOAuthProviders(deps.Config) {
		names = append(names, provider.key)
	}
	return names
}
