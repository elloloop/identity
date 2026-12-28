package service

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
)

// adminPublicIDBytes / adminSecretBytes size the two halves of a minted
// project credential. The public id is the (non-secret) lookup key; the
// secret half is the part shown once and stored only as a hash.
const (
	adminPublicIDBytes = 16
	adminSecretBytes   = 32
)

// Credential kinds an operator may mint. "publishable" is a public lookup
// key with no secret half; "secret" carries a secret shown exactly once;
// "directory_reader" also carries a once-shown secret, and is the only kind
// DirectoryService accepts — it authorizes the read-only directory RPCs,
// LookupUsers and MatchTenantMemberPhones, against its own project and
// nothing else. An account_classifier credential reads only coarse live
// standing for exact account IDs.
const (
	CredentialKindPublishable     = "publishable"
	CredentialKindSecret          = "secret"
	CredentialKindDirectoryReader = "directory_reader"
	// CredentialKindManagedChildReader authorizes only the live guardian-child proof.
	CredentialKindManagedChildReader = "managed_child_reader"
	CredentialKindAccountClassifier  = "account_classifier"
	// CredentialKindTenantOperator authorizes the tenant operations of its own
	// project, presented in X-Tenant-Operator-Key.
	CredentialKindTenantOperator = "tenant_operator"
	// CredentialKindProjectDirectoryReader authorizes the directory reads
	// that name no tenant and so are answered for the whole project.
	CredentialKindProjectDirectoryReader = "project_directory_reader"
	// CredentialKindDeliveryReporter authorizes only the report that a
	// message to one of the project's accounts was not delivered. Whoever
	// carries the project's mail holds it.
	CredentialKindDeliveryReporter = "delivery_reporter"
	// CredentialKindMailHost authorizes only what the product's own mail
	// service says of the project's companies: which of their domains it keeps
	// the mailboxes of, the domains it gives them under the product's own, and
	// the addresses it hands out.
	CredentialKindMailHost = "mail_host"
)

// Credential public-id prefixes, so a key is self-describing at a glance
// (Stripe-style): pk_ for publishable, sk_ for secret, dk_ for directory, ck_
// for managed-child authorization, ok_ for a tenant operator, ak_ for an
// account classifier, pdk_ for the directory of a whole project, rk_ for a
// delivery reporter, mk_ for the product's mail service.
const (
	publishableKeyPrefix            = "pk_"
	secretKeyPrefix                 = "sk_"
	directoryReaderKeyPrefix        = "dk_"
	managedChildReaderKeyPrefix     = "ck_"
	accountClassifierKeyPrefix      = "ak_"
	tenantOperatorKeyPrefix         = "ok_"
	projectDirectoryReaderKeyPrefix = "pdk_"
	deliveryReporterKeyPrefix       = "rk_"
	mailHostKeyPrefix               = "mk_"
)

// rawKeySeparator joins a credential's public id and secret half in the raw
// key handed to the operator; the public id never contains it.
const rawKeySeparator = "."

// authDomainVerifyTXTPrefix prefixes the DNS TXT value a customer publishes to
// prove control of a custom serving hostname. The full value is the prefix +
// hex(sha256(projectID + ":" + lower(hostname))) — deterministic per
// (project, hostname), so the server can both issue the challenge and re-issue
// the identical one on a retry without persisting a per-domain token (matching
// the tenant email-domain pattern in domain.go).
const authDomainVerifyTXTPrefix = "identity-auth-domain-verify="

// AdminProject is the control-plane project row an operator creates. It is a
// driver-agnostic value type so the admin service and its tests depend on a
// contract, not the concrete postgres store type.
type AdminProject struct {
	// Guardian is populated on active-project reads and ignored on creation.
	Guardian       ProjectGuardianConfig
	AgeGate        ProjectAgeGateConfig
	EmailDelivery  ProjectEmailDeliveryConfig
	IDV            ProjectIDVConfig
	ID             string
	StorageScopeID string
	Name           string

	// ConfigJSON is the configuration CreateProject stores the project with,
	// "" for an empty one. Reads leave it empty: GetProjectConfig gives a
	// project's configuration, with its version.
	ConfigJSON string

	// OAuth is the project's parsed config_json OAuth block. It is populated on
	// READS that need it (the native-login project lookup, ActiveProjectByID, so
	// resolveNativeProject can bind the project's per-project native audiences to
	// the request scope) and ignored on WRITES (CreateProject takes the config
	// whole, in ConfigJSON). Zero value = no per-project OAuth configured.
	OAuth ProjectOAuthConfig

	// Access is the project's parsed config_json access policy, populated on the
	// same reads as OAuth so native OAuth login binds it to the request scope and
	// enforces the mode. Ignored on writes. DEFAULT-DENY: a zero value (empty or
	// unset mode) fails closed and denies all authentication.
	Access ProjectAccessConfig

	// Products is the project's parsed config_json per-product guardrail policy,
	// populated on the same reads as OAuth and Access so native OAuth login —
	// which resolves its own scope from the product selector rather than from
	// the request Host — gates on the same policy every other login path sees.
	// Ignored on writes. FAILS OPEN: a zero value imposes no restriction.
	Products ProjectProductsConfig

	// Jurisdictions is the project's parsed config_json per-market
	// age-threshold policy, populated on the same reads as Products for the
	// same reason. Ignored on writes; a zero value leaves the deployment-wide
	// env thresholds in force.
	Jurisdictions ProjectJurisdictionsConfig
	// Accounts is the project's parsed config_json account-domain policy,
	// so native sign-up issues account addresses exactly as the
	// middleware-resolved paths do.
	Accounts ProjectAccountsConfig
	// ReturnURLs is the project's parsed return_urls section, so a request
	// pinned to the default project checks the source and list its stored
	// config chose, as a host-resolved request does.
	ReturnURLs ProjectReturnURLs
	// Login, Sessions, Lifetimes and Cooldowns are the project's parsed
	// policy sections, populated on the same reads so a call that resolves
	// its own scope runs the project's sign-up rules, session lengths,
	// lockout, lifetimes and cooldowns, not the compiled defaults.
	Login     ProjectLoginConfig
	Sessions  ProjectSessionsConfig
	Lifetimes ProjectLifetimesConfig
	Cooldowns ProjectCooldownsConfig
}

// AdminProjectCredential is the credential row an operator mints. Only the
// hash of the secret is persisted; the raw secret never round-trips through
// the store.
type AdminProjectCredential struct {
	ID         string
	ProjectID  string
	Kind       string
	PublicID   string
	SecretHash string
	// Revoked is populated on reads (DirectoryCredentialStore) and ignored on
	// writes: a credential is always minted active.
	Revoked bool
}

// AdminProjectAuthDomain is a project's serving hostname as the admin service
// reads it back. VerifiedAtMs is 0 until ownership is proven; a domain with 0
// does NOT resolve requests.
type AdminProjectAuthDomain struct {
	Hostname     string
	IsPrimary    bool
	VerifiedAtMs int64
}

// ControlPlaneProjectStore is the narrow write side of the control-plane
// project registry the admin service needs. *pgrepo.ProjectStore satisfies
// it; injecting only this method set keeps the service decoupled from the
// full store surface and trivially fakeable.
//
// EnsureAuthDomain is idempotent and seeds the domain VERIFIED at
// verifiedAtMs (operator-asserted — the operator vouches for the hostname,
// so it needs no DNS challenge). The customer-facing custom-domain methods
// (CreateAuthDomain / GetAuthDomain / ListAuthDomains / SetAuthDomainVerified)
// instead register a domain UNVERIFIED and flip it only after a DNS-TXT
// ownership proof.
type ControlPlaneProjectStore interface {
	ProjectAuthDomainReader
	CreateProject(ctx context.Context, p *AdminProject) (string, error)
	CreateProjectCredential(ctx context.Context, c *AdminProjectCredential) (string, error)
	// RevokeProjectCredential marks the project's credential credentialID
	// revoked at atMs. Idempotent on an already-revoked credential; a
	// credential id the project does not own surfaces ErrNotFound.
	RevokeProjectCredential(ctx context.Context, projectID, credentialID string, atMs int64) error
	EnsureAuthDomain(ctx context.Context, projectID, hostname string, isPrimary bool, verifiedAtMs int64) error

	// CreateAuthDomain registers an UNVERIFIED serving hostname (verifiedAtMs
	// is 0). A hostname already bound to any project surfaces ErrAlreadyExists.
	CreateAuthDomain(ctx context.Context, projectID, hostname string, isPrimary bool) error
	// GetAuthDomain returns a project's own auth-domain, or (nil, nil) when the
	// project has no such hostname.
	GetAuthDomain(ctx context.Context, projectID, hostname string) (*AdminProjectAuthDomain, error)
	// ListAuthDomains returns every auth-domain of a project, primary-first.
	ListAuthDomains(ctx context.Context, projectID string) ([]*AdminProjectAuthDomain, error)
	// SetAuthDomainVerified stamps verifiedAtMs (> 0) on a project's own
	// auth-domain, making it resolve. A hostname the project does not own
	// surfaces ErrNotFound.
	SetAuthDomainVerified(ctx context.Context, projectID, hostname string, verifiedAtMs int64) error
	// SetPrimaryAuthDomain promotes a project's VERIFIED auth-domain to its
	// primary serving host, atomically demoting the current primary in one
	// transaction so the per-project primary uniqueness is never violated. An
	// unverified target surfaces ErrAuthDomainNotVerified; a hostname the
	// project does not own surfaces ErrNotFound.
	SetPrimaryAuthDomain(ctx context.Context, projectID, hostname string) (*AdminProjectAuthDomain, error)

	// UpdateProjectConfig REPLACES a project's config_json blob only when its
	// current config_version equals expectedVersion — an optimistic-concurrency
	// compare-and-swap that makes the read-modify-write config path safe against
	// concurrent admin writes. On success it returns the stored (normalised —
	// an empty blob becomes "{}") value and the NEW version. A concurrent write
	// that advanced the version surfaces ErrProjectConfigConflict; a project
	// that does not exist surfaces ErrNotFound.
	UpdateProjectConfig(ctx context.Context, projectID string, expectedVersion int64, configJSON string) (stored string, version int64, err error)
	// GetProjectConfig returns a project's stored config_json ("{}" when unset)
	// together with its current config_version — the CAS token a caller
	// round-trips back into UpdateProjectConfig. A project that does not exist
	// surfaces ErrNotFound.
	GetProjectConfig(ctx context.Context, projectID string) (configJSON string, version int64, err error)

	// ListProjects returns up to limit projects of every status in id order,
	// starting strictly after afterID ("" starts at the first). limit must be
	// positive.
	ListProjects(ctx context.Context, afterID string, limit int) ([]*ProjectSummary, error)

	// DirectoryCredentialStore reads a credential by its public id, uncached,
	// which is how a tenant_operator credential is checked on every call.
	DirectoryCredentialStore
}

// ControlPlaneAdminService implements the redesign's control-plane admin
// RPCs: PLATFORM-operator operations that provision projects, project
// credentials, project auth-domains, tenants and the first tenant admin —
// the out-of-band bootstrap a deployer runs before any human can self-serve.
//
// Its calls are the operator's: the gate lets nobody else in, and says who it
// is (authorize). A project's own admin makes the ones about its domains.

type ControlPlaneAdminService struct {
	// secretsKey is the AES-256 key (GATEWAY_PROJECT_SECRETS_KEY, decoded) used
	// to ENCRYPT plaintext per-project OAuth provider secrets at author time,
	// the same key the resolver decrypts with. Empty when unconfigured: a write
	// that carries a secret is then rejected with a clear error.
	secretsKey []byte
	projects   ControlPlaneProjectStore

	// console appoints and removes the console accounts that manage a
	// project (WithProjectConsole). nil unless the console is served, which
	// makes the project-member admin RPCs return ErrUnimplemented.
	console *ProjectConsoleService
	// secrets writes and reports a project's integration secrets
	// (WithProjectSecrets); nil leaves those RPCs ErrUnimplemented.
	secrets *ProjectSecrets
	// nativeProducts holds which project claimed each native product
	// selector (WithNativeProducts); nil leaves those RPCs ErrUnimplemented.
	nativeProducts NativeProductStore
	// staff is what a change to the staff project is checked against
	// (WithStaff); zero on a server without one.
	staff StaffAccess
	// resolver is the DNS TXT-lookup boundary VerifyProjectAuthDomain uses to
	// confirm a custom domain's ownership challenge. Injected so tests drive
	// the present/absent paths without real DNS.
	resolver DNSResolver
	// starts gives the settings a new project is created with
	// (WithProjectStarts); nil creates it with none.
	starts ProjectStarts
	// audit records what the operator changes.
	// NewControlPlaneAdminService installs a no-op logger where there is none,
	// so call sites never nil-check.
	audit *audit.Logger
	// serverConfig is the configuration the server runs with, which
	// AdminGetServerSettings describes. nil until WithServerConfig sets it,
	// which makes that RPC return ErrUnimplemented.
	serverConfig *config.Config
	logger       *zap.Logger
	nowFunc      func() int64
}

// NewControlPlaneAdminService wires the admin service. A nil logger defaults to
// a no-op, a nil resolver to net.DefaultResolver, matching DomainService, and a
// nil auditLog to a no-op audit.Logger. Its records are dated by the wall clock
// until WithClock says otherwise.
func NewControlPlaneAdminService(
	secretsKey []byte,
	projects ControlPlaneProjectStore,
	resolver DNSResolver,
	auditLog *audit.Logger,
	logger *zap.Logger,
) *ControlPlaneAdminService {
	if logger == nil {
		logger = zap.NewNop()
	}
	if auditLog == nil {
		auditLog = audit.NewLogger(nil, "", zap.NewNop())
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &ControlPlaneAdminService{
		secretsKey: secretsKey,
		projects:   projects,
		resolver:   resolver,
		audit:      auditLog,
		logger:     logger,
		nowFunc:    func() int64 { return time.Now().UnixMilli() },
	}
}

// WithClock sets the clock its records are dated by.
func (s *ControlPlaneAdminService) WithClock(now func() time.Time) *ControlPlaneAdminService {
	s.nowFunc = func() int64 { return now().UnixMilli() }
	return s
}

// WithProjectStarts has a new project created with the settings starts gives
// it, and returns the service for chaining.
func (s *ControlPlaneAdminService) WithProjectStarts(starts ProjectStarts) *ControlPlaneAdminService {
	s.starts = starts
	return s
}

// AdminCreateProject provisions a new control-plane project mapped onto the
// given physical storage scope, and returns its id. storage_scope_id is
// required and globally unique (a duplicate surfaces ErrAlreadyExists).
func (s *ControlPlaneAdminService) AdminCreateProject(ctx context.Context, name, storageScopeID string) (string, error) {
	op, err := s.authorize(ctx)
	if err != nil {
		return "", err
	}
	ctx = op.bind(ctx)
	storageScopeID = strings.TrimSpace(storageScopeID)
	if storageScopeID == "" {
		return "", fmt.Errorf("%w: missing storage_scope_id", ErrInvalidArgument)
	}
	id, configJSON, err := newProjectConfig(s.starts)
	if err != nil {
		return "", err
	}
	return s.projects.CreateProject(ctx, &AdminProject{
		ID:             id,
		ConfigJSON:     configJSON,
		StorageScopeID: storageScopeID,
		Name:           strings.TrimSpace(name),
	})
}

// MintedCredential is the result of AdminCreateProjectCredential: the stored
// row's id and public lookup id, plus the RAW key shown exactly once. RawKey
// is empty for a publishable kind (which has no secret half).
type MintedCredential struct {
	ID       string
	PublicID string
	RawKey   string
}

// AdminCreateProjectCredential mints a credential for a project. For a
// publishable kind it generates a public id only (no secret). For every other
// kind it generates a public id AND a secret half: the
// secret's hash is stored, and the full "publicID.secret" raw key is returned
// ONCE — the only time it is ever shown, exactly like an API key. The public
// id is always the lookup key the project resolver matches on.
func (s *ControlPlaneAdminService) AdminCreateProjectCredential(ctx context.Context, projectID, kind string) (*MintedCredential, error) {
	op, err := s.authorize(ctx)
	if err != nil {
		return nil, err
	}
	ctx = op.bind(ctx)
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	kind, prefix, err := normalizeCredentialKind(kind)
	if err != nil {
		return nil, err
	}

	publicID := prefix + randomToken(adminPublicIDBytes)
	cred := &AdminProjectCredential{
		ProjectID: projectID,
		Kind:      kind,
		PublicID:  publicID,
	}
	out := &MintedCredential{PublicID: publicID}
	if kind != CredentialKindPublishable {
		rawSecret := randomToken(adminSecretBytes)
		cred.SecretHash = sha256Hex(rawSecret)
		// The raw key is the public id and the secret joined; the caller
		// presents it whole, and the resolver looks up by the public-id half.
		out.RawKey = publicID + rawKeySeparator + rawSecret
	}

	id, err := s.projects.CreateProjectCredential(ctx, cred)
	if err != nil {
		return nil, err
	}
	out.ID = id
	s.audit.Log(WithProjectScope(ctx, &ProjectScope{ProjectID: projectID}), audit.EventProjectCredentialCreated, audit.WithSuccess(true), audit.WithDetails(map[string]any{
		"project_id":    projectID,
		"credential_id": id,
		"kind":          kind,
	}))
	return out, nil
}

// AdminRevokeProjectCredential revokes one of a project's credentials, of any
// kind. A revoked directory_reader or tenant_operator key is refused on
// its next call, which reads the credential uncached. A revoked publishable, secret or mTLS key stops resolving a
// project once each replica's project-resolution cache expires it, within
// GATEWAY_PROJECT_RESOLUTION_CACHE_TTL_SECONDS. Revoking an already-revoked
// credential is a no-op; a credential id the project does not own is
// ErrNotFound, so a typo is not mistaken for a successful revocation.
func (s *ControlPlaneAdminService) AdminRevokeProjectCredential(ctx context.Context, projectID, credentialID string) error {
	op, err := s.authorize(ctx)
	if err != nil {
		return err
	}
	ctx = op.bind(ctx)
	projectID = strings.TrimSpace(projectID)
	credentialID = strings.TrimSpace(credentialID)
	if projectID == "" || credentialID == "" {
		return fmt.Errorf("%w: project_id and credential_id are required", ErrInvalidArgument)
	}
	if err := s.projects.RevokeProjectCredential(ctx, projectID, credentialID, s.nowFunc()); err != nil {
		return err
	}
	s.audit.Log(WithProjectScope(ctx, &ProjectScope{ProjectID: projectID}), audit.EventProjectCredentialRevoked, audit.WithSuccess(true), audit.WithDetails(map[string]any{
		"project_id":    projectID,
		"credential_id": credentialID,
	}))
	return nil
}

// AdminAddProjectAuthDomain registers a serving hostname on a project,
// idempotently and seeded VERIFIED (the operator vouches for it). It lets an
// operator add branded/serving hostnames at runtime, complementing the
// GATEWAY_DEFAULT_PROJECT_AUTH_DOMAINS config-seed. A hostname already bound
// to a DIFFERENT project surfaces the store's conflict error.
func (s *ControlPlaneAdminService) AdminAddProjectAuthDomain(ctx context.Context, projectID, hostname string, isPrimary bool) error {
	op, err := s.authorize(ctx)
	if err != nil {
		return err
	}
	ctx = op.bind(ctx)
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if hostname == "" {
		return fmt.Errorf("%w: missing hostname", ErrInvalidArgument)
	}
	return s.projects.EnsureAuthDomain(ctx, projectID, hostname, isPrimary, s.nowFunc())
}

// RegisteredAuthDomain is the result of AddProjectAuthDomain: the registered
// (still-UNVERIFIED) domain plus the deterministic DNS TXT challenge the
// caller must publish before VerifyProjectAuthDomain succeeds.
type RegisteredAuthDomain struct {
	Domain   *AdminProjectAuthDomain
	TXTName  string
	TXTValue string
}

// AddProjectAuthDomain registers a CUSTOMER-owned serving hostname on a
// project, UNVERIFIED, and returns the DNS TXT challenge to publish. Unlike
// AdminAddProjectAuthDomain (operator-vouched, seeded verified), the domain
// does NOT resolve requests until VerifyProjectAuthDomain proves ownership.
// Re-adding an already-registered hostname returns its existing record and
// the same deterministic challenge, so a caller can re-fetch the TXT value
// without a conflict. A hostname owned by a DIFFERENT project surfaces the
// store's ErrAlreadyExists.
//
// isPrimary=true is rejected with ErrInvalidArgument: a custom domain is always
// added NON-primary here, because an unverified host must not resolve, let
// alone drive branded links. To make a custom domain primary, add it
// non-primary, verify it, then call SetPrimaryAuthDomain — which promotes only
// a verified domain and atomically demotes the current primary.
func (s *ControlPlaneAdminService) AddProjectAuthDomain(ctx context.Context, projectID, hostname string, isPrimary bool) (*RegisteredAuthDomain, error) {
	op, err := s.authorizeAuthDomains(ctx)
	if err != nil {
		return nil, err
	}
	ctx = op.bind(ctx)
	if isPrimary {
		return nil, fmt.Errorf("%w: a custom auth-domain is added non-primary; verify it, then call SetPrimaryAuthDomain to promote it", ErrInvalidArgument)
	}
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	hostname, err = normalizeAuthHostname(hostname)
	if err != nil {
		return nil, err
	}

	existing, err := s.projects.GetAuthDomain(ctx, projectID, hostname)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		if err := s.projects.CreateAuthDomain(ctx, projectID, hostname, isPrimary); err != nil {
			return nil, err
		}
		existing, err = s.projects.GetAuthDomain(ctx, projectID, hostname)
		if err != nil {
			return nil, err
		}
		if existing == nil {
			return nil, fmt.Errorf("%w: auth domain not found after create", ErrNotFound)
		}
	}

	name, value := authDomainTXTChallenge(projectID, hostname)
	return &RegisteredAuthDomain{Domain: existing, TXTName: name, TXTValue: value}, nil
}

// VerifyProjectAuthDomain checks the DNS TXT ownership challenge for a
// project's custom auth-domain and, on success, stamps verified_at_ms so the
// hostname resolves. A missing/mismatched TXT record leaves the domain
// unverified and surfaces ErrPermissionDenied (a verification failure the
// caller can retry); a hostname the project does not own is ErrNotFound. An
// already-verified domain is idempotent — re-verifying re-checks DNS and
// returns the current record.
func (s *ControlPlaneAdminService) VerifyProjectAuthDomain(ctx context.Context, projectID, hostname string) (*AdminProjectAuthDomain, error) {
	op, err := s.authorizeAuthDomains(ctx)
	if err != nil {
		return nil, err
	}
	ctx = op.bind(ctx)
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	hostname, err = normalizeAuthHostname(hostname)
	if err != nil {
		return nil, err
	}

	d, err := s.projects.GetAuthDomain(ctx, projectID, hostname)
	if err != nil {
		return nil, err
	}
	if d == nil {
		return nil, fmt.Errorf("%w: auth domain", ErrNotFound)
	}

	if err := s.checkAuthDomainTXT(ctx, projectID, hostname); err != nil {
		return nil, err
	}

	// Stamp only when not already verified, so a re-verify does not move the
	// timestamp; either way return the current record.
	if d.VerifiedAtMs <= 0 {
		if err := s.projects.SetAuthDomainVerified(ctx, projectID, hostname, s.nowFunc()); err != nil {
			return nil, err
		}
		d, err = s.projects.GetAuthDomain(ctx, projectID, hostname)
		if err != nil {
			return nil, err
		}
		if d == nil {
			return nil, fmt.Errorf("%w: auth domain", ErrNotFound)
		}
	}
	return d, nil
}

// SetPrimaryAuthDomain promotes a VERIFIED custom auth-domain to the project's
// primary serving host. The store demotes the current primary and promotes the
// target in a SINGLE transaction, so the per-project primary uniqueness is
// never violated, even under concurrent promotions. Only a verified domain may
// be promoted (an unverified target is ErrAuthDomainNotVerified); a hostname
// the project does not own is ErrNotFound. The returned record reflects the
// newly-promoted (now primary) host, which the resolver's authHostnames /
// PrimaryAuthDomain then surfaces.
func (s *ControlPlaneAdminService) SetPrimaryAuthDomain(ctx context.Context, projectID, hostname string) (*AdminProjectAuthDomain, error) {
	op, err := s.authorizeAuthDomains(ctx)
	if err != nil {
		return nil, err
	}
	ctx = op.bind(ctx)
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	hostname, err = normalizeAuthHostname(hostname)
	if err != nil {
		return nil, err
	}
	return s.projects.SetPrimaryAuthDomain(ctx, projectID, hostname)
}

// ListProjectAuthDomains returns every auth-domain of a project, primary-first
// (the store's ordering), so a caller sees both verified and pending domains.
func (s *ControlPlaneAdminService) ListProjectAuthDomains(ctx context.Context, projectID string) ([]*AdminProjectAuthDomain, error) {
	op, err := s.authorizeAuthDomains(ctx)
	if err != nil {
		return nil, err
	}
	ctx = op.bind(ctx)
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	return s.projects.ListAuthDomains(ctx, projectID)
}

// checkAuthDomainTXT resolves the hostname's TXT records and confirms the
// deterministic challenge is present. An absent/mismatched challenge (or a
// lookup failure — NXDOMAIN, SERVFAIL, timeout) is ErrPermissionDenied: a
// verification failure the caller can retry, not an internal fault.
func (s *ControlPlaneAdminService) checkAuthDomainTXT(ctx context.Context, projectID, hostname string) error {
	_, want := authDomainTXTChallenge(projectID, hostname)
	records, err := s.resolver.LookupTXT(ctx, hostname)
	if err != nil {
		s.logger.Info("auth_domain_verify_lookup_failed", zap.String("hostname", hostname), zap.Error(err))
		return fmt.Errorf("%w: DNS TXT challenge not found for %s", ErrPermissionDenied, hostname)
	}
	for _, rec := range records {
		if strings.TrimSpace(rec) == want {
			return nil
		}
	}
	return fmt.Errorf("%w: DNS TXT challenge not found for %s", ErrPermissionDenied, hostname)
}

// authDomainTXTChallenge returns the TXT record name and value a custom serving
// hostname must publish to prove ownership, under the auth-domain prefix.
func authDomainTXTChallenge(projectID, hostname string) (name, value string) {
	return txtOwnershipChallenge(authDomainVerifyTXTPrefix, projectID, hostname)
}

// AuthDomainRecord is the DNS record that proves hostname is projectID's, in
// one line as a zone file has it: its name, its type and its value.
func AuthDomainRecord(projectID, hostname string) string {
	name, value := authDomainTXTChallenge(projectID, hostname)
	return name + " TXT " + strconv.Quote(value)
}

// normalizeAuthHostname validates a custom serving hostname.
func normalizeAuthHostname(hostname string) (string, error) {
	return normalizeHostname("hostname", hostname)
}

// normalizeCredentialKind defaults a blank kind to publishable and returns
// the canonical kind plus its public-id prefix, rejecting an unknown one.
func normalizeCredentialKind(kind string) (canonical, prefix string, err error) {
	switch k := strings.TrimSpace(strings.ToLower(kind)); k {
	case "", CredentialKindPublishable:
		return CredentialKindPublishable, publishableKeyPrefix, nil
	case CredentialKindSecret:
		return CredentialKindSecret, secretKeyPrefix, nil
	case CredentialKindAccountClassifier:
		return CredentialKindAccountClassifier, accountClassifierKeyPrefix, nil
	case CredentialKindManagedChildReader:
		return CredentialKindManagedChildReader, managedChildReaderKeyPrefix, nil
	case CredentialKindDirectoryReader:
		return CredentialKindDirectoryReader, directoryReaderKeyPrefix, nil
	case CredentialKindTenantOperator:
		return CredentialKindTenantOperator, tenantOperatorKeyPrefix, nil
	case CredentialKindProjectDirectoryReader:
		return CredentialKindProjectDirectoryReader, projectDirectoryReaderKeyPrefix, nil
	case CredentialKindDeliveryReporter:
		return CredentialKindDeliveryReporter, deliveryReporterKeyPrefix, nil
	case CredentialKindMailHost:
		return CredentialKindMailHost, mailHostKeyPrefix, nil
	default:
		return "", "", fmt.Errorf("%w: credential kind %q (want %q, %q, %q, %q, %q, %q, %q, %q or %q)",
			ErrInvalidArgument, kind, CredentialKindPublishable, CredentialKindSecret, CredentialKindDirectoryReader,
			CredentialKindTenantOperator, CredentialKindManagedChildReader, CredentialKindAccountClassifier,
			CredentialKindProjectDirectoryReader, CredentialKindDeliveryReporter, CredentialKindMailHost)
	}
}
