package service

import (
	"context"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/origin"
)

// ProjectScope is the per-request project binding carried in the request
// context by the project-resolution middleware. A Project is the redesign's
// top-level isolation entity (Firebase-project equivalent): it is resolved
// from a request's credential key or its Host header (via an auth-domain),
// ahead of any tenant resolution.
//
// In a zero-config single-project deployment every request resolves to the
// default project, so the scope is always present once the middleware is
// installed; nothing downstream is forced to special-case its absence.
type ProjectScope struct {
	Guardian      ProjectGuardianConfig
	AgeGate       ProjectAgeGateConfig
	EmailDelivery ProjectEmailDeliveryConfig
	IDV           ProjectIDVConfig

	// ProjectID is the resolved control-plane project id.
	ProjectID string

	// Suspended says the project is suspended. Only a scope resolved by the
	// project's id can say so, as no request reaches a suspended project by a
	// credential or a hostname.
	Suspended bool

	// StorageScopeID is the physical storage scope the project maps onto.
	// It is distinct from ProjectID (a project is a logical entity that
	// points at a storage scope) and must not be conflated with it.
	StorageScopeID string

	// PrimaryAuthDomain is the project's primary serving hostname, when one
	// is configured. The service builds branded links (email verification,
	// password reset, magic-link, …) from it so a user sees a URL on the
	// product's own domain. Empty when the project has no auth-domain, in
	// which case the service falls back to its configured base URL.
	PrimaryAuthDomain string

	// CORSAllowedOrigins is the project's own browser CORS allow-list,
	// parsed and validated from its config_json. The zero value when the
	// project configures none or its stored list is invalid (it fails
	// closed).
	CORSAllowedOrigins origin.Allowlist

	// CORSSource is the project's cors.source. Only host_default has the
	// server's GATEWAY_ALLOWED_ORIGINS also admit an Origin on the project's
	// requests (CORSUsesHostDefault); otherwise a project's browser origins
	// are its own list alone.
	CORSSource string

	// AuthDomains are the hostnames of the project's verified auth domains,
	// lower-case. A project's own passkey relying party must sit under one.
	AuthDomains []string

	// PasskeyRPIDShared is whether another project has a verified auth domain
	// at or under the project's own passkey rp_id, which would make passkeys
	// registered for one work for the other. It is read when the project is
	// resolved, only for a project that names an rp_id, so a domain verified
	// after the rp_id was set still stops the passkeys.
	PasskeyRPIDShared bool
	// ReturnURLs is the project's return_urls section, parsed from its
	// config_json. AuthService.ReturnAllowlist turns it into the allowlist
	// the request's browser flows check. Zero for a project that configures
	// none, which allows no return URL unless it is the default project.
	ReturnURLs ProjectReturnURLs

	// Passkey is the project's WebAuthn relying-party identity, parsed from
	// its config_json: its own, or the server's where its source is
	// host_default.
	Passkey ProjectPasskeyConfig

	// LoginDefaults says who may sign up to the project, its password rule
	// and when an account is locked, parsed from config_json.
	LoginDefaults ProjectLoginConfig

	// OAuth is the project's own hosted-flow OAuth providers, parsed from
	// config_json. Each provider present here is built (and its secret
	// decrypted) on demand for this project only. A provider absent here is
	// unavailable to the project, except that the default project additionally
	// falls back to the env-configured GATEWAY_OAUTH_* providers. Empty for a
	// zero-config project, which then behaves exactly as before.
	OAuth ProjectOAuthConfig

	// Access is the project's authentication access policy (mode + optional
	// allowlist), parsed from config_json — or, for the env default project,
	// assembled from GATEWAY_DEFAULT_PROJECT_ACCESS_MODE and stamped on by the
	// project-resolution middleware. It is DEFAULT-DENY: an empty/unset access
	// block (no mode) FAILS CLOSED and denies all authentication. A project is
	// unrestricted only when it explicitly sets mode:open.
	Access ProjectAccessConfig

	// Products is the project's per-product guardrail policy, parsed from
	// config_json and keyed by the product slug a request carries in its
	// X-Product header. It FAILS OPEN (the inverse of Access): an absent
	// products block, an absent slug, or an absent minimum_age_band all mean
	// "no restriction", so a project that configures none behaves exactly as
	// before. The env default project has no config_json and therefore no
	// product policy — gating a product requires a control-plane project.
	Products ProjectProductsConfig
	// Assurance is the project's client-attestation identity (which app
	// builds' hardware attestations it accepts), parsed from config_json.
	// Zero for a project that configures none, in which case only the
	// default project can attest (via the env-configured app identity).
	Assurance ProjectAssuranceConfig

	// Anonymous is the project's anonymous-sign-in policy, parsed from
	// config_json — or, for the env default project, assembled from
	// GATEWAY_ANONYMOUS_* and stamped on by the project-resolution
	// middleware. Zero (disabled) for a project that configures none.
	Anonymous ProjectAnonymousConfig

	// Jurisdictions is the project's per-market age-threshold policy, parsed
	// from config_json. A project that configures no thresholds is classified
	// by the compiled-in pair, or by the server's GATEWAY_AGEGATE_* pair when
	// its source is host_default.
	Jurisdictions ProjectJurisdictionsConfig

	// Accounts is the project's account-domain policy, parsed from
	// config_json — or, for the env default project, assembled from
	// GATEWAY_DEFAULT_EMAIL_DOMAIN. Zero for a project that configures none,
	// in which case no account addresses are issued.
	Accounts ProjectAccountsConfig

	// Tenants is the project's self-service tenant policy, parsed from
	// config_json — or, for the env default project, assembled from
	// GATEWAY_SELF_SERVICE_TENANTS_ENABLED. Zero (disabled) for a project
	// that configures none.
	Tenants ProjectTenantsConfig

	// RateLimits, Invitations, ManagedHelp and Retention are the project's
	// own choices within the host's ceilings, parsed from config_json. Zero
	// for a project that chooses none and for the env default project: the
	// host's values apply (HostBounds).
	RateLimits  ProjectRateLimitsConfig
	Invitations ProjectInvitationsConfig
	ManagedHelp ProjectManagedHelpConfig
	Retention   ProjectRetentionConfig

	// Phone is the project's phone-verification policy, parsed from
	// config_json. Zero for a project that configures none and for the env
	// default project: the deployment's behaviour, unchanged.
	Phone ProjectPhoneConfig

	// NonHumanIdentities is the project's policy for its non-human
	// identities, parsed from config_json. Zero for a project that configures
	// none and for the env default project: every default.
	NonHumanIdentities ProjectNonHumanIdentitiesConfig

	// Sessions, Lifetimes and Cooldowns are the project's policy sections,
	// parsed from config_json; LoginDefaults carries its login policy values
	// too. A scope with none of them has the compiled defaults, except the
	// default project's, which has the server's own values for what they
	// leave unset (resolveAuthPolicy).
	Sessions  ProjectSessionsConfig
	Lifetimes ProjectLifetimesConfig
	Cooldowns ProjectCooldownsConfig

	// OIDCProvider is the project's oidc_provider section, parsed from
	// config_json; for the env default project, on with
	// GATEWAY_OIDC_PROVIDER_ENABLED and otherwise every default.
	OIDCProvider ProjectOIDCProviderConfig

	// SAMLIDP is the project's saml_idp section, parsed from config_json. Zero
	// (off) for a project that configures none. The default project's is not
	// read: the server's own switch is its opt-in (SAMLIDPIdentities).
	SAMLIDP ProjectSAMLIDPConfig

	// ResolvedByCredential is true when a project credential key the caller
	// presented (the X-Project-Key header or a project_key parameter) chose
	// the project, rather than the request's host or the default pin. A
	// browser page served on one project's host can be made to send another
	// project's key, so what must stay on a project's own host refuses it.
	ResolvedByCredential bool

	// Pinned is true for the scope of a request that named no project, by its
	// host or by a key, and so is of the server's own. Such a scope says what
	// the environment does: who may enter, and where the project is. What the
	// project's stored settings say is not in it yet, and has to be read
	// before anything is decided by it.
	Pinned bool
}

// CORSUsesHostDefault reports whether the server's GATEWAY_ALLOWED_ORIGINS
// also admits an Origin on the project's requests.
func (s *ProjectScope) CORSUsesHostDefault() bool {
	return usesHostDefault(s.CORSSource)
}

// TakeHostDefaults gives the scope the host's defaults for CORS origins,
// passkeys, age and guardian rules, where the scope is a project of the host's
// own (hostsOwnProject): the default project, the developer project or the
// staff project, which the server's values were always meant for. It is the
// scope's use of sourceForProject, the one place that decides it, so a stored
// source an admin of the project set (none, project or host_default) stays,
// and only an empty one becomes host_default, for a setting the project uses.
// A project that is not the host's own is left as its config says, since it
// takes a host default only where its own config does (ADR-0027); so a relying
// party the project names itself, and thresholds or a step-up rule it sets,
// are kept in place of the host's. cfg is the server's configuration; nil
// names no host project.
//
// It applies however a request reached the project: by the pin, by its key or
// domain, or by the policy read that replaces a scope's policy with the stored
// one.
func (s *ProjectScope) TakeHostDefaults(cfg *config.Config) {
	s.CORSSource = sourceForProject(cfg, s.ProjectID, s.CORSSource, true)
	s.Passkey.Source = sourceForProject(cfg, s.ProjectID, s.Passkey.Source, !s.Passkey.hasOwnRelyingParty())
	s.AgeGate.Source = sourceForProject(cfg, s.ProjectID, s.AgeGate.Source, true)
	s.Guardian.Source = sourceForProject(cfg, s.ProjectID, s.Guardian.Source, !s.Guardian.RequireStepUp)
	s.Jurisdictions.Source = sourceForProject(cfg, s.ProjectID, s.Jurisdictions.Source, !s.Jurisdictions.configured())
}

// RateLimitPerIP is the per-address limit the project chose for surface, 0
// when it chose none or the request carries no project. It is only the
// project's choice: the host's limit it is held under is the limiter's own.
func (s *ProjectScope) RateLimitPerIP(surface RateLimitSurface) int {
	if s == nil {
		return 0
	}
	return s.RateLimits.perIP(surface)
}

// Origin is the https origin the project's own pages are at, and whether the
// project owns it: its primary auth domain, else the server's issuer for the
// server's own project alone. It is empty for a project with neither. The host
// a request came to is never asked, as whoever calls writes it.
func (s *ProjectScope) Origin(cfg *config.Config) (address string, own bool) {
	if s.PrimaryAuthDomain != "" {
		return authDomainOrigin(s.PrimaryAuthDomain), true
	}
	if cfg.IsDefaultProject(s.ProjectID) {
		return cfg.JWTIssuer, false
	}
	return "", false
}

// checkOwnRelyingParty holds the relying party the project names itself to
// what makes it safe to serve: the rules of its block, and that no other
// project has verified a domain at or under it.
func (s *ProjectScope) checkOwnRelyingParty(cfg *config.Config) error {
	if err := s.Passkey.checkOwnRelyingParty(s.AuthDomains, cfg.PasskeyHostRPIDs()); err != nil {
		return err
	}
	if s.PasskeyRPIDShared {
		return errPasskeyRPIDSharedWithProject
	}
	return nil
}

// PasskeyFault says why the project's own relying party serves no passkey, and
// is empty where it does and where the project's passkeys are not its own: with
// source none it has none, and with host_default they are the server's.
func (s *ProjectScope) PasskeyFault(cfg *config.Config) string {
	if s.Passkey.usesHostRelyingParty() || s.Passkey.hasNoPasskeys() {
		return ""
	}
	if err := s.checkOwnRelyingParty(cfg); err != nil {
		return err.Error()
	}
	return ""
}

// RefusesSignIn is why the project does not let the holder of n sign in, with
// the errors of the access rule, or nil where it does. A name that comes with
// an address is judged by the lists, and an address of which only a digest is
// kept by its domain, so a blocked domain stays blocked. Any other name is
// judged by the mode alone, as no list can name it.
func (s *ProjectScope) RefusesSignIn(cfg *config.Config, n identity.Name) error {
	admitted := usernameAccountsAdmitted(s.Access)
	if email := listedAs(n); email != "" {
		admitted = accessPermits(cfg, s.Access, email, false)
	}
	if !admitted {
		return ErrAccessNotAllowed
	}
	return nil
}

// RefusesSignUp is why the project makes no account for n, or nil where it
// does. invited says that somebody of the project asked for the person, which
// stands in for the sign-up that invite mode and the setting "admin" forbid. It
// lifts neither a list, a blocked domain nor a kind of account that is off.
//
// Whatever is not a username is an account of accounts.email_signup.
func (s *ProjectScope) RefusesSignUp(cfg *config.Config, n identity.Name, invited bool) error {
	if n.Kind == identity.KindUsername {
		if !invited {
			return usernameSelfSignupRefusal(s)
		}
		if s.Accounts.usernameSignup() == SignupOff {
			return ErrAccountKindOff
		}
		return s.RefusesSignIn(cfg, n)
	}
	if err := s.RefusesSignIn(cfg, n); err != nil {
		return err
	}
	mode := s.Accounts.emailSignup()
	if invited && mode == SignupAdmin {
		return nil
	}
	if !invited && s.Access.mode() == AccessModeInvite {
		return ErrSignupByInvitationOnly
	}
	return selfSignupRefusal(mode)
}

// listedAs is the form the project's lists compare n in: the address it comes
// with, or a domain with nobody before it. It is empty for a name with neither.
func listedAs(n identity.Name) canonicalEmail {
	switch {
	case n.Address != "":
		return canonicalize(n.Address)
	case n.Domain != "":
		return canonicalize("@" + n.Domain)
	default:
		return ""
	}
}

// AdmitsTenantInvitations reports whether an open invitation to a tenant lets
// an address make its own account in a project that takes people by invitation.
func (s *ProjectScope) AdmitsTenantInvitations() bool {
	return s.Access.mode() == AccessModeInvite && s.Access.AdmitTenantInvitations && s.Accounts.emailSignup() == SignupSelf
}

// AdmitsDomainJoin reports whether an address on a domain whose tenant lets its
// people join makes its own account in a project that takes people by
// invitation.
func (s *ProjectScope) AdmitsDomainJoin() bool {
	return s.Access.mode() == AccessModeInvite && s.Access.AdmitDomainJoin && s.Accounts.emailSignup() == SignupSelf
}

// AdmitsManagedAccounts reports whether a tenant createdBy made may have
// accounts made for its people. createdBy is empty for a tenant staff made.
// One made through self-service needs the project's second switch as well.
func (s *ProjectScope) AdmitsManagedAccounts(cfg *config.Config, createdBy string) bool {
	if cfg == nil || !cfg.ManagedAccountsEnabled || !s.Access.AdmitManagedAccounts {
		return false
	}
	return createdBy == "" || s.Access.AdmitManagedAccountsSelfService
}

// AdmitsDirectoryAccounts reports whether the directory of a tenant createdBy
// made may make accounts for its people. A project that takes people by
// invitation takes them only from a tenant that may have accounts made for it
// by hand too: any other would let in whom it likes, on a domain of its own.
func (s *ProjectScope) AdmitsDirectoryAccounts(cfg *config.Config, createdBy string) bool {
	return s.Access.mode() != AccessModeInvite || s.AdmitsManagedAccounts(cfg, createdBy)
}

// RequiresIdentityCheck reports whether the project's people must pass identity
// verification.
func (s *ProjectScope) RequiresIdentityCheck(cfg *config.Config) bool {
	return s.IDV.requires(cfg, s.ProjectID)
}

// AuthPolicy is the sign-in policy in force for the project on a server
// configured by cfg.
func (s *ProjectScope) AuthPolicy(cfg *config.Config) AuthPolicy {
	return resolveAuthPolicy(cfg, s)
}

type projectScopeCtxKey struct{}

type requestHostCtxKey struct{}

// WithRequestHost returns a child context carrying the public host the request
// arrived on, lower-cased with any port stripped.
func WithRequestHost(ctx context.Context, host string) context.Context {
	return context.WithValue(ctx, requestHostCtxKey{}, host)
}

// RequestHostFromContext returns the host WithRequestHost stored, or "" for a
// call that did not arrive over HTTP, such as an embedder's native gRPC server.
func RequestHostFromContext(ctx context.Context) string {
	host, _ := ctx.Value(requestHostCtxKey{}).(string)
	return host
}

// WithProjectScope returns a child context carrying scope. The
// project-resolution middleware calls this once it has resolved the
// request's project. A nil scope is a no-op so callers need not branch.
func WithProjectScope(ctx context.Context, scope *ProjectScope) context.Context {
	if scope == nil {
		return ctx
	}
	return context.WithValue(ctx, projectScopeCtxKey{}, scope)
}

// ProjectScopeFromContext returns the per-request project scope, or nil
// when none was injected (any code path that runs before resolution, or a
// deployment whose driver has no control plane).
func ProjectScopeFromContext(ctx context.Context) *ProjectScope {
	scope, _ := ctx.Value(projectScopeCtxKey{}).(*ProjectScope)
	return scope
}

// ProjectIDFromContext returns the control-plane project the request resolved
// to, or defaultProjectID when it resolved to none (a deployment with no
// control plane, or a call that did not arrive over HTTP).
func ProjectIDFromContext(ctx context.Context, defaultProjectID string) string {
	if scope := ProjectScopeFromContext(ctx); scope != nil && scope.ProjectID != "" {
		return scope.ProjectID
	}
	return defaultProjectID
}

// ResolvedProject is what a ProjectResolver returns: the minimal project
// identity the middleware needs to build a ProjectScope. It is a
// driver-agnostic value so the resolver contract does not leak a concrete
// store type into the middleware or app wiring.
type ResolvedProject struct {
	AgeGate       ProjectAgeGateConfig
	Guardian      ProjectGuardianConfig
	EmailDelivery ProjectEmailDeliveryConfig
	IDV           ProjectIDVConfig

	ID                 string
	Suspended          bool
	StorageScopeID     string
	PrimaryAuthDomain  string
	CORSAllowedOrigins origin.Allowlist
	CORSSource         string
	AuthDomains        []string
	PasskeyRPIDShared  bool
	ReturnURLs         ProjectReturnURLs
	Passkey            ProjectPasskeyConfig
	LoginDefaults      ProjectLoginConfig
	OAuth              ProjectOAuthConfig
	Access             ProjectAccessConfig
	Products           ProjectProductsConfig
	Assurance          ProjectAssuranceConfig
	Anonymous          ProjectAnonymousConfig
	Jurisdictions      ProjectJurisdictionsConfig
	Accounts           ProjectAccountsConfig
	Tenants            ProjectTenantsConfig
	RateLimits         ProjectRateLimitsConfig
	Invitations        ProjectInvitationsConfig
	ManagedHelp        ProjectManagedHelpConfig
	Retention          ProjectRetentionConfig
	Phone              ProjectPhoneConfig
	NonHumanIdentities ProjectNonHumanIdentitiesConfig
	OIDCProvider       ProjectOIDCProviderConfig
	Sessions           ProjectSessionsConfig
	Lifetimes          ProjectLifetimesConfig
	Cooldowns          ProjectCooldownsConfig
	SAMLIDP            ProjectSAMLIDPConfig
}

// Scope is the per-request binding of rp: the same resolved policy whichever
// transport, or service acting on a project it names, puts it in a context.
func (rp *ResolvedProject) Scope() *ProjectScope {
	return &ProjectScope{
		ProjectID:          rp.ID,
		Suspended:          rp.Suspended,
		StorageScopeID:     rp.StorageScopeID,
		PrimaryAuthDomain:  rp.PrimaryAuthDomain,
		CORSAllowedOrigins: rp.CORSAllowedOrigins,
		CORSSource:         rp.CORSSource,
		AuthDomains:        rp.AuthDomains,
		PasskeyRPIDShared:  rp.PasskeyRPIDShared,
		ReturnURLs:         rp.ReturnURLs,
		Passkey:            rp.Passkey,
		LoginDefaults:      rp.LoginDefaults,
		OAuth:              rp.OAuth,
		Access:             rp.Access,
		Products:           rp.Products,
		Assurance:          rp.Assurance,
		Anonymous:          rp.Anonymous,
		Jurisdictions:      rp.Jurisdictions,
		Accounts:           rp.Accounts,
		Tenants:            rp.Tenants,
		RateLimits:         rp.RateLimits,
		Invitations:        rp.Invitations,
		ManagedHelp:        rp.ManagedHelp,
		Retention:          rp.Retention,
		Guardian:           rp.Guardian,
		AgeGate:            rp.AgeGate,
		EmailDelivery:      rp.EmailDelivery,
		IDV:                rp.IDV,
		Phone:              rp.Phone,
		NonHumanIdentities: rp.NonHumanIdentities,
		OIDCProvider:       rp.OIDCProvider,
		Sessions:           rp.Sessions,
		Lifetimes:          rp.Lifetimes,
		Cooldowns:          rp.Cooldowns,
		SAMLIDP:            rp.SAMLIDP,
	}
}

// ProjectResolver resolves a request's project from the credentials it
// carries. It is implemented by the control-plane store (postgres only);
// deployments whose driver has no control plane pass a nil resolver and the
// middleware pins every request to the default project.
//
// Every method returns (nil, nil) for a clean miss — an unknown key, an
// unmapped hostname or an unknown id — and a non-nil error only for an
// infrastructure failure. A request must never reach a suspended project or
// use a revoked credential, so both are misses by credential and by hostname.
// By its id a suspended project is found, and says that it is suspended: the
// host's operator may work in one, and whoever else asks refuses it.
type ProjectResolver interface {
	// ResolveByCredential resolves the active project a credential public
	// id belongs to.
	ResolveByCredential(ctx context.Context, publicID string) (*ResolvedProject, error)
	// ResolveByHostname resolves the active project a serving hostname maps
	// onto (case-insensitive).
	ResolveByHostname(ctx context.Context, hostname string) (*ResolvedProject, error)
	// ResolveByID resolves the project with an id, active or suspended
	// (ResolvedProject.Suspended).
	ResolveByID(ctx context.Context, projectID string) (*ResolvedProject, error)
}
