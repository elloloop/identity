package service

import (
	"context"

	"github.com/elloloop/identity/internal/config"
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

	// Branding is the project's transactional-email branding, parsed from
	// its config_json. Empty fields fall back to the global defaults
	// (resolveBranding) so a zero-config project's mail is byte-compatible
	// with today's.
	Branding ProjectBrandingConfig

	// Links is the project's links section: the addresses its emails and
	// QR login point at. See ProjectLinksConfig.
	Links ProjectLinksConfig

	// Passkey is the project's WebAuthn relying-party identity, parsed from
	// its config_json: its own, or the server's where its source is
	// host_default.
	Passkey ProjectPasskeyConfig

	// LoginDefaults is the project-wide login-method policy applied to users
	// whose sign-in no tenant governs (governsSignIn), parsed from config_json. It is layered UNDER
	// any tenant LoginPolicy (tenant overrides project overrides global) by
	// the login-path enforcement. The zero value imposes no restriction, so
	// a project that configures none behaves exactly as before.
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

	// RecoveryEmails is the project's recovery-email policy, parsed from
	// config_json. Zero (disabled) for a project that configures none and
	// for the env default project.
	RecoveryEmails ProjectRecoveryEmailsConfig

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
	StorageScopeID     string
	PrimaryAuthDomain  string
	CORSAllowedOrigins origin.Allowlist
	CORSSource         string
	AuthDomains        []string
	PasskeyRPIDShared  bool
	ReturnURLs         ProjectReturnURLs
	Branding           ProjectBrandingConfig
	Links              ProjectLinksConfig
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
	RecoveryEmails     ProjectRecoveryEmailsConfig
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
		StorageScopeID:     rp.StorageScopeID,
		PrimaryAuthDomain:  rp.PrimaryAuthDomain,
		CORSAllowedOrigins: rp.CORSAllowedOrigins,
		CORSSource:         rp.CORSSource,
		AuthDomains:        rp.AuthDomains,
		PasskeyRPIDShared:  rp.PasskeyRPIDShared,
		ReturnURLs:         rp.ReturnURLs,
		Branding:           rp.Branding,
		Links:              rp.Links,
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
		RecoveryEmails:     rp.RecoveryEmails,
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
// Both methods return (nil, nil) for a clean miss — an unknown key or an
// unmapped hostname — and a non-nil error only for an infrastructure
// failure. A resolver must NOT resolve a suspended project or a revoked
// credential; those are misses.
type ProjectResolver interface {
	// ResolveByCredential resolves the active project a credential public
	// id belongs to.
	ResolveByCredential(ctx context.Context, publicID string) (*ResolvedProject, error)
	// ResolveByHostname resolves the active project a serving hostname maps
	// onto (case-insensitive).
	ResolveByHostname(ctx context.Context, hostname string) (*ResolvedProject, error)
}
