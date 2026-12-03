package service

import (
	"context"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/assurance"
)

// What of the assurance layer is a project's own (ADR-0027): the web CAPTCHA
// that vouches for its browsers and the endpoints that demand a token. The
// attestation of an app is the project's already (AssuranceResolver); the
// host's GATEWAY_ASSURANCE_ENABLED stays the switch for the whole layer.

// AssuranceEndpoint names an endpoint that can demand an assurance token.
type AssuranceEndpoint string

// The endpoints that can demand an assurance token, as
// assurance.enforce.<endpoint> names them.
const (
	AssuranceEndpointPasswordLogin  AssuranceEndpoint = "password_login"
	AssuranceEndpointPasswordSignup AssuranceEndpoint = "password_signup"
	AssuranceEndpointPasswordReset  AssuranceEndpoint = "password_reset"
	AssuranceEndpointMagicLink      AssuranceEndpoint = "magic_link"
	AssuranceEndpointEmailLoginCode AssuranceEndpoint = "email_login_code"
	AssuranceEndpointPasskeySignup  AssuranceEndpoint = "passkey_signup"
	AssuranceEndpointAnonymous      AssuranceEndpoint = "anonymous"
)

// hostEnforces reports whether the host requires an assurance token on e of
// every project: the floor GATEWAY_ASSURANCE_ENFORCE_* sets.
func hostEnforces(cfg *config.Config, e AssuranceEndpoint) bool {
	switch e {
	case AssuranceEndpointPasswordLogin:
		return cfg.AssuranceEnforcePasswordLogin
	case AssuranceEndpointPasswordSignup:
		return cfg.AssuranceEnforcePasswordSignup
	case AssuranceEndpointPasswordReset:
		return cfg.AssuranceEnforcePasswordReset
	case AssuranceEndpointMagicLink:
		return cfg.AssuranceEnforceMagicLink
	case AssuranceEndpointEmailLoginCode:
		return cfg.AssuranceEnforceEmailLoginCode
	case AssuranceEndpointPasskeySignup:
		return cfg.AssuranceEnforcePasskeySignup
	case AssuranceEndpointAnonymous:
		return cfg.AnonymousRequireAssurance
	default:
		return false
	}
}

// requires reports whether the project itself requires an assurance token on e.
func (p ProjectAssuranceEnforce) requires(e AssuranceEndpoint) bool {
	switch e {
	case AssuranceEndpointPasswordLogin:
		return p.PasswordLogin
	case AssuranceEndpointPasswordSignup:
		return p.PasswordSignup
	case AssuranceEndpointPasswordReset:
		return p.PasswordReset
	case AssuranceEndpointMagicLink:
		return p.MagicLink
	case AssuranceEndpointEmailLoginCode:
		return p.EmailLoginCode
	case AssuranceEndpointPasskeySignup:
		return p.PasskeySignup
	case AssuranceEndpointAnonymous:
		return p.Anonymous
	default:
		return false
	}
}

// AssuranceEnforced reports whether the request's project demands an
// assurance token on endpoint: the assurance layer is on and either the host
// requires one of every project (the floor) or the project requires one of
// its own. A project can add endpoints to the host's but never take one off.
func (s *AuthService) AssuranceEnforced(ctx context.Context, endpoint AssuranceEndpoint) bool {
	if !s.cfg.AssuranceEnabled {
		return false
	}
	if hostEnforces(s.cfg, endpoint) {
		return true
	}
	scope := ProjectScopeFromContext(ctx)
	return scope != nil && scope.Assurance.Enforce.requires(endpoint)
}

// The integration the web CAPTCHA's refusals are audited under, and what it
// refuses with.
const webAssuranceIntegration = "assurance.web"

const (
	webRefusedSourceNone          = "source_none"
	webRefusedHostDefaultMissing  = "host_default_unavailable"
	webRefusedProjectSecretNotSet = "project_secret_unavailable"
)

// webConfig is the request's project's web CAPTCHA settings, with its source
// resolved for the project (sourceForProject): a project of the host's own that
// chose no source uses the host's CAPTCHA, which is what a request that carries
// no project scope is.
func (s *AuthService) webConfig(ctx context.Context) ProjectAssuranceWeb {
	var web ProjectAssuranceWeb
	if scope := ProjectScopeFromContext(ctx); scope != nil {
		web = scope.Assurance.Web
	}
	// Every project's browsers were checked against a CAPTCHA, so the setting
	// is always in use.
	web.Source = sourceForProject(s.cfg, s.projectID(ctx), web.Source, true)
	return web
}

// webSourceRefusal says why a project whose resolved web CAPTCHA is web has no
// CAPTCHA at all, or "" when its source has one: none chosen, or the host
// default chosen where the host has none.
func (s *AuthService) webSourceRefusal(web ProjectAssuranceWeb) string {
	switch web.source() {
	case IntegrationSourceHostDefault:
		if s.webAssurance == nil {
			return webRefusedHostDefaultMissing
		}
		return ""
	case IntegrationSourceProject:
		return ""
	default:
		return webRefusedSourceNone
	}
}

// webVerifier returns the verifier of the request's project's web CAPTCHA, as
// the project's source for it chooses (webConfig). Every outcome that
// is not a verifier is refused with ErrAssuranceDisabled, and audited
// (project_delivery_refused) with the reason: none chosen, no host default
// to use, or the project's own secret unreadable. A refusal never falls back
// to another source.
func (s *AuthService) webVerifier(ctx context.Context) (assurance.Verifier, error) {
	web := s.webConfig(ctx)
	s.forgetUnusedWebVerifier(ctx, web)
	if reason := s.webSourceRefusal(web); reason != "" {
		s.auditDeliveryRefused(ctx, webAssuranceIntegration, reason)
		return nil, ErrAssuranceDisabled
	}
	if web.source() == IntegrationSourceHostDefault {
		return s.webAssurance, nil
	}
	if s.assuranceResolver == nil {
		s.auditDeliveryRefused(ctx, webAssuranceIntegration, webRefusedProjectSecretNotSet)
		return nil, ErrAssuranceDisabled
	}
	verifier, err := s.assuranceResolver.WebFor(s.projectID(ctx), ProjectScopeFromContext(ctx).Assurance)
	if err != nil {
		s.auditDeliveryRefused(ctx, webAssuranceIntegration, webRefusedProjectSecretNotSet)
		return nil, ErrAssuranceDisabled
	}
	return verifier, nil
}

// forgetUnusedWebVerifier drops the cached verifier, and the CAPTCHA secret it
// holds, of a project whose web source is no longer its own CAPTCHA. It is
// done by whatever sees the change first, a request of the project's.
func (s *AuthService) forgetUnusedWebVerifier(ctx context.Context, web ProjectAssuranceWeb) {
	if s.assuranceResolver == nil || web.source() == IntegrationSourceProject {
		return
	}
	s.assuranceResolver.ForgetWeb(s.projectID(ctx))
}

// webRefusedEnforcedWithoutCaptcha is why a request that lacked an assurance
// token is refused when the project has no web CAPTCHA to get one from.
const webRefusedEnforcedWithoutCaptcha = "enforced_without_web_captcha"

// NoteAssuranceRefused records, with a log line and a
// project_delivery_refused audit event, that a request was refused for lack of
// an assurance token in a project that has no web CAPTCHA, so a browser could
// never have had one. A project's web source starts at none while the host
// enforces tokens as a floor, and the refusal would otherwise read as a client
// that forgot its token. It records nothing where the project has a CAPTCHA.
func (s *AuthService) NoteAssuranceRefused(ctx context.Context) {
	web := s.webConfig(ctx)
	s.forgetUnusedWebVerifier(ctx, web)
	if s.webSourceRefusal(web) == "" {
		return
	}
	s.auditDeliveryRefused(ctx, webAssuranceIntegration, webRefusedEnforcedWithoutCaptcha)
}

// HostedUICaptcha is the CAPTCHA widget the hosted pages render for a
// project, and where each page needs a token. Only Turnstile has a widget.
type HostedUICaptcha struct {
	// Provider and SiteKey name the widget to render; both are empty when
	// the project has no web CAPTCHA a page can render.
	Provider string
	SiteKey  string
	// EnforceLogin, EnforceSignup and EnforceReset report that the server
	// demands an assurance token on password login, sign-up and the request
	// for a password reset: whether or not a widget can be rendered.
	EnforceLogin  bool
	EnforceSignup bool
	EnforceReset  bool
}

// Renders reports whether a page can show the widget.
func (c HostedUICaptcha) Renders() bool { return c.Provider != "" && c.SiteKey != "" }

// HostedUICaptcha resolves the CAPTCHA the request's project's hosted pages
// render, and the endpoints they must present a token on.
func (s *AuthService) HostedUICaptcha(ctx context.Context) HostedUICaptcha {
	out := HostedUICaptcha{
		EnforceLogin:  s.AssuranceEnforced(ctx, AssuranceEndpointPasswordLogin),
		EnforceSignup: s.AssuranceEnforced(ctx, AssuranceEndpointPasswordSignup),
		EnforceReset:  s.AssuranceEnforced(ctx, AssuranceEndpointPasswordReset),
	}
	if !s.cfg.AssuranceEnabled {
		return out
	}
	provider, siteKey := s.widgetFor(ctx)
	// Checked again here, whatever wrote the key: the page writes it into a
	// script, so a key a provider could not have issued is never rendered.
	if provider == assurance.ProviderTurnstile && config.ValidWebSiteKey(siteKey) {
		out.Provider, out.SiteKey = provider, siteKey
	}
	return out
}

// widgetFor is the provider and public site key of the project's web CAPTCHA,
// as its source chooses; empty for none.
func (s *AuthService) widgetFor(ctx context.Context) (provider, siteKey string) {
	hostOwn := func() (string, string) {
		if s.cfg.AssuranceWebProvider != config.AssuranceWebProviderTurnstile {
			return "", ""
		}
		return s.cfg.AssuranceWebProvider, s.cfg.AssuranceTurnstileSiteKey
	}
	web := s.webConfig(ctx)
	switch web.source() {
	case IntegrationSourceHostDefault:
		return hostOwn()
	case IntegrationSourceProject:
		return web.Provider, web.SiteKey
	default:
		return "", ""
	}
}
