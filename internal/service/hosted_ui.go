package service

import (
	"context"
	"slices"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
)

// HostedUIProvider is one OAuth provider the hosted auth UI may offer.
type HostedUIProvider struct {
	// Key is the provider key (/oauth/start/{key}).
	Key string `json:"key"`
	// StartOrigin is the absolute origin whose /oauth/start must begin this
	// provider's flow, or "" when the current page origin works. A provider
	// client is registered with exactly one callback URL: a project's own
	// provider for the project's auth-domain, a borrowed (hub-shared) one
	// for the hub's, and a host override (ADR-0019) for its host — starting
	// the flow anywhere else makes the provider reject the redirect_uri.
	StartOrigin string `json:"startOrigin"`
	// NeedsProjectKey marks a borrowed provider: its callback lands on the
	// hub host, which can only re-scope to this project via the project_key
	// prefixed into the OAuth state, so the page must have been opened with
	// a project_key for the button to work.
	NeedsProjectKey bool `json:"needsProjectKey"`
}

// HostedUIOptions are the sign-in / sign-up capabilities the hosted auth UI
// (/auth/) may offer for the request's resolved project. The page renders
// ONLY what is enabled server-side; every way in remains enforced by its
// RPC/flow regardless (a company may let its own accounts in by fewer ways).
type HostedUIOptions struct {
	// PasswordLoginEnabled reports whether the password form may render:
	// local auth is enabled deployment-wide (GATEWAY_AUTH_ALLOW_LOCAL) and
	// the project's ways.allowed has "password".
	PasswordLoginEnabled bool
	// PasswordSignupEnabled reports whether email sign-up may render:
	// password login is allowed, the deployment enables password signup, and
	// the project lets people create their own email accounts
	// (accounts.email_signup "self").
	PasswordSignupEnabled bool
	// UsernameSignupEnabled reports whether username sign-up may render:
	// password login and signup are allowed and the project admits username
	// self-signup (UsernameSignup's own rule).
	UsernameSignupEnabled bool
	// UsernameLoginEnabled reports whether the identifier field takes a
	// username: the project has username accounts (accounts.username_signup
	// is not "off"). Managed children sign in on their own apps.
	UsernameLoginEnabled bool
	// PasswordResetEnabled reports whether the project lets people reset
	// their own password (login.password_reset).
	PasswordResetEnabled bool
	// OAuthProviders are the providers the page may offer buttons for,
	// resolved with the same precedence a login attempt uses (project
	// config, then the default registry for the default project or under
	// hub sharing). Empty when the project's ways.allowed has no "provider".
	OAuthProviders []HostedUIProvider
	// Captcha is the CAPTCHA widget the page renders for the project, and the
	// endpoints it must present an assurance token on.
	Captcha HostedUICaptcha

	// ReturnAllowlist is the project's return-URL allowlist
	// (AuthService.ReturnAllowlist): a page offers hosted social sign-in only
	// where hosted OAuth may return to it.
	ReturnAllowlist ReturnAllowlist
}

// HostedUIOptions resolves what the hosted auth UI served on pageOrigin may
// offer for the request's project. It reads the same sources the login paths
// enforce — the project's ways.allowed, the deployment's local-auth and
// password-signup flags, and the OAuth resolver's provider precedence — so the
// page mirrors the project-wide policy. A provider the project overrides for
// pageOrigin's host starts there, where its client is registered.
func (s *AuthService) HostedUIOptions(ctx context.Context, pageOrigin string) HostedUIOptions {
	allowed := identity.ProjectOf(ctx).Ways.Allowed
	authDomain := ""
	scope := ProjectScopeFromContext(ctx)
	if scope != nil {
		authDomain = scope.PrimaryAuthDomain
	}

	policy := s.authPolicy(ctx)
	opts := HostedUIOptions{
		PasswordLoginEnabled: s.cfg.AuthAllowLocal && slices.Contains(allowed, identity.WayPassword),
		Captcha:              s.HostedUICaptcha(ctx),
		PasswordResetEnabled: policy.PasswordResetEnabled(),
	}
	// A project whose return URLs cannot be read offers no return: the page
	// shows no hosted provider button rather than one that would be refused.
	if allow, err := s.ReturnAllowlist(ctx); err == nil {
		opts.ReturnAllowlist = allow
	} else {
		s.logger.Warn("hosted_ui_return_urls_unavailable", zap.Error(err))
	}
	signupOn := opts.PasswordLoginEnabled && policy.PasswordSignupEnabled()
	accounts := accountsFor(scope)
	opts.PasswordSignupEnabled = signupOn && accounts.emailSignup() == SignupSelf
	if opts.PasswordSignupEnabled && policy.RequireVerifiedEmail() && s.requireEmailDelivery(ctx) != nil {
		opts.PasswordSignupEnabled = false
	}
	opts.UsernameSignupEnabled = signupOn && usernameSelfSignupRefusal(scope) == nil
	opts.UsernameLoginEnabled = opts.PasswordLoginEnabled && accounts.usernameSignup() != SignupOff
	if slices.Contains(allowed, identity.WayProvider) {
		host := callbackHost(pageOrigin)
		overridden := func(key string) bool {
			if scope == nil {
				return false
			}
			_, ok := scope.OAuth.hostClient(host, key)
			return ok
		}
		own, borrowed := s.oauthResolver.providersFor(ctx)
		for _, key := range own {
			p := HostedUIProvider{Key: key, StartOrigin: authDomainOrigin(authDomain)}
			if overridden(key) {
				p.StartOrigin = ""
			}
			opts.OAuthProviders = append(opts.OAuthProviders, p)
		}
		for _, key := range borrowed {
			p := HostedUIProvider{
				Key:             key,
				StartOrigin:     authDomainOrigin(s.cfg.DefaultPrimaryAuthDomain()),
				NeedsProjectKey: true,
			}
			if overridden(key) {
				p.StartOrigin, p.NeedsProjectKey = "", false
			}
			opts.OAuthProviders = append(opts.OAuthProviders, p)
		}
	}
	return opts
}

// authDomainOrigin turns a serving hostname into the https origin browser
// links use (the same scheme rule branded links follow), or "" when no
// hostname is configured — the page then links relative to its own origin.
func authDomainOrigin(hostname string) string {
	if hostname == "" {
		return ""
	}
	return "https://" + hostname
}

// usernameSelfSignupRefusal is why the project lets nobody make a username
// account of their own, or nil: accounts.username_signup must say self, the
// access mode must be open, and there must be no deny layer, which a username
// carries no email to clear. The sign-up and the page ask it alike, so the page
// offers what the sign-up accepts.
func usernameSelfSignupRefusal(scope *ProjectScope) error {
	if err := selfSignupRefusal(accountsFor(scope).usernameSignup()); err != nil {
		return err
	}
	if scope == nil {
		return nil
	}
	switch scope.Access.mode() {
	case AccessModeOpen:
	case AccessModeInvite:
		return ErrSignupByInvitationOnly
	default:
		return ErrAccessNotAllowed
	}
	if scope.Access.hasDenyLayer() {
		return ErrAccessNotAllowed
	}
	return nil
}
