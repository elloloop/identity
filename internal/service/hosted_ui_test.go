package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// offering is ctx in a project whose ways allow those named.
func offering(ctx context.Context, ways ...string) context.Context {
	return identity.WithProject(ctx, identity.Project{ID: "proj-1", Ways: identity.ProjectWays{Allowed: ways}})
}

// providerKeys projects the option entries down to their keys for
// order-sensitive assertions.
func providerKeys(providers []HostedUIProvider) []string {
	keys := make([]string, 0, len(providers))
	for _, p := range providers {
		keys = append(keys, p.Key)
	}
	return keys
}

// The default test service (empty DefaultProjectID: every request is the
// default project) offers password + signup + the env providers as its own.
func TestHostedUIOptions_Defaults(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())

	opts := svc.HostedUIOptions(offering(withProject("proj-1"), identity.WayPassword, identity.WayProvider), "")

	assert.True(t, opts.PasswordLoginEnabled)
	assert.True(t, opts.PasswordSignupEnabled)
	assert.Equal(t, []string{"github", "google", "microsoft"}, providerKeys(opts.OAuthProviders))
	for _, p := range opts.OAuthProviders {
		assert.False(t, p.NeedsProjectKey, "%s: the default project's providers are its own", p.Key)
		assert.Empty(t, p.StartOrigin, "%s: no auth-domain configured, links stay relative", p.Key)
	}
}

// The deployment-level password-signup switch is reflected while login stays.
func TestHostedUIOptions_SignupDisabled(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	svc.cfg.PasswordSignupEnabled = false

	opts := svc.HostedUIOptions(offering(withProject("proj-1"), identity.WayPassword, identity.WayProvider), "")

	assert.True(t, opts.PasswordLoginEnabled)
	assert.False(t, opts.PasswordSignupEnabled)
}

// GATEWAY_AUTH_ALLOW_LOCAL=false disables the password RPCs, so the page
// must not offer a form that can only fail.
func TestHostedUIOptions_LocalAuthDisabled(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	svc.cfg.AuthAllowLocal = false

	opts := svc.HostedUIOptions(offering(withProject("proj-1"), identity.WayPassword, identity.WayProvider), "")

	assert.False(t, opts.PasswordLoginEnabled)
	assert.False(t, opts.PasswordSignupEnabled)
	assert.NotEmpty(t, opts.OAuthProviders, "oauth is unaffected by the local-auth switch")
}

// The project's ways gate what the page may offer: a project with providers
// alone hides the password form, one with passwords alone lists no provider.
func TestHostedUIOptions_AllowedMethodsGate(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())

	oauthOnly := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     "proj-1",
		LoginDefaults: ProjectLoginConfig{},
	}))
	opts := svc.HostedUIOptions(offering(oauthOnly, identity.WayProvider), "")
	assert.False(t, opts.PasswordLoginEnabled)
	assert.False(t, opts.PasswordSignupEnabled)
	assert.NotEmpty(t, opts.OAuthProviders)

	passwordOnly := WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     "proj-1",
		LoginDefaults: ProjectLoginConfig{},
	}))
	opts = svc.HostedUIOptions(offering(passwordOnly, identity.WayPassword), "")
	assert.True(t, opts.PasswordLoginEnabled)
	assert.Empty(t, opts.OAuthProviders)
}

// Provider listing follows the same isolation rules a login attempt hits: a
// genuinely non-default project with no config of its own lists nothing;
// with source host_default it lists the host's providers as BORROWED —
// flagged to need a project_key and routed to the hub's origin.
func TestHostedUIOptions_ProviderIsolationAndHostDefault(t *testing.T) {
	svc := hubService(t, newFakeRepo())
	opts := svc.HostedUIOptions(offering(withProject("proj-hub"), identity.WayPassword, identity.WayProvider), "")
	assert.Empty(t, opts.OAuthProviders,
		"a project with no opt-in must not be advertised the host's providers")

	svc.cfg.DefaultProjectAuthDomains = "auth.hub.test, alt.hub.test"
	opts = svc.HostedUIOptions(offering(withHostProviders("proj-hub", oauthProviderGitHub, oauthProviderGoogle, oauthProviderMicrosoft), identity.WayPassword, identity.WayProvider), "")
	assert.Equal(t, []string{"github", "google", "microsoft"}, providerKeys(opts.OAuthProviders))
	for _, p := range opts.OAuthProviders {
		assert.True(t, p.NeedsProjectKey, "%s: borrowed providers need the key to re-scope the hub callback", p.Key)
		assert.Equal(t, "https://auth.hub.test", p.StartOrigin,
			"%s: a borrowed provider's flow must start on the hub origin", p.Key)
	}
}

// A project's own configured provider is its own (relative or own-domain
// start, no key needed), and the host's providers it was given merge in as
// borrowed; a provider it did not choose is not listed.
func TestHostedUIOptions_ProjectOwnProviderAndBorrowed(t *testing.T) {
	svc := hubService(t, newFakeRepo())

	oauthCfg := hostProviderConfig(oauthProviderGitHub, oauthProviderMicrosoft)
	oauthCfg.Google = &ProjectOAuthGoogle{ClientID: "own-google"}
	scope := hostPolicyScope(&ProjectScope{
		EmailDelivery:     testHostMail,
		ProjectID:         "proj-own",
		PrimaryAuthDomain: "auth.own.test",
		OAuth:             oauthCfg,
	})
	opts := svc.HostedUIOptions(offering(WithProjectScope(context.Background(), scope), identity.WayPassword, identity.WayProvider), "")

	assert.Equal(t, []string{"google", "github", "microsoft"}, providerKeys(opts.OAuthProviders))
	byKey := map[string]HostedUIProvider{}
	for _, p := range opts.OAuthProviders {
		byKey[p.Key] = p
	}
	assert.False(t, byKey["google"].NeedsProjectKey, "own google must not be listed as borrowed")
	assert.Equal(t, "https://auth.own.test", byKey["google"].StartOrigin,
		"own provider starts on the project's own auth-domain")
	assert.True(t, byKey["github"].NeedsProjectKey)
	assert.True(t, byKey["microsoft"].NeedsProjectKey)

	ownOnly := *scope
	ownOnly.OAuth = ProjectOAuthConfig{Google: &ProjectOAuthGoogle{ClientID: "own-google"}}
	opts = svc.HostedUIOptions(offering(WithProjectScope(context.Background(), &ownOnly), identity.WayPassword, identity.WayProvider), "")
	assert.Equal(t, []string{"google"}, providerKeys(opts.OAuthProviders),
		"a project that chose no host provider lists only its own")
}

func hostedScope(t *testing.T, configJSON string) context.Context {
	t.Helper()
	cfg, err := ParseProjectConfig(configJSON)
	if err != nil {
		t.Fatal(err)
	}
	return WithProjectScope(context.Background(), hostPolicyScope(&ProjectScope{EmailDelivery: testHostMail, ProjectID: "proj-1", Access: cfg.Access, Accounts: cfg.Accounts}))
}

// The page offers exactly the sign-ups the project's account settings allow.
func TestHostedUIOptions_AccountSettings(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	cases := []struct {
		name                       string
		config                     string
		email, username, userLogin bool
	}{
		{"defaults: email only", `{"access":{"mode":"open"}}`, true, false, false},
		{"email admin-only", `{"access":{"mode":"open"},"accounts":{"email_signup":"admin"}}`, false, false, false},
		{"usernames self", `{"access":{"mode":"open"},"accounts":{"username_signup":"self"}}`, true, true, true},
		{"usernames admin-only", `{"access":{"mode":"open"},"accounts":{"email_signup":"off","username_signup":"admin"}}`, false, false, true},
		{"usernames self but invite mode", `{"access":{"mode":"invite"},"accounts":{"username_signup":"self"}}`, true, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := svc.HostedUIOptions(offering(hostedScope(t, tc.config), identity.WayPassword, identity.WayProvider), "")
			assert.Equal(t, tc.email, opts.PasswordSignupEnabled, "email sign-up")
			assert.Equal(t, tc.username, opts.UsernameSignupEnabled, "username sign-up")
			assert.Equal(t, tc.userLogin, opts.UsernameLoginEnabled, "username sign-in")
		})
	}
}
