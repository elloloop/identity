package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/tenant"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/pkg/oauth"
)

var (
	_ ways.Providers   = (*OAuthResolver)(nil)
	_ tenant.Providers = (*OAuthResolver)(nil)
)

// waysResolver is a resolver at a server that has a Google client of its own and the project "default".
func waysResolver() *OAuthResolver {
	return newOAuthResolver(hostConfig(defaultProjectID), envGoogleRegistry("host-google"), nil).withSecrets(resolverSecretsKey(), nil)
}

func TestOAuthResolverServesWays(t *testing.T) {
	t.Parallel()
	own := ProjectOAuthConfig{Google: &ProjectOAuthGoogle{
		ClientID: "own-google", ClientSecretEnc: encForProject(t, "own-secret"), AuthorizationURL: "https://accounts.example/authorize",
	}}
	r := waysResolver()
	for name, tc := range map[string]struct {
		resolver *OAuthResolver
		oauth    ProjectOAuthConfig
		client   string
	}{
		"the project's own client": {resolver: r, oauth: own, client: "own-google"},
		"the server's client":      {resolver: r, oauth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceHostDefault}}, client: "host-google"},
		"turned off":               {resolver: r, oauth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceNone}}},
		"nothing said":             {resolver: r},
		"no resolver":              {oauth: own},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := scopeWithOAuth(otherProjectID, tc.oauth)
			client, there := tc.resolver.ExchangerFor(ctx, oauthProviderGoogle, "https://app.example.com/signed-in")
			require.Equal(t, tc.client != "", there)
			if !there {
				return
			}
			page, err := client.(oauth.Authorizer).AuthorizationURL(ctx, "https://app.example.com/signed-in", "state", "challenge")
			require.NoError(t, err)
			assert.Contains(t, page, "client_id="+tc.client)
		})
	}
}

func TestOAuthResolverWithPrompt(t *testing.T) {
	t.Parallel()
	r := waysResolver()
	page := func(ctx context.Context, t *testing.T) string {
		t.Helper()
		client, there := r.ExchangerFor(ctx, oauthProviderGoogle, "")
		require.True(t, there)
		address, err := client.(oauth.Authorizer).AuthorizationURL(
			r.WithPrompt(ctx, oauthProviderGoogle), "https://app.example.com/signed-in", "state", "challenge")
		require.NoError(t, err)
		return address
	}
	asks := scopeWithOAuth(otherProjectID, ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceHostDefault, Prompt: OAuthPromptSelectAccount}})
	assert.Contains(t, page(asks, t), "prompt="+OAuthPromptSelectAccount)

	silent := scopeWithOAuth(otherProjectID, ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceHostDefault}})
	assert.NotContains(t, page(silent, t), "prompt=", "a project that asks for nothing sends nothing")
	assert.Equal(t, silent, r.WithPrompt(silent, oauthProviderGoogle))

	assert.Equal(t, asks, r.WithPrompt(asks, oauthProviderGitHub), "what is asked of one provider is not asked of another")
	assert.Equal(t, t.Context(), r.WithPrompt(t.Context(), oauthProviderGoogle), "a call without a project asks for nothing")
}

func TestOAuthResolverOffered(t *testing.T) {
	t.Parallel()
	r := waysResolver()
	for name, tc := range map[string]struct {
		resolver *OAuthResolver
		project  string
		oauth    ProjectOAuthConfig
		want     []string
	}{
		"its own and the server's, sorted": {
			resolver: r, project: otherProjectID,
			oauth: ProjectOAuthConfig{
				Google: &ProjectOAuthGoogle{Source: IntegrationSourceHostDefault},
				GitHub: &ProjectOAuthGitHub{ClientID: "own-github", ClientSecretEnc: encForProject(t, "own-secret")},
			},
			want: []string{oauthProviderGitHub, oauthProviderGoogle},
		},
		"the server's, where it has none": {
			resolver: r, project: otherProjectID,
			oauth: ProjectOAuthConfig{GitHub: &ProjectOAuthGitHub{Source: IntegrationSourceHostDefault}},
			want:  []string{},
		},
		"turned off, its apps' too": {
			resolver: r, project: defaultProjectID,
			oauth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceNone, NativeAudiences: []string{"app.acme.example"}}},
			want:  []string{},
		},
		"in its apps alone": {
			resolver: r, project: otherProjectID,
			oauth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{NativeAudiences: []string{"app.acme.example"}}},
			want:  []string{oauthProviderGoogle},
		},
		"in its apps and on its pages, once": {
			resolver: r, project: otherProjectID,
			oauth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceHostDefault, NativeAudiences: []string{"app.acme.example"}}},
			want:  []string{oauthProviderGoogle},
		},
		"a secret that cannot be opened": {
			resolver: r, project: otherProjectID,
			oauth: ProjectOAuthConfig{GitHub: &ProjectOAuthGitHub{ClientID: "own-github", ClientSecretEnc: "not sealed here"}},
			want:  []string{oauthProviderGitHub},
		},
		"nothing said": {resolver: r, project: otherProjectID, want: []string{}},
		"nothing said by the server's own project": {resolver: r, project: defaultProjectID, want: []string{oauthProviderGoogle}},
		"a server without sign-in providers":       {project: defaultProjectID, want: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			offered, err := tc.resolver.Offered(scopeWithOAuth(tc.project, tc.oauth))
			require.NoError(t, err)
			assert.Equal(t, tc.want, offered)
		})
	}

	_, err := r.Offered(t.Context())
	require.Error(t, err, "without a project nobody can say what it turned on")
}

func TestOAuthResolverNativeParams(t *testing.T) {
	t.Parallel()
	const directory, another = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	cfg := hostConfig(defaultProjectID)
	cfg.NativeOAuthGoogleAudiences = "host.google.example"
	cfg.NativeOAuthMicrosoftAudiences = "host.microsoft.example"
	cfg.MicrosoftTenantID = directory
	r := newOAuthResolver(cfg, oauth.NewRegistry(), nil)

	for name, tc := range map[string]struct {
		project, provider string
		oauth             ProjectOAuthConfig
		want              oauth.NativeVerifyParams
	}{
		"the project's own": {
			project: otherProjectID, provider: oauthProviderGoogle,
			oauth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{NativeAudiences: []string{"app.acme.example"}}},
			want:  oauth.NativeVerifyParams{Provider: oauthProviderGoogle, Audiences: []string{"app.acme.example"}},
		},
		"the server's, for its own project": {
			project: defaultProjectID, provider: oauthProviderGoogle,
			want: oauth.NativeVerifyParams{Provider: oauthProviderGoogle, Audiences: []string{"host.google.example"}},
		},
		"none for another project": {
			project: otherProjectID, provider: oauthProviderGoogle,
			want: oauth.NativeVerifyParams{Provider: oauthProviderGoogle},
		},
		"none where the project turned the provider off": {
			project: defaultProjectID, provider: oauthProviderGoogle,
			oauth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceNone, NativeAudiences: []string{"app.acme.example"}}},
			want:  oauth.NativeVerifyParams{Provider: oauthProviderGoogle},
		},
		"the project's directories at Microsoft": {
			project: defaultProjectID, provider: oauthProviderMicrosoft,
			oauth: ProjectOAuthConfig{Microsoft: &ProjectOAuthMicrosoft{NativeAudiences: []string{"app.acme.example"}, AllowedTenants: []string{another}, IssuerFormat: "https://login.example.com/%s"}},
			want: oauth.NativeVerifyParams{
				Provider: oauthProviderMicrosoft, Audiences: []string{"app.acme.example"},
				MicrosoftAllowedTenants: []string{another}, MicrosoftIssuerFormat: "https://login.example.com/%s",
			},
		},
		"the server's directory beside the project's own audiences": {
			project: defaultProjectID, provider: oauthProviderMicrosoft,
			oauth: ProjectOAuthConfig{Microsoft: &ProjectOAuthMicrosoft{NativeAudiences: []string{"app.acme.example"}}},
			want: oauth.NativeVerifyParams{
				Provider: oauthProviderMicrosoft, Audiences: []string{"app.acme.example"}, MicrosoftTenantID: directory,
			},
		},
		"any directory for another project that names none": {
			project: otherProjectID, provider: oauthProviderMicrosoft,
			oauth: ProjectOAuthConfig{Microsoft: &ProjectOAuthMicrosoft{NativeAudiences: []string{"app.acme.example"}}},
			want:  oauth.NativeVerifyParams{Provider: oauthProviderMicrosoft, Audiences: []string{"app.acme.example"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := r.NativeParams(scopeWithOAuth(tc.project, tc.oauth), tc.provider)
			require.NoError(t, err)
			assert.ElementsMatch(t, tc.want.Audiences, got.Audiences)
			assert.ElementsMatch(t, tc.want.MicrosoftAllowedTenants, got.MicrosoftAllowedTenants)
			got.Audiences, got.MicrosoftAllowedTenants = tc.want.Audiences, tc.want.MicrosoftAllowedTenants
			assert.Equal(t, tc.want, got, "the token and the nonce are the caller's to add")
		})
	}

	_, err := r.NativeParams(t.Context(), oauthProviderGoogle)
	require.Error(t, err, "without a project there is nobody whose audiences to take")
}

func TestProviderSources(t *testing.T) {
	t.Parallel()
	google := &ProjectOAuthGoogle{ClientID: "own-google", ClientSecretEnc: encForProject(t, "own-secret")}
	hosts := envGoogleRegistry("host-google")
	hosts.Register(oauthProviderX, oauth.NewX(oauth.XConfig{ClientID: "host-x", ClientSecret: "host-x-secret"}))
	for name, tc := range map[string]struct {
		project string
		oauth   ProjectOAuthConfig
		want    map[string]string
	}{
		"its own":      {oauth: ProjectOAuthConfig{Google: google}, want: map[string]string{oauthProviderGoogle: IntegrationSourceProject}},
		"the server's": {oauth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceHostDefault}}, want: map[string]string{oauthProviderGoogle: IntegrationSourceHostDefault}},
		"turned off":   {oauth: ProjectOAuthConfig{Google: &ProjectOAuthGoogle{Source: IntegrationSourceNone}}, want: map[string]string{}},
		"nothing said": {want: map[string]string{}},
		"the server's, which has none": {
			oauth: ProjectOAuthConfig{Apple: &ProjectOAuthApple{Source: IntegrationSourceHostDefault}}, want: map[string]string{},
		},
		"one half set up is not there": {
			oauth: ProjectOAuthConfig{Google: google, GitHub: &ProjectOAuthGitHub{ClientID: "own-github"}},
			want:  map[string]string{oauthProviderGoogle: IntegrationSourceProject},
		},
		"one whose secret cannot be opened is not there": {
			oauth: ProjectOAuthConfig{Google: google, GitHub: &ProjectOAuthGitHub{ClientID: "own-github", ClientSecretEnc: "not-a-ciphertext"}},
			want:  map[string]string{oauthProviderGoogle: IntegrationSourceProject},
		},
		"X": {
			oauth: ProjectOAuthConfig{X: &ProjectOAuthX{ClientID: "own-x", ClientSecretEnc: encForProject(t, "own-secret")}},
			want:  map[string]string{oauthProviderX: IntegrationSourceProject},
		},
		"the server's own project": {
			project: defaultProjectID,
			want:    map[string]string{oauthProviderGoogle: IntegrationSourceHostDefault, oauthProviderX: IntegrationSourceHostDefault},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			svc := hubServiceWith(t, newFakeRepo(), hosts)
			svc.oauthResolver.withSecrets(resolverSecretsKey(), nil)
			project := tc.project
			if project == "" {
				project = otherProjectID
			}
			ctx := scopeWithOAuth(project, tc.oauth)
			got := svc.ProviderSources(ctx)
			assert.Equal(t, tc.want, got)
			for _, provider := range oauthProviderKeys {
				_, there := svc.oauthResolver.ExchangerFor(ctx, provider, "")
				_, listed := got[provider]
				assert.Equal(t, there, listed, "%s: a sign-in finds what is listed, and nothing else", provider)
			}
		})
	}

	t.Run("an app without a page of its own is nothing to warn of", func(t *testing.T) {
		t.Parallel()
		core, logs := observer.New(zap.WarnLevel)
		r := newOAuthResolver(hostConfig(defaultProjectID), hosts, zap.New(core)).withSecrets(resolverSecretsKey(), nil)
		ctx := scopeWithOAuth(otherProjectID, ProjectOAuthConfig{Google: &ProjectOAuthGoogle{NativeAudiences: []string{"app.acme.example"}}})
		assert.Empty(t, r.clientSources(ctx))
		assert.Zero(t, logs.Len())
	})
	t.Run("a call without a project has the server's", func(t *testing.T) {
		t.Parallel()
		svc := hubServiceWith(t, newFakeRepo(), hosts)
		assert.Equal(t, map[string]string{oauthProviderGoogle: IntegrationSourceHostDefault, oauthProviderX: IntegrationSourceHostDefault}, svc.ProviderSources(t.Context()))
	})
}

func TestProjectOAuthX(t *testing.T) {
	t.Parallel()
	const sealed = "sealed-x-secret"
	for name, tc := range map[string]struct {
		block string
		says  string
	}{
		"whole":                      {block: `{"client_id":"own-x","client_secret_enc":"` + sealed + `","ask_address":true}`},
		"none":                       {block: `null`},
		"a client without a secret":  {block: `{"client_id":"own-x"}`, says: "oauth.x requires"},
		"a secret without a client":  {block: `{"client_secret_enc":"` + sealed + `"}`, says: "oauth.x requires"},
		"nothing but the address":    {block: `{"ask_address":true}`, says: "oauth.x.ask_address"},
		"the address and the host's": {block: `{"source":"host_default","ask_address":true}`, says: "oauth.x.ask_address"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg, err := ParseProjectConfig(`{"oauth":{"x":` + tc.block + `}}`)
			if tc.says != "" {
				require.ErrorContains(t, err, tc.says)
				assert.NotContains(t, err.Error(), sealed)
				return
			}
			require.NoError(t, err)
			if name == "none" {
				assert.Nil(t, cfg.OAuth.X)
				return
			}
			assert.Equal(t, &ProjectOAuthX{ClientID: "own-x", ClientSecretEnc: sealed, AskAddress: true}, cfg.OAuth.X)
		})
	}
}

func TestSourceOfX(t *testing.T) {
	t.Parallel()
	setting := integrationSourceSetting{}
	for _, s := range integrationSourceSettings {
		if s.Path == "oauth.x.source" {
			setting = s
		}
	}
	require.NotEmpty(t, setting.Path, "whose client a project uses at X is one of its sources")
	for source, x := range map[string]*ProjectOAuthX{
		"":                           nil,
		IntegrationSourceProject:     {Source: IntegrationSourceProject, ClientID: "own-x", ClientSecretEnc: "sealed"},
		IntegrationSourceHostDefault: {Source: IntegrationSourceHostDefault},
		IntegrationSourceNone:        {Source: IntegrationSourceNone},
	} {
		assert.Equal(t, source, setting.Source(ProjectConfig{OAuth: ProjectOAuthConfig{X: x}}))
	}

	own := ProjectConfig{OAuth: ProjectOAuthConfig{X: &ProjectOAuthX{ClientID: "own-x", ClientSecretEnc: "sealed"}}}
	hosts := ProjectConfig{OAuth: ProjectOAuthConfig{X: &ProjectOAuthX{Source: IntegrationSourceHostDefault}}}
	err := refuseUnpermittedHostDefaults(&MemberProject{ID: otherProjectID}, own, hosts, &config.Config{DefaultProjectID: defaultProjectID})
	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Contains(t, err.Error(), "oauth.x.source", "an owner does not move to the server's client by themselves")
}
