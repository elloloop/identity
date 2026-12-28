package service

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/oauth"
)

// A project signs people in with X through a client of its own, or through the server's where its source says so. Its
// secret is shown to nobody.
func TestAProjectSetsUpX(t *testing.T) {
	t.Parallel()
	const secret = "x-top-secret"
	hosts := oauth.NewRegistry()
	hosts.Register("x", oauth.NewX(oauth.XConfig{ClientID: "host-x", ClientSecret: "host-x-secret"}))
	servers := map[string]*OAuthResolver{
		"with a client":    newOAuthResolver(hostConfig(defaultProjectID), hosts, nil).withSecrets(resolverSecretsKey(), nil),
		"without a client": newOAuthResolver(hostConfig(defaultProjectID), oauth.NewRegistry(), nil).withSecrets(resolverSecretsKey(), nil),
	}
	stored := func(t *testing.T, block map[string]any) string {
		t.Helper()
		config, err := json.Marshal(map[string]any{"oauth": map[string]any{"x": block}})
		require.NoError(t, err)
		return string(config)
	}
	own := map[string]any{
		"source": IntegrationSourceProject, "client_id": "own-x", "client_secret_enc": encForProject(t, secret), "ask_address": true,
	}
	hosted := map[string]any{"source": IntegrationSourceHostDefault}

	for _, tc := range []struct {
		name, server  string
		config        string
		own, borrowed []string
	}{
		{name: "a client of its own", server: "with a client", config: stored(t, own), own: []string{"x"}},
		{name: "a client of its own at a server without one", server: "without a client", config: stored(t, own), own: []string{"x"}},
		{name: "the server's", server: "with a client", config: stored(t, hosted), borrowed: []string{"x"}},
		{name: "the server's, which has none", server: "without a client", config: stored(t, hosted)},
		{name: "neither", server: "with a client", config: `{}`},
		{name: "turned off", server: "with a client", config: stored(t, map[string]any{"source": IntegrationSourceNone})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := ParseProjectConfig(tc.config)
			require.NoError(t, err)
			ctx := scopeWithOAuth(otherProjectID, cfg.OAuth)
			gotOwn, gotBorrowed := servers[tc.server].providersFor(ctx)
			assert.Equal(t, tc.own, gotOwn)
			assert.Equal(t, tc.borrowed, gotBorrowed)
			_, there := servers[tc.server].exchangerFor(ctx, "x", "")
			assert.Equal(t, len(tc.own)+len(tc.borrowed) > 0, there, "what is offered can be used, and nothing else")
		})
	}

	t.Run("the list shows the client and never the secret", func(t *testing.T) {
		t.Parallel()
		f := newAdminFixture()
		projectID := seedOAuthProject(t, f)
		seedProjectConfig(t, f, projectID, stored(t, own))
		providers, _, err := f.svc.AdminListProjectOAuthProviders(asOperator(t.Context()), projectID)
		require.NoError(t, err)
		require.Len(t, providers, 1)
		assert.Equal(t, "x", providers[0].Provider)
		assert.Equal(t, IntegrationSourceProject, providers[0].Source)
		assert.Equal(t, "own-x", providers[0].ClientID)
		assert.True(t, providers[0].HasClientSecret)
		shown, err := json.Marshal(providers[0])
		require.NoError(t, err)
		assert.NotContains(t, string(shown), secret)
		assert.NotContains(t, string(shown), own["client_secret_enc"])
	})

	for _, tc := range []struct {
		name  string
		block map[string]any
		says  string
	}{
		{name: "the address asked for without a client", block: map[string]any{"ask_address": true}, says: "ask_address"},
		{name: "the address asked for with the server's client", block: map[string]any{"source": IntegrationSourceHostDefault, "ask_address": true}, says: "ask_address"},
		{name: "the address asked for with the server's client, beside one of its own", block: map[string]any{
			"source": IntegrationSourceHostDefault, "client_id": "own-x", "client_secret_enc": own["client_secret_enc"], "ask_address": true,
		}, says: "ask_address"},
		{name: "a client without a secret", block: map[string]any{"source": IntegrationSourceProject, "client_id": "own-x"}, says: "oauth.x"},
		{name: "a secret without a client", block: map[string]any{"source": IntegrationSourceProject, "client_secret_enc": own["client_secret_enc"]}, says: "oauth.x"},
	} {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateProjectConfigJSON(nil, stored(t, tc.block))
			require.ErrorIs(t, err, ErrInvalidArgument)
			assert.Contains(t, err.Error(), tc.says)
		})
	}
	t.Run("taken as it is stored", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, validateProjectConfigJSON(nil, stored(t, own)))
		require.NoError(t, validateProjectConfigJSON(nil, stored(t, hosted)))
	})
}

// Whether X is asked for the address is what the operator last said, for the project's own client alone.
func TestTheOperatorSaysWhetherXIsAskedForTheAddress(t *testing.T) {
	t.Parallel()
	own := ProjectOAuthProviderInput{Provider: oauthProviderX, ClientID: "own-x", ClientSecret: "x-top-secret", AskAddress: true}

	t.Run("stored, listed and taken back", func(t *testing.T) {
		t.Parallel()
		f := newAdminFixture()
		projectID := seedOAuthProject(t, f)
		asks := func(in ProjectOAuthProviderInput) (answered, listed, stored bool) {
			t.Helper()
			view, err := f.svc.AdminSetProjectOAuthProvider(asOperator(t.Context()), projectID, &in)
			require.NoError(t, err)
			providers, _, err := f.svc.AdminListProjectOAuthProviders(asOperator(t.Context()), projectID)
			require.NoError(t, err)
			require.Len(t, providers, 1)
			text, _, err := f.projects.GetProjectConfig(t.Context(), projectID)
			require.NoError(t, err)
			cfg, err := ParseProjectConfig(text)
			require.NoError(t, err)
			require.NotEmpty(t, cfg.OAuth.X.ClientSecretEnc)
			return view.AskAddress, providers[0].AskAddress, cfg.OAuth.X.AskAddress
		}

		answered, listed, stored := asks(own)
		assert.True(t, answered)
		assert.True(t, listed)
		assert.True(t, stored)

		// A Set replaces the block, but for a secret that is not given again.
		answered, listed, stored = asks(ProjectOAuthProviderInput{Provider: oauthProviderX, ClientID: "own-x"})
		assert.False(t, answered)
		assert.False(t, listed)
		assert.False(t, stored)
	})

	for _, tc := range []struct {
		name string
		in   ProjectOAuthProviderInput
		says string
	}{
		{name: "of another provider", in: ProjectOAuthProviderInput{Provider: oauthProviderGoogle, ClientID: "c", ClientSecret: "s", AskAddress: true}, says: "oauth.google does not support ask_address"},
		{name: "of another provider without a client", in: ProjectOAuthProviderInput{Provider: oauthProviderGitHub, Source: IntegrationSourceNone, AskAddress: true}, says: "oauth.github does not support ask_address"},
		{name: "without a client", in: ProjectOAuthProviderInput{Provider: oauthProviderX, AskAddress: true}, says: "oauth.x.ask_address"},
		{name: "with the server's client", in: ProjectOAuthProviderInput{Provider: oauthProviderX, Source: IntegrationSourceHostDefault, AskAddress: true}, says: "oauth.x.ask_address"},
		{name: "with the server's client beside one of its own", in: ProjectOAuthProviderInput{
			Provider: oauthProviderX, Source: IntegrationSourceHostDefault, ClientID: "own-x", ClientSecret: "s", AskAddress: true,
		}, says: "oauth.x.ask_address"},
	} {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			t.Parallel()
			f := newAdminFixture()
			projectID := seedOAuthProject(t, f)
			_, err := f.svc.AdminSetProjectOAuthProvider(asOperator(t.Context()), projectID, &tc.in)
			require.ErrorIs(t, err, ErrInvalidArgument)
			assert.Contains(t, err.Error(), tc.says)
			stored, _, err := f.projects.GetProjectConfig(t.Context(), projectID)
			require.NoError(t, err)
			assert.NotContains(t, stored, "ask_address")
		})
	}
}
