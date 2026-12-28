package service

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// requireSecretNeeded asks that err is the refusal of a kept secret, and that its sentence names setting.
func requireSecretNeeded(t *testing.T, err error, setting string) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
	assert.Equal(t, refusal.ProviderSecretNeeded, refused.Reason)
	assert.Contains(t, refused.Say, setting)
	assert.ErrorIs(t, err, ErrInvalidArgument)
}

func TestAKeptClientSecretGoesOnlyWhereItWasGivenFor(t *testing.T) {
	t.Parallel()
	const tenant = "11111111-1111-1111-1111-111111111111"
	for _, tc := range []struct {
		provider, stored string
		// moves are the changes that send the secret somewhere else, by the setting that says so.
		moves map[string]string
		// stays is a change that does not.
		stays string
	}{
		{
			provider: oauthProviderGoogle,
			stored:   `"client_id":"a","token_url":"https://idp.example.com/token"`,
			moves: map[string]string{
				"client_id":         `"client_id":"b","token_url":"https://idp.example.com/token"`,
				"issuer":            `"client_id":"a","token_url":"https://idp.example.com/token","issuer":"https://other.example.com"`,
				"authorization_url": `"client_id":"a","token_url":"https://idp.example.com/token","authorization_url":"https://other.example.com/a"`,
				"token_url":         `"client_id":"a","token_url":"https://other.example.com/token"`,
				"jwks_url":          `"client_id":"a","token_url":"https://idp.example.com/token","jwks_url":"https://other.example.com/keys"`,
			},
			stays: `"client_id":"a","token_url":"https://idp.example.com/token","prompt":"consent","native_audiences":["app"]`,
		},
		{
			provider: oauthProviderMicrosoft,
			stored:   `"client_id":"a"`,
			moves: map[string]string{
				"client_id":     `"client_id":"b"`,
				"tenant_id":     `"client_id":"a","tenant_id":"` + tenant + `"`,
				"issuer_format": `"client_id":"a","issuer_format":"https://other.example.com/%s/v2.0"`,
			},
			stays: `"client_id":"a","allowed_tenants":["` + tenant + `"]`,
		},
		{
			provider: oauthProviderGitHub,
			stored:   `"client_id":"a"`,
			moves: map[string]string{
				"client_id":         `"client_id":"b"`,
				"authorization_url": `"client_id":"a","authorization_url":"https://other.example.com/a"`,
				"token_url":         `"client_id":"a","token_url":"https://other.example.com/t"`,
				"user_url":          `"client_id":"a","user_url":"https://other.example.com/u"`,
				"user_mail_url":     `"client_id":"a","user_mail_url":"https://other.example.com/m"`,
			},
			stays: `"client_id":"a","token_url":""`,
		},
		{
			provider: oauthProviderOIDC,
			stored:   `"client_id":"a","issuer":"https://idp.example.com"`,
			moves: map[string]string{
				"client_id":     `"client_id":"b","issuer":"https://idp.example.com"`,
				"issuer":        `"client_id":"a","issuer":"https://other.example.com"`,
				"discovery_url": `"client_id":"a","issuer":"https://idp.example.com","discovery_url":"https://other.example.com/d"`,
			},
			stays: `"client_id":"a","issuer":"https://idp.example.com","scopes":"openid email"`,
		},
		{
			provider: oauthProviderX,
			stored:   `"client_id":"a"`,
			moves:    map[string]string{"client_id": `"client_id":"b"`},
			stays:    `"client_id":"a","ask_address":true`,
		},
	} {
		config := func(settings string) string { return `{"oauth":{"` + tc.provider + `":{` + settings + `}}}` }
		current := config(tc.stored + `,"client_secret_enc":"kept"`)
		for setting, moved := range tc.moves {
			t.Run(tc.provider+" "+setting, func(t *testing.T) {
				t.Parallel()
				_, err := replacementConfig(nil, current, config(moved))
				requireSecretNeeded(t, err, setting)

				next, err := replacementConfig(nil, current, config(moved+`,"client_secret_enc":"given"`))
				require.NoError(t, err, "a secret that comes with the change")
				assert.Contains(t, next, `"client_secret_enc":"given"`)
			})
		}
		t.Run(tc.provider+" and what says nothing of the place", func(t *testing.T) {
			t.Parallel()
			next, err := replacementConfig(nil, current, config(tc.stays))
			require.NoError(t, err)
			assert.Contains(t, next, `"client_secret_enc":"kept"`)
		})
	}
	assert.Len(t, secretSentBy, len(oauthProviderKeys)-1, "every provider but Apple is sent a secret")
}

// Apple's key signs and is given to nobody, so it stays through every change.
func TestAKeptAppleKeyStays(t *testing.T) {
	t.Parallel()
	next, err := replacementConfig(nil,
		`{"oauth":{"apple":{"client_id":"a","team_id":"T","key_id":"K","private_key_enc":"kept"}}}`,
		`{"oauth":{"apple":{"client_id":"b","team_id":"T","key_id":"K2"}}}`)
	require.NoError(t, err)
	assert.Contains(t, next, `"private_key_enc":"kept"`)
}

func TestTheSecretOfAHostsClientGoesOnlyWhereItWasGivenFor(t *testing.T) {
	t.Parallel()
	const hosts = `"hosts":{"auth.acme.example":{"google":{"client_id":"h","client_secret_enc":"kept"}}}`
	const written = `"hosts":{"auth.acme.example":{"google":{"client_id":"h"}}}`
	const clients = `oauth.hosts["auth.acme.example"].google`
	for name, tc := range map[string]struct {
		current, next string
		refused       string
	}{
		"another client": {
			current: `{"oauth":{` + hosts + `}}`,
			next:    `{"oauth":{"hosts":{"auth.acme.example":{"google":{"client_id":"other"}}}}}`,
			refused: "client_id",
		},
		"another address of the provider": {
			current: `{"oauth":{"google":{"client_id":"a","client_secret_enc":"base"},` + hosts + `}}`,
			next:    `{"oauth":{"google":{"client_id":"a","client_secret_enc":"new","token_url":"https://other.example.com/t"},` + written + `}}`,
			refused: "oauth.google.token_url",
		},
		"an address of a provider that was not there": {
			current: `{"oauth":{` + hosts + `}}`,
			next:    `{"oauth":{"google":{"client_id":"a","client_secret_enc":"new","token_url":"https://other.example.com/t"},` + written + `}}`,
			refused: "oauth.google.token_url",
		},
		"another client of the provider": {
			current: `{"oauth":{"google":{"client_id":"a","client_secret_enc":"base"},` + hosts + `}}`,
			next:    `{"oauth":{"google":{"client_id":"b","client_secret_enc":"new"},` + written + `}}`,
		},
		"a provider that goes": {
			current: `{"oauth":{"google":{"client_id":"a","client_secret_enc":"base","token_url":"https://idp.example.com/t"},` + hosts + `}}`,
			next:    `{"oauth":{` + written + `}}`,
		},
		"another address with a new secret for the host": {
			current: `{"oauth":{"google":{"client_id":"a","client_secret_enc":"base"},` + hosts + `}}`,
			next: `{"oauth":{"google":{"client_id":"a","client_secret_enc":"new","token_url":"https://other.example.com/t"},` +
				`"hosts":{"auth.acme.example":{"google":{"client_id":"other","client_secret_enc":"new-too"}}}}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := replacementConfig(nil, tc.current, tc.next)
			if tc.refused == "" {
				require.NoError(t, err)
				return
			}
			requireSecretNeeded(t, err, tc.refused)
			requireSecretNeeded(t, err, clients)
		})
	}
}

// The calls that take a secret hold a change that leaves it out to the same rule, and store nothing.
func TestTheCallsThatTakeASecretAskForItAgain(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()
	projectID := seedOAuthProject(t, f)
	provider := func(in ProjectOAuthProviderInput) error {
		_, err := f.svc.AdminSetProjectOAuthProvider(asOperator(ctx), projectID, &in)
		return err
	}
	client := func(in ProjectOAuthHostClientInput) error {
		_, err := f.svc.AdminSetProjectOAuthHostClient(asOperator(ctx), projectID, &in)
		return err
	}
	const elsewhere = "https://other.example.com/t"
	require.NoError(t, provider(ProjectOAuthProviderInput{Provider: oauthProviderGoogle, ClientID: "a", ClientSecret: "first"}))
	stored, _ := storedOAuth(t, f, projectID)

	requireSecretNeeded(t, provider(ProjectOAuthProviderInput{Provider: oauthProviderGoogle, ClientID: "a", GoogleTokenURL: elsewhere}), "token_url")
	requireSecretNeeded(t, provider(ProjectOAuthProviderInput{Provider: oauthProviderGoogle, ClientID: "b"}), "client_id")
	after, _ := storedOAuth(t, f, projectID)
	assert.JSONEq(t, stored, after)

	require.NoError(t, client(ProjectOAuthHostClientInput{Provider: oauthProviderGoogle, CallbackHost: hostB, ClientID: "h", ClientSecret: "second"}))
	requireSecretNeeded(t, client(ProjectOAuthHostClientInput{Provider: oauthProviderGoogle, CallbackHost: hostB, ClientID: "other"}), "client_id")

	moved := ProjectOAuthProviderInput{Provider: oauthProviderGoogle, ClientID: "a", ClientSecret: "third", GoogleTokenURL: elsewhere}
	requireSecretNeeded(t, provider(moved), hostB)
	require.NoError(t, f.svc.AdminDeleteProjectOAuthProvider(asOperator(ctx), projectID, oauthProviderGoogle))
	requireSecretNeeded(t, provider(moved), hostB)
	require.NoError(t, f.svc.AdminDeleteProjectOAuthHostClient(asOperator(ctx), projectID, oauthProviderGoogle, hostB))
	require.NoError(t, provider(moved))
	after, _ = storedOAuth(t, f, projectID)
	assert.True(t, strings.Contains(after, elsewhere))
}

// The key of an identity check is refused with the same reason as a client secret.
func TestTheKeyOfAnIdentityCheckIsAskedForAgain(t *testing.T) {
	t.Parallel()
	config := func(endpoint, key string) string {
		return `{"idv":{"source":"project","provider":"azure","azure":{"endpoint":"` + endpoint + `"` + key + `}}}`
	}
	_, err := replacementConfig(nil, config(idvEndpoint, `,"key_enc":"kept"`), config("https://other-face.cognitiveservices.azure.com", ""))
	requireSecretNeeded(t, err, "idv.azure.endpoint")
}
