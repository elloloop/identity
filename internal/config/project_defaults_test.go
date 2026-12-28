package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadProjectDefaults(t *testing.T) {
	variables := map[string]string{
		"GATEWAY_PROJECT_WAYS":                        `{"allowed":["passkey"]}`,
		"GATEWAY_PROJECT_LOOK":                        `{"name":"Acme"}`,
		"GATEWAY_LOOK_OWNERS_MAY_CHOOSE_HOST_DEFAULT": "true",
		"GATEWAY_EMAIL_RELAY_SPF":                     "spf.example.com",
		"GATEWAY_EMAIL_RELAY_DKIM":                    "one=one.example.com",
		"GATEWAY_OAUTH_X_CLIENT_ID":                   "x-client",
		"GATEWAY_OAUTH_X_CLIENT_SECRET":               "x-secret",
		"GATEWAY_OAUTH_X_ASK_ADDRESS":                 "true",
	}
	type read struct {
		ways, look, spf, dkim, clientID, clientSecret string
		ownersMay, askAddress                         bool
	}
	of := func(c *Config) read {
		return read{
			c.ProjectWaysJSON, c.ProjectLookJSON, c.EmailRelaySPF, c.EmailRelayDKIM, c.XClientID, c.XClientSecret,
			c.LookOwnersMayChooseHostDefault, c.XAskAddress,
		}
	}
	for name := range variables {
		t.Setenv(name, "")
	}
	assert.Zero(t, of(Load()), "with nothing set")

	for name, value := range variables {
		t.Setenv(name, value)
	}
	cfg := Load()
	assert.Equal(t, read{
		`{"allowed":["passkey"]}`, `{"name":"Acme"}`, "spf.example.com", "one=one.example.com", "x-client", "x-secret", true, true,
	}, of(cfg))

	shown := map[string]ServerSetting{}
	for _, setting := range cfg.ServerSettings() {
		shown[setting.Name] = setting
	}
	assert.Equal(t, "x-client", shown["GATEWAY_OAUTH_X_CLIENT_ID"].Value)
	for _, name := range []string{"GATEWAY_OAUTH_X_CLIENT_SECRET", "GATEWAY_PROJECT_WAYS", "GATEWAY_PROJECT_LOOK"} {
		require.True(t, shown[name].IsSet, name)
		assert.True(t, shown[name].Redacted, name)
		assert.Empty(t, shown[name].Value, name)
	}
}
