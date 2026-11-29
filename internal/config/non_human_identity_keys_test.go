package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func nonHumanIdentityKeysConfig() *Config {
	return &Config{NonHumanIdentityKeysEnabled: true, NonHumanIdentitiesEnabled: true, RevocationMode: RevocationModeSession, JWTIssuer: "https://auth.example.test", JWTAudience: "https://api.example.test"}
}

func TestNonHumanIdentityKeysValidation(t *testing.T) {
	require.NoError(t, (&Config{}).ValidateNonHumanIdentityKeys())
	c := nonHumanIdentityKeysConfig()
	require.NoError(t, c.ValidateNonHumanIdentityKeys())
	require.Equal(t, DefaultNonHumanIdentityOAuthProtocolPerIP, c.NonHumanIdentityOAuthProtocolPerIP)
	require.Equal(t, DefaultNonHumanIdentityMachineChallengePerIP, c.NonHumanIdentityMachineChallengePerIP)
	c.NonHumanIdentityMachineChallengePerIP = -1
	require.Error(t, c.ValidateNonHumanIdentityKeys())
	c.NonHumanIdentityMachineChallengePerIP = 0
	c.NonHumanIdentityOAuthProtocolPerIP = -1
	require.Error(t, c.ValidateNonHumanIdentityKeys())
	require.Error(t, c.Validate())
}

// Non-human identity keys issue a non-human identity a token on a person's
// standing, as non-human identity OAuth does, so they need what it needs:
// turning non-human identities off stops the tokens, and a key is approved
// from a session the server can end.
func TestNonHumanIdentityKeysNeedWhatIdentityOAuthNeeds(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*Config)
		want   string
	}{
		"no audience":        {func(c *Config) { c.JWTAudience = "" }, EnvJwtAudience},
		"non-human identities off":         {func(c *Config) { c.NonHumanIdentitiesEnabled = false }, EnvNonHumanIdentitiesEnabled},
		"ttl revocation":     {func(c *Config) { c.RevocationMode = RevocationModeTTL }, EnvRevocationMode},
		"no issuer":          {func(c *Config) { c.JWTIssuer = "" }, "HTTPS origin"},
		"http issuer":        {func(c *Config) { c.JWTIssuer = "http://auth.example.test" }, "HTTPS origin"},
		"issuer with a path": {func(c *Config) { c.JWTIssuer += "/identity" }, "HTTPS origin"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := nonHumanIdentityKeysConfig()
			c.mutate(cfg)
			err := cfg.ValidateNonHumanIdentityKeys()
			require.ErrorContains(t, err, c.want)
			require.ErrorContains(t, err, EnvNonHumanIdentityKeysEnabled, "the error names the setting that needs it")
		})
	}
}

// The v5.0.0 rename of the setting must not take effect silently: a
// deployment that still sets the old variable would otherwise start with
// non-human identity keys off while its provisioning services and key holders
// keep calling. Presence is what fails, whatever the value.
func TestRemovedNonHumanIdentityKeysSettingFailsBoot(t *testing.T) {
	const removed = "GATEWAY_TEAMMATE_KEYS_ENABLED"
	for _, value := range []string{"true", "false"} {
		t.Setenv(removed, value)
		err := Load().Validate()
		require.ErrorContains(t, err, removed)
		require.ErrorContains(t, err, EnvNonHumanIdentityKeysEnabled, "the error names the replacement")
		require.ErrorContains(t, err, releaseV5, "and the release that removed it")
	}
}
