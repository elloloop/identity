package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func teammateKeysConfig() *Config {
	return &Config{TeammateKeysEnabled: true, AgentsEnabled: true, RevocationMode: RevocationModeSession, JWTIssuer: "https://auth.example.test", JWTAudience: "https://api.example.test"}
}

func TestTeammateKeysValidation(t *testing.T) {
	require.NoError(t, (&Config{}).ValidateTeammateKeys())
	c := teammateKeysConfig()
	require.NoError(t, c.ValidateTeammateKeys())
	require.Equal(t, DefaultAgentOAuthProtocolPerIP, c.AgentOAuthProtocolPerIP)
	require.Equal(t, DefaultAgentMachineChallengePerIP, c.AgentMachineChallengePerIP)
	c.AgentMachineChallengePerIP = -1
	require.Error(t, c.ValidateTeammateKeys())
	c.AgentMachineChallengePerIP = 0
	c.AgentOAuthProtocolPerIP = -1
	require.Error(t, c.ValidateTeammateKeys())
	require.Error(t, c.Validate())
}

// Teammate keys issue an agent a token on a person's standing, as agent
// OAuth does, so they need what it needs: turning agents off stops the
// tokens, and a hire is granted from a session the server can end.
func TestTeammateKeysNeedWhatAgentOAuthNeeds(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*Config)
		want   string
	}{
		"no audience":        {func(c *Config) { c.JWTAudience = "" }, EnvJwtAudience},
		"agents off":         {func(c *Config) { c.AgentsEnabled = false }, EnvAgentsEnabled},
		"ttl revocation":     {func(c *Config) { c.RevocationMode = RevocationModeTTL }, EnvRevocationMode},
		"no issuer":          {func(c *Config) { c.JWTIssuer = "" }, "HTTPS origin"},
		"http issuer":        {func(c *Config) { c.JWTIssuer = "http://auth.example.test" }, "HTTPS origin"},
		"issuer with a path": {func(c *Config) { c.JWTIssuer += "/identity" }, "HTTPS origin"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := teammateKeysConfig()
			c.mutate(cfg)
			err := cfg.ValidateTeammateKeys()
			require.ErrorContains(t, err, c.want)
			require.ErrorContains(t, err, EnvTeammateKeysEnabled, "the error names the setting that needs it")
		})
	}
}
