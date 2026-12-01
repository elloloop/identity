package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func oidcProviderConfig() *Config {
	return &Config{OIDCProviderEnabled: true, RevocationMode: RevocationModeSession, JWTIssuer: "https://id.example.test", JWTAudience: "https://api.example.test", JWTRequireAudience: true}
}

func TestValidateOIDCProvider_FailsClosed(t *testing.T) {
	require.NoError(t, (&Config{}).ValidateOIDCProvider(), "off needs nothing")
	require.NoError(t, (&Config{RepoDriver: "memory"}).ValidateOIDCProvider(), "off needs no driver")
	explicit := oidcProviderConfig()
	explicit.RepoDriver = "postgres"
	require.NoError(t, explicit.ValidateOIDCProvider())

	defaulted := oidcProviderConfig()
	require.NoError(t, defaulted.ValidateOIDCProvider())
	require.Equal(t, DefaultOIDCProviderPerIP, defaulted.OIDCProviderPerIP)
	require.Equal(t, DefaultOIDCProviderTokenPerIP, defaulted.OIDCProviderTokenPerIP)

	for name, mutate := range map[string]func(*Config){
		"ttl revocation":         func(c *Config) { c.RevocationMode = RevocationModeTTL },
		"no issuer":              func(c *Config) { c.JWTIssuer = "" },
		"http issuer":            func(c *Config) { c.JWTIssuer = "http://id.example.test" },
		"issuer with a path":     func(c *Config) { c.JWTIssuer = "https://id.example.test/tenant" },
		"trailing slash":         func(c *Config) { c.JWTIssuer = "https://id.example.test/" },
		"issuer with a query":    func(c *Config) { c.JWTIssuer = "https://id.example.test?x=1" },
		"issuer with a fragment": func(c *Config) { c.JWTIssuer = "https://id.example.test#x" },
		"negative budget":        func(c *Config) { c.OIDCProviderPerIP = -1 },
		"negative token budget":  func(c *Config) { c.OIDCProviderTokenPerIP = -1 },
		"no audience":            func(c *Config) { c.JWTAudience = "" },
		"audience not required":  func(c *Config) { c.JWTRequireAudience = false },
		"client-shaped audience": func(c *Config) { c.JWTAudience = OIDCClientIDPrefix + "x" },
		"the provider's issuer":  func(c *Config) { c.JWTIssuer = "https://id.example.test/oidc" },
		"memory driver":          func(c *Config) { c.RepoDriver = "memory" },
		"sqlite driver":          func(c *Config) { c.RepoDriver = "sqlite" },
	} {
		c := oidcProviderConfig()
		mutate(c)
		require.Error(t, c.ValidateOIDCProvider(), name)
		require.Error(t, c.Validate(), "%s: Validate runs it", name)
	}
}
