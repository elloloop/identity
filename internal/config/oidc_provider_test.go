package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func oidcProviderConfig() *Config {
	return &Config{OIDCProviderEnabled: true, RevocationMode: RevocationModeSession, JWTIssuer: "https://id.example.test", JWTAudience: "https://api.example.test", JWTRequireAudience: true}
}

func TestValidateOIDCProvider_FailsClosed(t *testing.T) {
	require.NoError(t, (&Config{}).ValidateOIDCProvider(), "off needs nothing")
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
	} {
		c := oidcProviderConfig()
		mutate(c)
		require.Error(t, c.ValidateOIDCProvider(), name)
		require.Error(t, validated(c), "%s: Validate runs it", name)
	}
}

func TestTheIssuerIsAnOriginOnly(t *testing.T) {
	const origin = "https://auth.example.test"
	require.NoError(t, (&Config{JWTIssuer: origin}).requireHTTPSIssuerOrigin("FEATURE"))
	for name, issuer := range map[string]string{
		"none":            "",
		"not HTTPS":       "http://auth.example.test",
		"a path":          origin + "/identity",
		"an encoded path": origin + "/%69dentity",
		"encoded slash":   origin + "/%2Fidentity",
		"trailing slash":  origin + "/",
		"empty query":     origin + "?",
		"a query":         origin + "?x=1",
		"empty fragment":  origin + "#",
		"too long":        "https://" + strings.Repeat("x", maxIssuerBytes),
	} {
		t.Run(name, func(t *testing.T) {
			err := (&Config{JWTIssuer: issuer}).requireHTTPSIssuerOrigin("FEATURE")
			require.ErrorContains(t, err, "FEATURE requires")
			require.ErrorContains(t, err, "HTTPS origin")
		})
	}
}
