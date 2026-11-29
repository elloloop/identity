package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func oauthConfig() *Config {
	sum := sha256.Sum256([]byte("test-only-resource-secret"))
	return &Config{NonHumanIdentityOAuthEnabled: true, NonHumanIdentitiesEnabled: true, RevocationMode: RevocationModeSession, JWTIssuer: "https://auth.example.test", NonHumanIdentityOAuthAccessSeconds: DefaultNonHumanIdentityOAuthAccessSeconds, NonHumanIdentityOAuthConsentSeconds: DefaultNonHumanIdentityOAuthConsentSeconds, NonHumanIdentityOAuthRefreshIdleSeconds: DefaultNonHumanIdentityOAuthRefreshIdleSeconds, NonHumanIdentityOAuthResourceCredentialsJSON: fmt.Sprintf(`[{"id":"files","project_id":"project","resource":"https://files.example.test","secret_sha256":"%s"}]`, hex.EncodeToString(sum[:]))}
}

func TestNonHumanIdentityOAuthConfigFailClosed(t *testing.T) {
	require.NoError(t, (&Config{}).ValidateNonHumanIdentityOAuth())
	defaulted := oauthConfig()
	require.NoError(t, defaulted.ValidateNonHumanIdentityOAuth())
	require.Equal(t, DefaultNonHumanIdentityMachineChallengePerIP, defaulted.NonHumanIdentityMachineChallengePerIP)
	cases := map[string]func(*Config){"negative challenge budget": func(c *Config) { c.NonHumanIdentityMachineChallengePerIP = -1 }, "non-human identities off": func(c *Config) { c.NonHumanIdentitiesEnabled = false }, "ttl revocation": func(c *Config) { c.RevocationMode = RevocationModeTTL }, "missing issuer": func(c *Config) { c.JWTIssuer = "" }, "oversized issuer": func(c *Config) {
		c.JWTIssuer = "https://auth.example.test/" + strings.Repeat("x", maxNonHumanIdentityOAuthIssuerBytes)
	}, "http issuer": func(c *Config) { c.JWTIssuer = "http://auth.example.test" }, "issuer fragment": func(c *Config) { c.JWTIssuer += "#x" }, "issuer query": func(c *Config) { c.JWTIssuer += "?x=1" }, "trailing slash": func(c *Config) { c.JWTIssuer += "/" }, "missing credential": func(c *Config) { c.NonHumanIdentityOAuthResourceCredentialsJSON = "[]" }, "unknown credential field": func(c *Config) { c.NonHumanIdentityOAuthResourceCredentialsJSON = `[{"id":"files","unexpected":true}]` }, "zero access": func(c *Config) { c.NonHumanIdentityOAuthAccessSeconds = 0 }, "long access": func(c *Config) { c.NonHumanIdentityOAuthAccessSeconds = 901 }, "short grant": func(c *Config) { c.NonHumanIdentityOAuthConsentSeconds = 1 }, "long grant": func(c *Config) { c.NonHumanIdentityOAuthConsentSeconds = 31 * 24 * 60 * 60 }, "short idle": func(c *Config) { c.NonHumanIdentityOAuthRefreshIdleSeconds = 1 }, "wide idle": func(c *Config) { c.NonHumanIdentityOAuthRefreshIdleSeconds = c.NonHumanIdentityOAuthConsentSeconds + 1 }, "oversized config": func(c *Config) {
		c.NonHumanIdentityOAuthResourceCredentialsJSON = strings.Repeat("x", maxNonHumanIdentityOAuthCredentialJSONBytes+1)
	}}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) { c := oauthConfig(); mutate(c); require.Error(t, c.ValidateNonHumanIdentityOAuth()) })
	}
}

func TestNonHumanIdentityOAuthCredentialValidation(t *testing.T) {
	c := oauthConfig()
	credentials, err := c.NonHumanIdentityOAuthCredentials()
	require.NoError(t, err)
	require.Len(t, credentials, 1)
	original := c.NonHumanIdentityOAuthResourceCredentialsJSON
	for _, bad := range []string{strings.ReplaceAll(original, "https://files.example.test", "http://files.example.test"), strings.ReplaceAll(original, "https://files.example.test", "https://files.example.test/#bad"), strings.ReplaceAll(original, "project_id", "unknown"), strings.ReplaceAll(original, credentials[0].SecretSHA256, "plaintext"), original[:len(original)-1] + "," + original[1:]} {
		c.NonHumanIdentityOAuthResourceCredentialsJSON = bad
		_, err = c.NonHumanIdentityOAuthCredentials()
		require.Error(t, err)
	}
}

func TestNonHumanIdentityOAuthIssuerIsOriginOnly(t *testing.T) {
	for name, suffix := range map[string]string{
		"path prefix":    "/identity",
		"encoded path":   "/%69dentity",
		"encoded slash":  "/%2Fidentity",
		"empty query":    "?",
		"empty fragment": "#",
	} {
		t.Run(name, func(t *testing.T) {
			c := oauthConfig()
			c.JWTIssuer += suffix
			require.ErrorContains(t, c.ValidateNonHumanIdentityOAuth(), "HTTPS origin")
		})
	}
	t.Run("origin", func(t *testing.T) {
		require.NoError(t, oauthConfig().ValidateNonHumanIdentityOAuth())
	})
	t.Run("ordinary human issuer unchanged", func(t *testing.T) {
		c := oauthConfig()
		c.NonHumanIdentityOAuthEnabled = false
		c.JWTIssuer += "/identity"
		require.NoError(t, c.ValidateNonHumanIdentityOAuth())
	})
}

func TestMachineAccessRequiresExplicitDelegatedFeature(t *testing.T) {
	c := oauthConfig()
	c.NonHumanIdentityMachineEnabled = true
	require.NoError(t, c.ValidateNonHumanIdentityOAuth())
	c.NonHumanIdentityOAuthEnabled = false
	require.Error(t, c.ValidateNonHumanIdentityOAuth())
}
