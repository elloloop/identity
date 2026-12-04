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
	return &Config{NonHumanIdentityDelegationEnabled: true, NonHumanIdentitiesEnabled: true, RevocationMode: RevocationModeSession, JWTIssuer: "https://auth.example.test", NonHumanIdentityDelegationAccessSeconds: DefaultNonHumanIdentityDelegationAccessSeconds, NonHumanIdentityDelegationConsentSeconds: DefaultNonHumanIdentityDelegationConsentSeconds, NonHumanIdentityDelegationRefreshIdleSeconds: DefaultNonHumanIdentityDelegationRefreshIdleSeconds, NonHumanIdentityDelegationResourceCredentialsJSON: fmt.Sprintf(`[{"id":"files","project_id":"project","resource":"https://files.example.test","secret_sha256":"%s"}]`, hex.EncodeToString(sum[:]))}
}

func TestNonHumanIdentityDelegationConfigFailClosed(t *testing.T) {
	require.NoError(t, (&Config{}).ValidateNonHumanIdentityDelegation())
	defaulted := oauthConfig()
	require.NoError(t, defaulted.ValidateNonHumanIdentityDelegation())
	require.Equal(t, DefaultNonHumanIdentityDelegationProtocolPerIP, defaulted.NonHumanIdentityDelegationProtocolPerIP)
	require.Equal(t, DefaultNonHumanIdentityDelegationIntrospectionPerIP, defaulted.NonHumanIdentityDelegationIntrospectionPerIP)
	cases := map[string]func(*Config){"negative protocol budget": func(c *Config) { c.NonHumanIdentityDelegationProtocolPerIP = -1 }, "negative introspection budget": func(c *Config) { c.NonHumanIdentityDelegationIntrospectionPerIP = -1 }, "non-human identities off": func(c *Config) { c.NonHumanIdentitiesEnabled = false }, "ttl revocation": func(c *Config) { c.RevocationMode = RevocationModeTTL }, "missing issuer": func(c *Config) { c.JWTIssuer = "" }, "oversized issuer": func(c *Config) {
		c.JWTIssuer = "https://auth.example.test/" + strings.Repeat("x", maxIssuerBytes)
	}, "http issuer": func(c *Config) { c.JWTIssuer = "http://auth.example.test" }, "issuer fragment": func(c *Config) { c.JWTIssuer += "#x" }, "issuer query": func(c *Config) { c.JWTIssuer += "?x=1" }, "trailing slash": func(c *Config) { c.JWTIssuer += "/" }, "zero access": func(c *Config) { c.NonHumanIdentityDelegationAccessSeconds = 0 }, "long access": func(c *Config) { c.NonHumanIdentityDelegationAccessSeconds = 901 }, "short grant": func(c *Config) { c.NonHumanIdentityDelegationConsentSeconds = 1 }, "long grant": func(c *Config) { c.NonHumanIdentityDelegationConsentSeconds = 31 * 24 * 60 * 60 }, "short idle": func(c *Config) { c.NonHumanIdentityDelegationRefreshIdleSeconds = 1 }, "wide idle": func(c *Config) {
		c.NonHumanIdentityDelegationRefreshIdleSeconds = c.NonHumanIdentityDelegationConsentSeconds + 1
	}}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := oauthConfig()
			mutate(c)
			require.Error(t, c.ValidateNonHumanIdentityDelegation())
		})
	}
}

func TestNonHumanIdentityDelegationCredentialValidation(t *testing.T) {
	c := oauthConfig()
	credentials, err := c.NonHumanIdentityDelegationCredentials()
	require.NoError(t, err)
	require.Len(t, credentials, 1)
	original := c.NonHumanIdentityDelegationResourceCredentialsJSON
	for _, bad := range []string{strings.ReplaceAll(original, "https://files.example.test", "http://files.example.test"), strings.ReplaceAll(original, "https://files.example.test", "https://files.example.test/#bad"), strings.ReplaceAll(original, "project_id", "unknown"), strings.ReplaceAll(original, credentials[0].SecretSHA256, "plaintext"), original[:len(original)-1] + "," + original[1:]} {
		c.NonHumanIdentityDelegationResourceCredentialsJSON = bad
		_, err = c.NonHumanIdentityDelegationCredentials()
		require.Error(t, err)
	}
}

// Resource servers are registered per project, so the server needs none in
// its environment: unset, blank or an empty list is none.
func TestNonHumanIdentityDelegationCredentialsMayBeNone(t *testing.T) {
	for _, value := range []string{"", "  ", "[]"} {
		c := oauthConfig()
		c.NonHumanIdentityDelegationResourceCredentialsJSON = value
		credentials, err := c.NonHumanIdentityDelegationCredentials()
		require.NoError(t, err, "%q", value)
		require.Empty(t, credentials, "%q", value)
		require.NoError(t, c.ValidateNonHumanIdentityDelegation(), "%q", value)
	}
}

// The resource credentials are parsed where they are used, not by the
// configuration's validation: with a control plane they are read only until
// they have been imported, and a stale value must not stop the server.
func TestNonHumanIdentityDelegationValidationLeavesTheCredentialsToTheirUse(t *testing.T) {
	for name, value := range map[string]string{
		"unknown credential field": `[{"id":"files","unexpected":true}]`,
		"oversized config":         strings.Repeat("x", maxNonHumanIdentityDelegationCredentialJSONBytes+1),
		"not json":                 "not json",
	} {
		t.Run(name, func(t *testing.T) {
			c := oauthConfig()
			c.NonHumanIdentityDelegationResourceCredentialsJSON = value
			require.NoError(t, c.ValidateNonHumanIdentityDelegation())
			_, err := c.NonHumanIdentityDelegationCredentials()
			require.Error(t, err)
		})
	}
}

func TestNonHumanIdentityDelegationResourceAndIDRules(t *testing.T) {
	for resource, want := range map[string]bool{
		"https://files.example.test":       true,
		"https://files.example.test/api":   true,
		"urn:example:files":                true,
		"http://files.example.test":        false,
		"https://files.example.test/#frag": false,
		"https://user@files.example.test":  false,
		"https://":                         false,
		"urn:":                             false,
		"files.example.test":               false,
		"urn:example:a b":                  false,
		"urn:example:a\tb":                 false,
		"urn:example:\u202eb":              false,
		"urn:" + strings.Repeat("a", MaxNonHumanIdentityDelegationResourceBytes-len("urn:")):   true,
		"urn:" + strings.Repeat("a", MaxNonHumanIdentityDelegationResourceBytes-len("urn:")+1): false,
	} {
		require.Equal(t, want, ValidNonHumanIdentityDelegationResource(resource), resource)
	}
	for id, want := range map[string]bool{
		"files": true, "": false, "a:b": false, "a b": false, "a\x01": false,
		strings.Repeat("x", maxNonHumanIdentityDelegationCredentialIDBytes):   true,
		strings.Repeat("x", maxNonHumanIdentityDelegationCredentialIDBytes+1): false,
	} {
		require.Equal(t, want, ValidNonHumanIdentityDelegationCredentialID(id), "%q", id)
	}
}

func TestNonHumanIdentityDelegationIssuerIsOriginOnly(t *testing.T) {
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
			require.ErrorContains(t, c.ValidateNonHumanIdentityDelegation(), "HTTPS origin")
		})
	}
	t.Run("origin", func(t *testing.T) {
		require.NoError(t, oauthConfig().ValidateNonHumanIdentityDelegation())
	})
	t.Run("ordinary human issuer unchanged", func(t *testing.T) {
		c := oauthConfig()
		c.NonHumanIdentityDelegationEnabled = false
		c.JWTIssuer += "/identity"
		require.NoError(t, c.ValidateNonHumanIdentityDelegation())
	})
}

// A deployment that still sets a setting of machine registration, which v6.0.0
// removed, does not boot: it would otherwise start believing machines are
// served. Presence fails, whatever the value.
func TestRemovedMachineRegistrationSettingsFailBoot(t *testing.T) {
	for name, value := range map[string]string{"GATEWAY_AGENT_MACHINE_ENABLED": "false", "GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP": "60"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			err := Load().Validate()
			require.ErrorContains(t, err, name+" (removed in v6.0.0; use GATEWAY_NON_HUMAN_IDENTITIES_ENABLED)")
			require.ErrorContains(t, err, "docs/UPGRADE.md")
		})
	}
}

// v6.0.0 renamed the switch of the accounts that are not a human's and the seven settings of
// delegated access, and turned the per-owner cap into a project setting. A
// deployment that still sets the old name would otherwise boot with the
// feature off, or with its protocol budgets at their defaults, and nothing
// to say so; each now fails boot, naming what replaces it.
func TestRenamedV5VariablesFailBootNamingTheirReplacement(t *testing.T) {
	for name, replacement := range map[string]string{
		"GATEWAY_AGENTS_ENABLED":                        "GATEWAY_NON_HUMAN_IDENTITIES_ENABLED",
		"GATEWAY_AGENTS_MAX_PER_OWNER":                  "the project setting non_human_identities.max_per_owner",
		"GATEWAY_AGENT_OAUTH_ENABLED":                   "GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ENABLED",
		"GATEWAY_AGENT_OAUTH_ACCESS_SECONDS":            "GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_ACCESS_SECONDS",
		"GATEWAY_AGENT_OAUTH_CONSENT_SECONDS":           "GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_CONSENT_SECONDS",
		"GATEWAY_AGENT_OAUTH_REFRESH_IDLE_SECONDS":      "GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_REFRESH_IDLE_SECONDS",
		"GATEWAY_AGENT_OAUTH_RESOURCE_CREDENTIALS_JSON": "GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON",
		"GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP":           "GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_PROTOCOL_PER_IP",
		"GATEWAY_AGENT_OAUTH_INTROSPECTION_PER_IP":      "GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_INTROSPECTION_PER_IP",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "1")
			err := Load().Validate()
			require.ErrorContains(t, err, name+" (removed in v6.0.0; use "+replacement+")")
			require.ErrorContains(t, err, "docs/UPGRADE.md")
		})
	}
}
