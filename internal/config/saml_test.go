package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func baseSAMLConfig() *Config {
	c := Load()
	c.RevocationMode = RevocationModeTTL
	return c
}

func TestValidateSAML_DisabledIsAlwaysValid(t *testing.T) {
	c := baseSAMLConfig()
	c.SAMLIDPEnabled = false
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled SAML must validate: %v", err)
	}
}

func TestValidateSAML_EnabledRequiresSigningMaterial(t *testing.T) {
	c := baseSAMLConfig()
	c.SAMLIDPEnabled = true
	c.JWTIssuer = "https://id.example.test"
	if err := c.Validate(); err == nil {
		t.Fatal("enabled SAML without signing key/cert must fail")
	}
}

// The default project's identity derives from the issuer when it has no auth
// domain of its own, so an issuer that is not an HTTPS origin cannot name one.
func TestValidateSAML_EnabledRequiresHTTPSIssuerOrigin(t *testing.T) {
	for _, issuer := range []string{"http://id.example.test", "https://id.example.test/path", "id.example.test", ""} {
		t.Run(issuer, func(t *testing.T) {
			c := baseSAMLConfig()
			c.SAMLIDPEnabled = true
			c.SAMLSigningKey = "-----BEGIN-----"
			c.SAMLSigningCert = "-----BEGIN-----"
			c.JWTIssuer = issuer
			require.ErrorContains(t, c.Validate(), EnvSamlIdpEnabled+" requires "+EnvJwtIssuer)
		})
	}
}

func TestValidateSAML_EnabledHappyPath(t *testing.T) {
	c := baseSAMLConfig()
	c.SAMLIDPEnabled = true
	c.JWTIssuer = "https://id.example.test"
	c.SAMLSigningKey = "-----BEGIN-----"
	c.SAMLSigningCert = "-----BEGIN-----"
	if err := c.Validate(); err != nil {
		t.Fatalf("complete SAML config must validate: %v", err)
	}
}

// The server-wide entityID and endpoints are gone: every project's identity is
// derived from its own origin. A deployment that still sets one would
// otherwise believe it was publishing that identity, so it does not boot.
func TestRemovedSAMLIdentitySettingsFailBoot(t *testing.T) {
	for _, name := range []string{"GATEWAY_SAML_ENTITY_ID", "GATEWAY_SAML_SSO_URL", "GATEWAY_SAML_SLO_URL"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "https://idp.example.test/saml")
			err := Load().Validate()
			require.ErrorContains(t, err, name+" (removed in v6.2.0; use the project setting saml_idp.enabled")
			require.ErrorContains(t, err, "docs/UPGRADE.md")
		})
	}
}
