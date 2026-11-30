package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Non-human identities sign in by a signed assertion naming the issuer as its
// audience, and their sessions are read from the store, so the server will
// not boot with them on and either missing. Boot validation reports each.
func TestValidate_NonHumanIdentitiesNeedWhatTheirSignInStandsOn(t *testing.T) {
	enabled := func() *Config {
		return &Config{NonHumanIdentitiesEnabled: true, RevocationMode: RevocationModeSession, JWTIssuer: "https://auth.example.test"}
	}
	require.NoError(t, enabled().Validate())

	ttl := enabled()
	ttl.RevocationMode = RevocationModeTTL
	assert.ErrorContains(t, ttl.Validate(), "requires GATEWAY_REVOCATION_MODE=session")

	for name, issuer := range map[string]string{"empty": "", "blank": "  "} {
		c := enabled()
		c.JWTIssuer = issuer
		assert.ErrorContains(t, c.Validate(), "requires GATEWAY_JWT_ISSUER", name+" issuer")
	}

	off := &Config{RevocationMode: RevocationModeTTL}
	assert.NoError(t, off.Validate(), "with the feature off neither is asked for")
}

// A negative sign-in limit is refused, not read as "off": the limits protect
// an unauthenticated endpoint and cannot be disabled; zero takes the default.
func TestValidate_NonHumanIdentityRateLimits(t *testing.T) {
	defaulted := &Config{}
	require.NoError(t, defaulted.Validate())
	assert.Equal(t, DefaultRateLimitNonHumanIdentityPerIP, defaulted.RateLimitNonHumanIdentityPerIP)
	assert.Equal(t, DefaultRateLimitNonHumanIdentityPerIdentity, defaulted.RateLimitNonHumanIdentityPerIdentity)

	explicit := &Config{RateLimitNonHumanIdentityPerIP: 7, RateLimitNonHumanIdentityPerIdentity: 3}
	require.NoError(t, explicit.Validate())
	assert.Equal(t, 7, explicit.RateLimitNonHumanIdentityPerIP, "a configured limit is kept")
	assert.Equal(t, 3, explicit.RateLimitNonHumanIdentityPerIdentity)

	perIP := &Config{RateLimitNonHumanIdentityPerIP: -1}
	assert.ErrorContains(t, perIP.Validate(), "GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IP")
	perIdentity := &Config{RateLimitNonHumanIdentityPerIdentity: -1}
	assert.ErrorContains(t, perIdentity.Validate(), "GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IDENTITY")
}

// Delegation's own validation runs as part of boot validation, and a
// credential list that is not JSON is refused without echoing it.
func TestValidate_NonHumanIdentityDelegation(t *testing.T) {
	require.NoError(t, oauthConfig().Validate())

	c := oauthConfig()
	c.NonHumanIdentityDelegationAccessSeconds = 0
	assert.Error(t, c.Validate())

	const secret = "s3cret-not-json"
	c = oauthConfig()
	c.NonHumanIdentityDelegationResourceCredentialsJSON = secret
	_, err := c.NonHumanIdentityDelegationCredentials()
	require.ErrorContains(t, err, "invalid delegated resource credential JSON")
	assert.NotContains(t, err.Error(), secret)
}
