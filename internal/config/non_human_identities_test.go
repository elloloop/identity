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
	require.NoError(t, validated(enabled()))

	ttl := enabled()
	ttl.RevocationMode = RevocationModeTTL
	assert.ErrorContains(t, validated(ttl), "requires GATEWAY_REVOCATION_MODE=session")

	for name, issuer := range map[string]string{"empty": "", "blank": "  "} {
		c := enabled()
		c.JWTIssuer = issuer
		assert.ErrorContains(t, validated(c), "requires GATEWAY_JWT_ISSUER", name+" issuer")
	}

	off := &Config{RevocationMode: RevocationModeTTL}
	assert.NoError(t, validated(off), "with the feature off neither is asked for")
}

// A negative sign-in limit is refused, not read as "off": the limits protect
// an unauthenticated endpoint and cannot be disabled; zero takes the default.
func TestValidate_NonHumanIdentityRateLimits(t *testing.T) {
	defaulted := &Config{}
	require.NoError(t, validated(defaulted))
	assert.Equal(t, DefaultRateLimitNonHumanIdentityPerIP, defaulted.RateLimitNonHumanIdentityPerIP)
	assert.Equal(t, DefaultRateLimitNonHumanIdentityPerIdentity, defaulted.RateLimitNonHumanIdentityPerIdentity)

	explicit := &Config{RateLimitNonHumanIdentityPerIP: 7, RateLimitNonHumanIdentityPerIdentity: 3}
	require.NoError(t, validated(explicit))
	assert.Equal(t, 7, explicit.RateLimitNonHumanIdentityPerIP, "a configured limit is kept")
	assert.Equal(t, 3, explicit.RateLimitNonHumanIdentityPerIdentity)

	perIP := &Config{RateLimitNonHumanIdentityPerIP: -1}
	assert.ErrorContains(t, validated(perIP), "GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IP")
	perIdentity := &Config{RateLimitNonHumanIdentityPerIdentity: -1}
	assert.ErrorContains(t, validated(perIdentity), "GATEWAY_RATE_LIMIT_NON_HUMAN_IDENTITY_PER_IDENTITY")
}
