package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// ── mode=ttl (default) ─────────────────────────────────────────────────

// ── RefreshToken account-status re-check ───────────────────────────────

// ── mode=session opt-in ────────────────────────────────────────────────

func TestConfig_Validate_TTLCapEnforced(t *testing.T) {
	cfg := testConfig()
	cfg.JWTExpirySeconds = 1800 // 30 minutes
	cfg.RevocationMode = config.RevocationModeTTL
	err := cfg.Validate()
	require.Error(t, err, "Validate must reject 30-minute access tokens in mode=ttl")
	assert.Contains(t, err.Error(), "GATEWAY_JWT_EXPIRY_SECONDS")
}

func TestConfig_Validate_TTLCapAtBoundary(t *testing.T) {
	cfg := testConfig()
	cfg.JWTExpirySeconds = 900
	cfg.RevocationMode = config.RevocationModeTTL
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_SessionModeAllowsLongerTTL(t *testing.T) {
	cfg := testConfig()
	cfg.JWTExpirySeconds = 3600 // 1 hour
	cfg.RevocationMode = config.RevocationModeSession
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_UnknownMode(t *testing.T) {
	cfg := testConfig()
	cfg.RevocationMode = "bogus"
	require.Error(t, cfg.Validate())
}

// ── mode=session: a refresh refused over the account's state ──────────
