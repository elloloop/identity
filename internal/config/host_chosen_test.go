package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPasskeyRelyingPartyChosen(t *testing.T) {
	t.Parallel()
	development := func() *Config { return &Config{PasskeyRPID: DefaultPasskeyRPID, PasskeyOrigin: DefaultPasskeyOrigin} }
	assert.False(t, development().PasskeyRelyingPartyChosen())
	byID := development()
	byID.PasskeyRPID = "acme.example"
	assert.True(t, byID.PasskeyRelyingPartyChosen())
	byOrigin := development()
	byOrigin.PasskeyOrigin = "https://acme.example"
	assert.True(t, byOrigin.PasskeyRelyingPartyChosen())
}

func TestAgeBandsChosen(t *testing.T) {
	t.Parallel()
	cfg := &Config{
		AgeGateEnabled: true, AgeGateChildMaxAge: DefaultAgeGateChildMaxAge, AgeGateAdultAge: DefaultAgeGateAdultAge,
	}
	assert.False(t, cfg.AgeBandsChosen())
	cfg.AgeGateChildMaxAge++
	assert.True(t, cfg.AgeBandsChosen())
	cfg.AgeGateChildMaxAge--
	cfg.AgeGateAdultAge++
	assert.True(t, cfg.AgeBandsChosen())
	cfg.AgeGateEnabled = false
	assert.False(t, cfg.AgeBandsChosen(), "with the gate off no pair is in use")
}

// The quota of one address across every project is a number of times the quota of one project.
func TestHostWideRateLimit(t *testing.T) {
	t.Parallel()
	cfg := &Config{RateLimitHostWideFactor: 3}
	assert.Equal(t, 30, cfg.HostWideRateLimit(10))
	assert.Zero(t, cfg.HostWideRateLimit(0))
	assert.Zero(t, cfg.HostWideRateLimit(-1))
	assert.Equal(t, 10*DefaultRateLimitHostWideFactor, (&Config{}).HostWideRateLimit(10))
}
