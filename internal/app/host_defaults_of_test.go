package app

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/assurance"
)

// stubVerifier is a web verifier an embedder supplies.
type stubVerifier struct{ assurance.Verifier }

// The host has a default for what it has configured, whether or not the
// assurance layer is on at this boot: skipping it then would still mark the
// step done, and no project would ever be given the captcha it was using.
func TestHostDefaultsOf_AConfiguredCaptchaIsAHostDefaultWhetherOrNotTheLayerIsOn(t *testing.T) {
	cases := map[string]struct {
		cfg  config.Config
		deps Deps
		want bool
	}{
		"a provider with the layer on":  {config.Config{AssuranceEnabled: true, AssuranceWebProvider: config.AssuranceWebProviderTurnstile}, Deps{}, true},
		"a provider with the layer off": {config.Config{AssuranceWebProvider: config.AssuranceWebProviderTurnstile}, Deps{}, true},
		"an embedder's verifier":        {config.Config{}, Deps{AssuranceWebVerifier: stubVerifier{}}, true},
		"nothing configured":            {config.Config{AssuranceEnabled: true}, Deps{}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.deps.Config = &tc.cfg
			assert.Equal(t, tc.want, hostDefaultsOf(tc.deps, outboundSenders{}, service.ReturnAllowlist{}).WebCaptcha)
		})
	}
}

// An embedder's SMS sender sends only where GATEWAY_SMS_ENABLED is on, which
// is what the channel's refusal asks, so the upgrade adopts on the same
// condition.
func TestHostDefaultsOf_SMSIsTheConfigsOneAnswer(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		cfg := &config.Config{SMSEnabled: enabled}
		assert.Equal(t, cfg.HasDefaultSMS(), hostDefaultsOf(Deps{Config: cfg}, outboundSenders{}, service.ReturnAllowlist{}).SMS)
	}
}

// The identity-verification requirement is still a host default the upgrade
// adopts, alongside the integrations added here.
func TestHostDefaultsOf_KeepsTheIdentityVerificationRequirement(t *testing.T) {
	cfg := &config.Config{IDVRequired: true}
	assert.True(t, hostDefaultsOf(Deps{Config: cfg}, outboundSenders{}, service.ReturnAllowlist{}).IDVRequired)
}
