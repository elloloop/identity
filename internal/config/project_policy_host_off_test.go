package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A host may switch a cooldown off with 0. No other value of the policy may be 0 for the host alone.
func TestOnlyTheCooldownsMayBeOffForTheHost(t *testing.T) {
	var off []string
	for _, v := range PolicyValues() {
		if v.AllowsHostOff() {
			off = append(off, v.Path)
			assert.Positive(t, v.Floor, "no project may switch %s off", v.Path)
		}
	}
	assert.ElementsMatch(t, []string{
		PolicyEmailSendCooldownSeconds, PolicySignupEmailCooldownSeconds, PolicyPhoneCodeCooldownSeconds,
	}, off)
}
