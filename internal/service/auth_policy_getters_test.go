package service

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// Each value a project chooses is answered by its own name.
func TestAuthPolicy_EachGetterAnswersItsOwnValue(t *testing.T) {
	cfg := withHostBounds(t, policyHost(), "")
	seconds := func(get func(AuthPolicy) time.Duration) func(AuthPolicy) int64 {
		return func(p AuthPolicy) int64 { return int64(get(p) / time.Second) }
	}
	switched := func(get func(AuthPolicy) bool) func(AuthPolicy) int64 {
		return func(p AuthPolicy) int64 {
			if get(p) {
				return 1
			}
			return 0
		}
	}
	count := func(get func(AuthPolicy) int) func(AuthPolicy) int64 {
		return func(p AuthPolicy) int64 { return int64(get(p)) }
	}
	for path, get := range map[string]func(AuthPolicy) int64{
		config.PolicyPasskeySignup:            switched(AuthPolicy.PasskeySignupEnabled),
		config.PolicyPasswordlessSignup:       switched(AuthPolicy.PasswordlessSignupEnabled),
		config.PolicyPasswordMinLength:        count(AuthPolicy.PasswordMinLength),
		config.PolicyLockoutMaxFailedAttempts: count(AuthPolicy.MaxFailedLogins),
		config.PolicyAccessTokenSeconds:       seconds(AuthPolicy.AccessTokenExpiry),
		config.PolicyPasswordResetSeconds:     seconds(AuthPolicy.PasswordResetExpiry),
		config.PolicyQRLoginSeconds:           seconds(AuthPolicy.QRLoginExpiry),
		config.PolicyTenantInvitationSeconds:  seconds(AuthPolicy.TenantInvitationExpiry),
		config.PolicyEmailCodeMaxAttempts:     AuthPolicy.MaxEmailCodeAttempts,
		config.PolicyPhoneCodeMaxAttempts:     AuthPolicy.MaxPhoneCodeAttempts,
	} {
		v := policyValueByPath[path]
		lo, hi := v.Range(cfg)
		want := hi
		if want == v.Default {
			want = lo
		}
		require.NotEqual(t, v.Default, want, "%s: the choice must differ from the default", path)
		raw := strconv.FormatInt(want, 10)
		if path == config.PolicyPasskeySignup || path == config.PolicyPasswordlessSignup {
			raw = map[bool]string{true: `"on"`, false: `"off"`}[want == 1]
		}
		stored, err := ParseProjectConfig(policyConfigJSON(path, raw))
		require.NoError(t, err, path)
		policy := resolveAuthPolicy(cfg, &ProjectScope{
			ProjectID: "acme", LoginDefaults: stored.Login, Sessions: stored.Sessions,
			Lifetimes: stored.Lifetimes, Cooldowns: stored.Cooldowns,
		})
		assert.Equal(t, want, get(policy), path)
	}
}
