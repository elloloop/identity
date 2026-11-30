package config

import (
	"strings"
	"testing"
	"time"
)

// Every window, lifetime and lockout answers its default for a value left at
// zero or below, so none of them ends up as a window that renews on every
// call, a token that is expired as it is issued, or a lockout that never
// holds.
func TestLifetimeGetters_UnsetIsTheDefault(t *testing.T) {
	seconds := func(n int) time.Duration { return time.Duration(n) * time.Second }
	for name, tc := range map[string]struct {
		get  func(*Config) time.Duration
		want time.Duration
	}{
		"rate limit window":      {(*Config).RateLimitWindow, seconds(DefaultRateLimitWindowSeconds)},
		"access token":           {(*Config).JWTExpiry, seconds(DefaultJWTExpirySeconds)},
		"refresh token":          {(*Config).RefreshExpiry, seconds(DefaultRefreshExpirySeconds)},
		"password reset":         {(*Config).PasswordResetExpiry, seconds(DefaultPasswordResetExpirySeconds)},
		"login challenge":        {(*Config).LoginChallengeExpiry, seconds(DefaultLoginChallengeExpirySeconds)},
		"passkey challenge":      {(*Config).PasskeyChallengeExpiry, seconds(DefaultPasskeyChallengeExpirySeconds)},
		"qr login":               {(*Config).QRLoginExpiry, seconds(DefaultQRLoginExpirySeconds)},
		"login lockout duration": {(*Config).LoginLockout, seconds(DefaultLoginLockoutSeconds)},
	} {
		t.Run(name, func(t *testing.T) {
			for _, unset := range []int{0, -1} {
				cfg := &Config{
					RateLimitWindowSeconds: unset, JWTExpirySeconds: unset, RefreshExpirySeconds: unset, PasswordResetExpirySeconds: unset,
					LoginChallengeExpirySeconds: unset, PasskeyChallengeExpirySeconds: unset, QRLoginExpirySeconds: unset, LoginLockoutSeconds: unset,
				}
				if got := tc.get(cfg); got != tc.want {
					t.Fatalf("value %d = %v, want %v", unset, got, tc.want)
				}
			}
		})
	}
	cfg := &Config{LoginMaxFailedAttempts: 0, HTTPMaxBodyBytes: 0}
	if got := cfg.MaxFailedLogins(); got != DefaultLoginMaxFailedAttempts {
		t.Fatalf("MaxFailedLogins unset = %d, want %d", got, DefaultLoginMaxFailedAttempts)
	}
	if got := cfg.MaxBodyBytes(); got != DefaultHTTPMaxBodyBytes {
		t.Fatalf("MaxBodyBytes unset = %d, want %d", got, DefaultHTTPMaxBodyBytes)
	}
}

// A value that is set is the one answered.
func TestLifetimeGetters_SetValueIsKept(t *testing.T) {
	cfg := &Config{
		RateLimitWindowSeconds: 90, JWTExpirySeconds: 120, RefreshExpirySeconds: 3600, PasswordResetExpirySeconds: 60,
		LoginChallengeExpirySeconds: 30, PasskeyChallengeExpirySeconds: 45, QRLoginExpirySeconds: 50,
		LoginLockoutSeconds: 10, LoginMaxFailedAttempts: 3, HTTPMaxBodyBytes: 2048,
	}
	for name, tc := range map[string]struct{ got, want time.Duration }{
		"window":            {cfg.RateLimitWindow(), 90 * time.Second},
		"jwt":               {cfg.JWTExpiry(), 120 * time.Second},
		"refresh":           {cfg.RefreshExpiry(), time.Hour},
		"reset":             {cfg.PasswordResetExpiry(), time.Minute},
		"login challenge":   {cfg.LoginChallengeExpiry(), 30 * time.Second},
		"passkey challenge": {cfg.PasskeyChallengeExpiry(), 45 * time.Second},
		"qr":                {cfg.QRLoginExpiry(), 50 * time.Second},
		"lockout":           {cfg.LoginLockout(), 10 * time.Second},
	} {
		if tc.got != tc.want {
			t.Fatalf("%s = %v, want %v", name, tc.got, tc.want)
		}
	}
	if cfg.MaxFailedLogins() != 3 || cfg.MaxBodyBytes() != 2048 {
		t.Fatalf("max failed %d, max body %d", cfg.MaxFailedLogins(), cfg.MaxBodyBytes())
	}
}

// A negative value from the environment is refused, naming the variable,
// rather than read as a limit that is off or a token that never expires; a
// zero boots and means the default.
func TestLifetimes_FromEnv(t *testing.T) {
	refused := []string{
		EnvRateLimitWindowSeconds, EnvJwtExpirySeconds, EnvRefreshExpirySeconds, EnvPasswordResetExpirySeconds,
		EnvLoginChallengeExpirySeconds, EnvPasskeyChallengeExpirySeconds, EnvQrLoginExpirySeconds,
		EnvLoginMaxFailedAttempts, EnvLoginLockoutSeconds, EnvHttpMaxBodyBytes,
		EnvEmailSendCooldownSeconds, EnvSignupEmailCooldownSeconds, EnvPhoneCodeCooldownSeconds,
	}
	for _, env := range refused {
		t.Run(env+"=-1", func(t *testing.T) {
			t.Setenv(env, "-1")
			err := Load().Validate()
			// The variable is named; its value is not repeated, as a setting
			// may sit beside secrets in what reads the error.
			if err == nil || !strings.Contains(err.Error(), env+" must not be negative") {
				t.Fatalf("Validate = %v, want an error naming %s", err, env)
			}
		})
		t.Run(env+"=0", func(t *testing.T) {
			t.Setenv(env, "0")
			if err := Load().Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
}

// With the window set to zero in the environment, every limit counts over the
// default minute.
func TestRateLimitWindow_ZeroFromEnvIsTheDefaultMinute(t *testing.T) {
	t.Setenv(EnvRateLimitWindowSeconds, "0")
	cfg := Load()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := cfg.RateLimitWindow(); got != time.Minute {
		t.Fatalf("RateLimitWindow = %v, want a minute", got)
	}
}

// A zero refresh lifetime must not hide behind the anonymous-retention
// invariant: the lifetime it is compared against is the effective one.
func TestAnonymousRetention_ComparesAgainstTheEffectiveRefreshLifetime(t *testing.T) {
	cfg := &Config{RefreshExpirySeconds: 0, AnonymousRetentionDays: 3}
	err := cfg.validateAnonymous()
	if err == nil || !strings.Contains(err.Error(), "GATEWAY_ANONYMOUS_RETENTION_DAYS") {
		t.Fatalf("validateAnonymous = %v, want the retention refused against the default 7-day refresh lifetime", err)
	}
}
