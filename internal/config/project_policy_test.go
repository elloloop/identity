package config

import (
	"strings"
	"testing"
	"time"

	"github.com/elloloop/identity/pkg/passwords"
)

func policyValue(t *testing.T, path string) PolicyValue {
	t.Helper()
	v, ok := LookupPolicyValue(path)
	if !ok {
		t.Fatalf("%s is not a policy value", path)
	}
	return v
}

// withBounds is a server that runs with the values its bounds call for, so
// the bounds alone are what the test is about.
func withBounds(t *testing.T, raw string, host ...func(*Config)) *Config {
	t.Helper()
	c := &Config{ProjectPolicyBoundsJSON: raw}
	for _, set := range host {
		set(c)
	}
	if err := c.ValidateProjectPolicyBounds(); err != nil {
		t.Fatalf("bounds %s refused: %v", raw, err)
	}
	return c
}

// Every policy value has one path, a default a project may hold, and a
// floor no higher than its ceiling: a value that could not hold its own
// default would refuse every project that left it unset.
func TestPolicyValues_AreCoherent(t *testing.T) {
	seen := map[string]bool{}
	for _, v := range PolicyValues() {
		if seen[v.Path] {
			t.Errorf("%s is listed twice", v.Path)
		}
		seen[v.Path] = true
		if v.Floor > v.Ceiling {
			t.Errorf("%s: floor %d is above ceiling %d", v.Path, v.Floor, v.Ceiling)
		}
		if v.Default < v.Floor || v.Default > v.Ceiling {
			t.Errorf("%s: default %d is outside %d to %d", v.Path, v.Default, v.Floor, v.Ceiling)
		}
		lo, hi := v.Range(&Config{})
		if v.Default < lo || v.Default > hi {
			t.Errorf("%s: default %d is outside the range a bare server allows, %d to %d", v.Path, v.Default, lo, hi)
		}
	}
}

// A bare server runs with the compiled defaults, so a project that opts in to
// them and a project that does not see the same values.
func TestPolicyValues_BareServerRunsOnTheDefaults(t *testing.T) {
	c := &Config{}
	for _, v := range PolicyValues() {
		// A switch's host value is the server's own flag, which is off in a
		// zero Config: the bare server is not the default.
		if v.Kind == PolicySwitch || v.hostMayBeOff {
			continue
		}
		if got := v.HostValue(c); got != v.Default {
			t.Errorf("%s: a bare server holds %d, the default is %d", v.Path, got, v.Default)
		}
	}
}

// Each host bound narrows what a project may hold, never widens it, and
// leaves every other value alone.
func TestPolicyBounds_NarrowTheRangeOfOneValue(t *testing.T) {
	const (
		minLength = "login.password_min_length"
		session   = "sessions.refresh_token_seconds"
		lockout   = "login.lockout_seconds"
	)
	c := withBounds(t, `{"`+minLength+`":{"min":12},"`+session+`":{"max":86400},"`+lockout+`":{"min":300,"max":3600}}`,
		func(c *Config) { c.PasswordMinLength = 12; c.RefreshExpirySeconds = 86400; c.LoginLockoutSeconds = 900 })

	if lo, hi := policyValue(t, minLength).Range(c); lo != 12 || hi != 72 {
		t.Errorf("minimum password length range = %d to %d, want 12 to 72", lo, hi)
	}
	if lo, hi := policyValue(t, session).Range(c); lo != 3600 || hi != 86400 {
		t.Errorf("refresh token range = %d to %d, want 3600 to 86400", lo, hi)
	}
	if lo, hi := policyValue(t, lockout).Range(c); lo != 300 || hi != 3600 {
		t.Errorf("lockout range = %d to %d, want 300 to 3600", lo, hi)
	}
	untouched := policyValue(t, "sessions.access_token_seconds")
	if lo, hi := untouched.Range(c); lo != untouched.Floor || hi != 900 {
		t.Errorf("an unbounded value's range = %d to %d, want %d to 900", lo, hi, untouched.Floor)
	}
}

// Where the server revokes by token expiry alone, an access token may not
// outlive the revocation cache, whatever the host's bounds say.
func TestPolicyRange_AccessTokenCeilingFollowsTheRevocationMode(t *testing.T) {
	access := policyValue(t, PolicyAccessTokenSeconds)

	ttl := &Config{RevocationMode: RevocationModeTTL}
	if _, hi := access.Range(ttl); hi != RevocationModeTTLAccessTokenCap {
		t.Errorf("ttl mode ceiling = %d, want %d", hi, RevocationModeTTLAccessTokenCap)
	}
	session := &Config{RevocationMode: RevocationModeSession}
	if _, hi := access.Range(session); hi != policyMaxAccessTokenSeconds {
		t.Errorf("session mode ceiling = %d, want %d", hi, policyMaxAccessTokenSeconds)
	}
	narrowed := withBounds(t, `{"`+PolicyAccessTokenSeconds+`":{"max":600}}`, func(c *Config) {
		c.RevocationMode = RevocationModeSession
		c.JWTExpirySeconds = 600
	})
	if _, hi := access.Range(narrowed); hi != 600 {
		t.Errorf("host maximum of 600 gave ceiling %d", hi)
	}
}

func TestParsePolicyBounds_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		raw  string
		want string
	}{
		"not json":                 {`nope`, "must be a JSON object"},
		"unknown field":            {`{"login.password_min_length":{"minimum":12}}`, "must be a JSON object"},
		"trailing data":            {`{} {}`, "data after"},
		"unknown path":             {`{"login.nothing":{"min":1}}`, "not a policy value"},
		"neither side":             {`{"login.password_min_length":{}}`, "neither a min nor a max"},
		"min above max":            {`{"login.lockout_seconds":{"min":900,"max":300}}`, "above max"},
		"min below the floor":      {`{"login.password_min_length":{"min":4}}`, "can ever hold"},
		"max above the ceiling":    {`{"login.password_min_length":{"max":100}}`, "can ever hold"},
		"max below the floor":      {`{"login.lockout_seconds":{"max":10}}`, "can ever hold"},
		"cooldown below the floor": {`{"cooldowns.email_send_seconds":{"min":1}}`, "can ever hold"},
	} {
		t.Run(name, func(t *testing.T) {
			c := &Config{ProjectPolicyBoundsJSON: tc.raw}
			err := c.ValidateProjectPolicyBounds()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("bounds %s: err = %v, want one naming %q", tc.raw, err, tc.want)
			}
			if !strings.Contains(err.Error(), "GATEWAY_PROJECT_POLICY_BOUNDS") {
				t.Errorf("the refusal does not name the setting: %v", err)
			}
		})
	}
}

// Bounds that leave a value nothing to hold, or that exclude the server's own
// value, stop the server at boot instead of refusing every project later.
func TestValidateProjectPolicyBounds_RefusesBoundsThatLeaveNothing(t *testing.T) {
	t.Run("no value inside the bounds", func(t *testing.T) {
		// The ttl-mode cap of 900 seconds is below this minimum.
		c := &Config{ProjectPolicyBoundsJSON: `{"` + PolicyAccessTokenSeconds + `":{"min":1800}}`, RevocationMode: RevocationModeTTL}
		err := c.ValidateProjectPolicyBounds()
		if err == nil || !strings.Contains(err.Error(), "allows nothing") {
			t.Fatalf("err = %v, want one saying the value allows nothing", err)
		}
	})
	t.Run("the server's own value is outside", func(t *testing.T) {
		c := &Config{ProjectPolicyBoundsJSON: `{"` + PolicyLockoutSeconds + `":{"min":1800}}`, LoginLockoutSeconds: 900}
		err := c.ValidateProjectPolicyBounds()
		if err == nil || !strings.Contains(err.Error(), "the server's own value for "+PolicyLockoutSeconds) {
			t.Fatalf("err = %v, want one naming the server's own value", err)
		}
	})
	t.Run("the server's own value is inside", func(t *testing.T) {
		withBounds(t, `{"`+PolicyLockoutSeconds+`":{"min":600}}`, func(c *Config) { c.LoginLockoutSeconds = 900 })
	})
}

// A host can run without a cooldown, which no project may: zero is the
// server's own choice and is not held to the bounds.
func TestValidateProjectPolicyBounds_HostMayRunWithoutACooldown(t *testing.T) {
	c := &Config{EmailSendCooldownSeconds: 0}
	if err := c.ValidateProjectPolicyBounds(); err != nil {
		t.Fatalf("a server with no email cooldown refused: %v", err)
	}
	c = &Config{EmailSendCooldownSeconds: 0, ProjectPolicyBoundsJSON: `{"` + PolicyEmailSendCooldownSeconds + `":{"min":30}}`}
	if err := c.ValidateProjectPolicyBounds(); err != nil {
		t.Fatalf("a server with no email cooldown refused under a bound of its own: %v", err)
	}
}

// The compiled bounds are for what a project chooses. A server that booted on
// a value outside them before the bounds existed still boots on it, whichever
// policy value it is: with no bounds set, the server's own value is held to
// nothing.
func TestValidateProjectPolicyBounds_BootsOnEveryValueTheServerAlreadyRanOn(t *testing.T) {
	for _, v := range PolicyValues() {
		if v.Kind == PolicySwitch {
			continue
		}
		t.Run(v.Path, func(t *testing.T) {
			for _, n := range []int64{v.Floor - 1, v.Ceiling + 1} {
				// A managed account's token is capped by the server's own
				// setting, which refuses more at boot, so no server runs above it.
				if n < 1 || (v.Path == PolicyManagedAccessTokenSeconds && n > v.Ceiling) {
					continue
				}
				c := &Config{}
				setHostValue(t, c, v.Path, n)
				if got := v.HostValue(c); got != n {
					t.Fatalf("%s reads back %d, want %d: the test sets the wrong server setting", v.Path, got, n)
				}
				if err := c.ValidateProjectPolicyBounds(); err != nil {
					t.Fatalf("a server running on %d for %s, outside the %d to %d a project may hold, no longer boots: %v", n, v.Path, v.Floor, v.Ceiling, err)
				}
			}
		})
	}
}

// setHostValue sets the server setting behind the policy value at path.
func setHostValue(t *testing.T, c *Config, path string, n int64) {
	t.Helper()
	switch path {
	case PolicyPasswordMinLength:
		c.PasswordMinLength = int(n)
	case PolicyLockoutMaxFailedAttempts:
		c.LoginMaxFailedAttempts = int(n)
	case PolicyLockoutSeconds:
		c.LoginLockoutSeconds = int(n)
	case PolicyAccessTokenSeconds:
		c.JWTExpirySeconds = int(n)
	case PolicyRefreshTokenSeconds:
		c.RefreshExpirySeconds = int(n)
	case PolicyManagedAccessTokenSeconds:
		c.ManagedAccessTokenExpirySeconds = int(n)
	case PolicyEmailTokenSeconds:
		c.EmailTokenExpirySeconds = int(n)
	case PolicyPasswordResetSeconds:
		c.PasswordResetExpirySeconds = int(n)
	case PolicyMagicLinkSeconds:
		c.PasswordlessMagicLinkTTLSeconds = int(n)
	case PolicyEmailCodeSeconds:
		c.PasswordlessCodeTTLSeconds = int(n)
	case PolicyPhoneCodeSeconds:
		c.PhoneCodeTTLSeconds = int(n)
	case PolicyQRLoginSeconds:
		c.QRLoginExpirySeconds = int(n)
	case PolicyTenantInvitationSeconds:
		c.TenantInvitationExpirySeconds = int(n)
	case PolicyEmailCodeMaxAttempts:
		c.PasswordlessCodeMaxAttempts = int(n)
	case PolicyPhoneCodeMaxAttempts:
		c.PhoneCodeMaxAttempts = int(n)
	case PolicyCodeGuessBudget:
		c.CodeGuessBudget = int(n)
	case PolicyEmailSendCooldownSeconds:
		c.EmailSendCooldownSeconds = int(n)
	case PolicySignupEmailCooldownSeconds:
		c.SignupEmailCooldownSeconds = int(n)
	case PolicyPhoneCodeCooldownSeconds:
		c.PhoneCodeCooldownSeconds = int(n)
	default:
		t.Fatalf("no server setting is mapped to %s", path)
	}
}

// Validation resets what an earlier run parsed, so bounds that are removed do
// not linger.
func TestValidateProjectPolicyBounds_ReplacesEarlierBounds(t *testing.T) {
	c := withBounds(t, `{"`+PolicyPasswordMinLength+`":{"min":16}}`, func(c *Config) { c.PasswordMinLength = 16 })
	c.PasswordMinLength = 0
	c.ProjectPolicyBoundsJSON = ""
	if err := c.ValidateProjectPolicyBounds(); err != nil {
		t.Fatal(err)
	}
	if lo, _ := policyValue(t, PolicyPasswordMinLength).Range(c); lo != 8 {
		t.Fatalf("least password length after the bounds were removed = %d, want 8", lo)
	}
}

// The compiled default for the minimum password length is the shortest the
// password rules accept, so a project that sets none holds the baseline.
func TestDefaultPasswordMinLength_IsTheBaseline(t *testing.T) {
	if DefaultPasswordMinLength != passwords.MinPasswordLength {
		t.Fatalf("DefaultPasswordMinLength = %d, the baseline is %d", DefaultPasswordMinLength, passwords.MinPasswordLength)
	}
	if got := (&Config{}).PasswordMinLen(); got != DefaultPasswordMinLength {
		t.Fatalf("an unset minimum = %d, want %d", got, DefaultPasswordMinLength)
	}
	if got := (&Config{PasswordMinLength: 14}).PasswordMinLen(); got != 14 {
		t.Fatalf("a configured minimum = %d, want 14", got)
	}
}

// A negative minimum length is refused at boot, like every other lifetime.
func TestValidate_RefusesANegativePasswordMinLength(t *testing.T) {
	c := &Config{PasswordMinLength: -1}
	if err := c.validateLifetimes(); err == nil || !strings.Contains(err.Error(), EnvPasswordMinLength) {
		t.Fatalf("err = %v, want one naming %s", err, EnvPasswordMinLength)
	}
}

// A value left at zero or below is the default, so no lifetime, attempt count
// or window ends up unusable.
func TestPolicyAccessors_UnsetIsTheDefault(t *testing.T) {
	seconds := func(n int) time.Duration { return time.Duration(n) * time.Second }
	for name, tc := range map[string]struct {
		get  func(*Config) time.Duration
		want time.Duration
	}{
		"email token":       {(*Config).EmailTokenExpiry, seconds(DefaultEmailTokenExpirySeconds)},
		"tenant invitation": {(*Config).TenantInvitationExpiry, seconds(DefaultTenantInvitationExpirySeconds)},
		"email code":        {(*Config).EmailCodeTTL, seconds(DefaultEmailCodeTTLSeconds)},
		"magic link":        {(*Config).MagicLinkTTL, seconds(DefaultMagicLinkTTLSeconds)},
		"phone code":        {(*Config).PhoneCodeTTL, seconds(DefaultPhoneCodeTTLSeconds)},
	} {
		t.Run(name, func(t *testing.T) {
			if got := tc.get(&Config{}); got != tc.want {
				t.Errorf("unset = %v, want %v", got, tc.want)
			}
		})
	}
	c := &Config{}
	if got := c.MaxEmailCodeAttempts(); got != DefaultCodeMaxAttempts {
		t.Errorf("email code attempts unset = %d, want %d", got, DefaultCodeMaxAttempts)
	}
	if got := c.MaxPhoneCodeAttempts(); got != DefaultCodeMaxAttempts {
		t.Errorf("phone code attempts unset = %d, want %d", got, DefaultCodeMaxAttempts)
	}
	c = &Config{PasswordlessCodeMaxAttempts: 7, PhoneCodeMaxAttempts: 9}
	if c.MaxEmailCodeAttempts() != 7 || c.MaxPhoneCodeAttempts() != 9 {
		t.Errorf("configured attempts not honoured: %d, %d", c.MaxEmailCodeAttempts(), c.MaxPhoneCodeAttempts())
	}
}

// The environment variables behind the policy settings are read, and a bad
// bounds value stops the server from loading.
func TestLoad_ProjectPolicyEnvironment(t *testing.T) {
	t.Setenv("GATEWAY_PROJECT_POLICY_OWNERS_MAY_CHOOSE_HOST_DEFAULT", "true")
	t.Setenv("GATEWAY_PROJECT_POLICY_BOUNDS", `{"login.password_min_length":{"min":12}}`)
	c := Load()
	if !c.ProjectPolicyOwnersMayChooseHostDefault {
		t.Error("GATEWAY_PROJECT_POLICY_OWNERS_MAY_CHOOSE_HOST_DEFAULT was not read")
	}
	if c.ProjectPolicyBoundsJSON == "" {
		t.Error("GATEWAY_PROJECT_POLICY_BOUNDS was not read")
	}
}
