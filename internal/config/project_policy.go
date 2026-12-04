package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/elloloop/identity/pkg/passwords"
)

// The policy values a project may set for itself, each by its path in the
// project's config_json. A project sets them within the bounds the host
// allows; a project that has not opted in to the host's defaults gets the
// compiled default for a value it leaves unset.
const (
	PolicyRequireVerifiedEmail       = "login.require_verified_email"
	PolicyPasswordSignup             = "login.password_signup"
	PolicyPasskeySignup              = "login.passkey_signup" //nolint:gosec // G101: a setting path, never a credential.
	PolicyPasswordlessSignup         = "login.passwordless_signup"
	PolicyPasswordReset              = "login.password_reset"
	PolicyPasswordMinLength          = "login.password_min_length"
	PolicyLockoutMaxFailedAttempts   = "login.lockout_max_failed_attempts"
	PolicyLockoutSeconds             = "login.lockout_seconds"
	PolicyAccessTokenSeconds         = "sessions.access_token_seconds"
	PolicyRefreshTokenSeconds        = "sessions.refresh_token_seconds"
	PolicyManagedAccessTokenSeconds  = "sessions.managed_access_token_seconds"
	PolicyEmailTokenSeconds          = "lifetimes.email_token_seconds"
	PolicyPasswordResetSeconds       = "lifetimes.password_reset_seconds"
	PolicyMagicLinkSeconds           = "lifetimes.magic_link_seconds"
	PolicyEmailCodeSeconds           = "lifetimes.email_code_seconds"
	PolicyPhoneCodeSeconds           = "lifetimes.phone_code_seconds"
	PolicyQRLoginSeconds             = "lifetimes.qr_login_seconds"
	PolicyTenantInvitationSeconds    = "lifetimes.tenant_invitation_seconds"
	PolicyEmailCodeMaxAttempts       = "lifetimes.email_code_max_attempts"
	PolicyPhoneCodeMaxAttempts       = "lifetimes.phone_code_max_attempts"
	PolicyCodeGuessBudget            = "lifetimes.code_guess_budget"
	PolicyEmailSendCooldownSeconds   = "cooldowns.email_send_seconds"
	PolicySignupEmailCooldownSeconds = "cooldowns.signup_email_seconds"
	PolicyPhoneCodeCooldownSeconds   = "cooldowns.phone_code_seconds"
)

// PolicyKind says what a policy value counts, which is how the catalog and
// the console describe it.
type PolicyKind int

// The kinds of policy value. A PolicySwitch is held as 0 (off) or 1 (on)
// wherever it is compared with a bound.
const (
	PolicySeconds PolicyKind = iota + 1
	PolicyCount
	PolicySwitch
)

// The compiled defaults of the policy values the host has no environment
// variable for, and of those whose variables used to name their default in
// the service. A project that has not chosen otherwise gets these.
const (
	DefaultEmailTokenExpirySeconds       = 86400
	DefaultTenantInvitationExpirySeconds = 604800
	DefaultEmailCodeTTLSeconds           = 300
	DefaultPhoneCodeTTLSeconds           = 300
	DefaultMagicLinkTTLSeconds           = 900
	DefaultCodeMaxAttempts               = 5
	DefaultCodeGuessBudget               = 20
	DefaultPasswordMinLength             = 8
	DefaultEmailSendCooldownSeconds      = 60
	DefaultSignupEmailCooldownSeconds    = 60
	DefaultPhoneCodeCooldownSeconds      = 60
)

// What no project may go past, whatever the host allows: the compiled bounds
// the host's own bounds narrow. They keep a value from being one that locks
// everyone out, expires as it is issued, or never expires.
const (
	policyMinTokenSeconds       = 60
	policyMaxAccessTokenSeconds = 86400
	policyMinRefreshSeconds     = 3600
	policyMaxRefreshSeconds     = 31536000
	policyMinManagedSeconds     = 10
	policyMinLockoutAttempts    = 3
	policyMaxLockoutAttempts    = 20
	policyMinLockoutSeconds     = 60
	policyMaxLockoutSeconds     = 604800
	policyMinLinkSeconds        = 300
	policyMaxLinkSeconds        = 604800
	policyMinCodeSeconds        = 60
	policyMaxCodeSeconds        = 3600
	policyMinQRLoginSeconds     = 30
	policyMinInvitationSeconds  = 3600
	policyMaxInvitationSeconds  = 2592000
	policyMinCodeAttempts       = 3
	policyMaxCodeAttempts       = 10
	policyMinCodeGuessBudget    = 5
	policyMaxCodeGuessBudget    = 50
	policyMinCooldownSeconds    = 5
	policyMaxCooldownSeconds    = 3600
	policyMaxPasswordMinLength  = passwords.MaxPasswordLength
)

// PolicyValue describes one policy value of a project: what it is, the
// compiled default, the bounds no project may leave, and the value the host
// itself runs with.
type PolicyValue struct {
	// Path is the value's place in a project's config_json.
	Path string
	Kind PolicyKind
	// Default is what a project gets for the value when it sets none and has
	// not chosen the host's defaults.
	Default int64
	// Floor and Ceiling are the least and most a project may hold, whatever
	// the host allows. A switch's are 0 and 1.
	Floor, Ceiling int64
	// ceilingFor narrows Ceiling for a host whose other settings call for it;
	// nil leaves Ceiling.
	ceilingFor func(*Config) int64
	// hostMayBeOff lets the host run with 0, which switches the value off,
	// though no project may: a cooldown of 0 is a host that sends without
	// waiting, and the bounds do not apply to it.
	hostMayBeOff bool
	// host reads the value the host runs with: what a project that has chosen
	// the host's defaults gets for a value it sets none.
	host func(*Config) int64
}

func switchValue(path string, host func(*Config) bool) PolicyValue {
	return PolicyValue{
		Path: path, Kind: PolicySwitch, Default: 1, Floor: 0, Ceiling: 1,
		host: func(c *Config) int64 { return boolToInt(host(c)) },
	}
}

func secondsValue(path string, def, floor, ceiling int64, host func(*Config) time.Duration) PolicyValue {
	return PolicyValue{
		Path: path, Kind: PolicySeconds, Default: def, Floor: floor, Ceiling: ceiling,
		host: func(c *Config) int64 { return int64(host(c) / time.Second) },
	}
}

func countValue(path string, def, floor, ceiling int64, host func(*Config) int) PolicyValue {
	return PolicyValue{
		Path: path, Kind: PolicyCount, Default: def, Floor: floor, Ceiling: ceiling,
		host: func(c *Config) int64 { return int64(host(c)) },
	}
}

// policyValues is every policy value, in the order the catalog lists them.
var policyValues = buildPolicyValues()

func buildPolicyValues() []PolicyValue {
	access := secondsValue(PolicyAccessTokenSeconds, DefaultJWTExpirySeconds, policyMinTokenSeconds, policyMaxAccessTokenSeconds, (*Config).JWTExpiry)
	access.ceilingFor = func(c *Config) int64 {
		if c.RevocationMode == RevocationModeSession {
			return policyMaxAccessTokenSeconds
		}
		return RevocationModeTTLAccessTokenCap
	}
	return []PolicyValue{
		switchValue(PolicyRequireVerifiedEmail, func(c *Config) bool { return c.AuthRequireVerifiedEmail }),
		switchValue(PolicyPasswordSignup, func(c *Config) bool { return c.PasswordSignupEnabled }),
		switchValue(PolicyPasskeySignup, func(c *Config) bool { return c.PasskeySignupEnabled }),
		switchValue(PolicyPasswordlessSignup, func(c *Config) bool { return c.PasswordlessSignupEnabled }),
		switchValue(PolicyPasswordReset, func(c *Config) bool { return c.PasswordResetEnabled }),
		countValue(PolicyPasswordMinLength, DefaultPasswordMinLength, passwords.MinPasswordLength, policyMaxPasswordMinLength, (*Config).PasswordMinLen),
		countValue(PolicyLockoutMaxFailedAttempts, DefaultLoginMaxFailedAttempts, policyMinLockoutAttempts, policyMaxLockoutAttempts, (*Config).MaxFailedLogins),
		secondsValue(PolicyLockoutSeconds, DefaultLoginLockoutSeconds, policyMinLockoutSeconds, policyMaxLockoutSeconds, (*Config).LoginLockout),
		access,
		secondsValue(PolicyRefreshTokenSeconds, DefaultRefreshExpirySeconds, policyMinRefreshSeconds, policyMaxRefreshSeconds, (*Config).RefreshExpiry),
		secondsValue(PolicyManagedAccessTokenSeconds, DefaultManagedAccessTokenExpirySeconds, policyMinManagedSeconds, MaxManagedAccessTokenExpirySeconds, (*Config).ManagedAccessTokenExpiry),
		secondsValue(PolicyEmailTokenSeconds, DefaultEmailTokenExpirySeconds, policyMinLinkSeconds, policyMaxLinkSeconds, (*Config).EmailTokenExpiry),
		secondsValue(PolicyPasswordResetSeconds, DefaultPasswordResetExpirySeconds, policyMinLinkSeconds, policyMaxLinkSeconds, (*Config).PasswordResetExpiry),
		secondsValue(PolicyMagicLinkSeconds, DefaultMagicLinkTTLSeconds, policyMinCodeSeconds, policyMaxLinkSeconds, (*Config).MagicLinkTTL),
		secondsValue(PolicyEmailCodeSeconds, DefaultEmailCodeTTLSeconds, policyMinCodeSeconds, policyMaxCodeSeconds, (*Config).EmailCodeTTL),
		secondsValue(PolicyPhoneCodeSeconds, DefaultPhoneCodeTTLSeconds, policyMinCodeSeconds, policyMaxCodeSeconds, (*Config).PhoneCodeTTL),
		secondsValue(PolicyQRLoginSeconds, DefaultQRLoginExpirySeconds, policyMinQRLoginSeconds, policyMaxCodeSeconds, (*Config).QRLoginExpiry),
		secondsValue(PolicyTenantInvitationSeconds, DefaultTenantInvitationExpirySeconds, policyMinInvitationSeconds, policyMaxInvitationSeconds, (*Config).TenantInvitationExpiry),
		countValue(PolicyEmailCodeMaxAttempts, DefaultCodeMaxAttempts, policyMinCodeAttempts, policyMaxCodeAttempts, (*Config).MaxEmailCodeAttempts),
		countValue(PolicyPhoneCodeMaxAttempts, DefaultCodeMaxAttempts, policyMinCodeAttempts, policyMaxCodeAttempts, (*Config).MaxPhoneCodeAttempts),
		countValue(PolicyCodeGuessBudget, DefaultCodeGuessBudget, policyMinCodeGuessBudget, policyMaxCodeGuessBudget, (*Config).CodeGuessBudgetPerAddress),
		allowHostOff(secondsValue(PolicyEmailSendCooldownSeconds, DefaultEmailSendCooldownSeconds, policyMinCooldownSeconds, policyMaxCooldownSeconds, (*Config).EmailSendCooldown)),
		allowHostOff(secondsValue(PolicySignupEmailCooldownSeconds, DefaultSignupEmailCooldownSeconds, policyMinCooldownSeconds, policyMaxCooldownSeconds, (*Config).SignupEmailCooldown)),
		allowHostOff(secondsValue(PolicyPhoneCodeCooldownSeconds, DefaultPhoneCodeCooldownSeconds, policyMinCooldownSeconds, policyMaxCooldownSeconds, (*Config).PhoneCodeCooldown)),
	}
}

func allowHostOff(v PolicyValue) PolicyValue {
	v.hostMayBeOff = true
	return v
}

// PolicyValues lists every policy value a project may set, in catalog order.
func PolicyValues() []PolicyValue {
	out := make([]PolicyValue, len(policyValues))
	copy(out, policyValues)
	return out
}

// LookupPolicyValue returns the policy value at path.
func LookupPolicyValue(path string) (PolicyValue, bool) {
	for _, v := range policyValues {
		if v.Path == path {
			return v, true
		}
	}
	return PolicyValue{}, false
}

// HostValue is the value the host runs with, which a project that has chosen
// the host's defaults gets for each value it leaves unset.
func (v PolicyValue) HostValue(c *Config) int64 {
	return v.host(c)
}

// EmailSendCooldown is the wait between transactional emails to one address;
// zero is off.
func (c *Config) EmailSendCooldown() time.Duration {
	return time.Duration(c.EmailSendCooldownSeconds) * time.Second
}

// SignupEmailCooldown is the wait between sign-ups for one address; zero is
// off.
func (c *Config) SignupEmailCooldown() time.Duration {
	return time.Duration(c.SignupEmailCooldownSeconds) * time.Second
}

// PhoneCodeCooldown is the wait between phone codes to one account; zero is
// off.
func (c *Config) PhoneCodeCooldown() time.Duration {
	return time.Duration(c.PhoneCodeCooldownSeconds) * time.Second
}

// AllowsHostOff reports whether the host may run with 0 for the value, which
// switches it off, though no project may.
func (v PolicyValue) AllowsHostOff() bool { return v.hostMayBeOff }

// Range is the least and most a project may hold for the value under c: the
// compiled bounds, and the host's own bounds
// (GATEWAY_PROJECT_POLICY_BOUNDS) within them.
func (v PolicyValue) Range(c *Config) (lo, hi int64) {
	lo, hi = v.Floor, v.Ceiling
	if v.ceilingFor != nil {
		hi = min(hi, v.ceilingFor(c))
	}
	opLo, opHi := v.OperatorRange(c)
	return max(lo, opLo), min(hi, opHi)
}

// OperatorRange is the least and most the host's own bounds
// (GATEWAY_PROJECT_POLICY_BOUNDS) allow for the value, and nothing more: with
// none set it is every number. It is what the server's own value is held to,
// since the compiled bounds are for what a project chooses and a deployment
// that already runs on a value keeps running on it.
func (v PolicyValue) OperatorRange(c *Config) (lo, hi int64) {
	lo, hi = math.MinInt64, math.MaxInt64
	if b, ok := c.policyBounds[v.Path]; ok {
		if b.Min != nil {
			lo = *b.Min
		}
		if b.Max != nil {
			hi = *b.Max
		}
	}
	return lo, hi
}

// PolicyBound is the host's limit on one policy value: a project may set it
// anywhere from Min to Max, and either may be left out. A switch counts as 0
// (off) and 1 (on), so a Min of 1 keeps it on and a Max of 0 keeps it off.
type PolicyBound struct {
	Min *int64 `json:"min,omitempty"`
	Max *int64 `json:"max,omitempty"`
}

// ValidateProjectPolicyBounds parses GATEWAY_PROJECT_POLICY_BOUNDS and holds
// it to what a project could ever hold, so a mistake stops the server at boot
// rather than leaving a project with no value it may choose. The host's own
// value for each bounded policy must sit inside the bounds the operator set,
// since a project that opts in to the host's defaults runs on it. The server's
// values are not held to the compiled bounds: a deployment that booted on a
// value before the bounds existed keeps booting on it.
func (c *Config) ValidateProjectPolicyBounds() error {
	c.policyBounds = nil
	if strings.TrimSpace(c.ProjectPolicyBoundsJSON) != "" {
		bounds, err := parsePolicyBounds(c.ProjectPolicyBoundsJSON)
		if err != nil {
			return fmt.Errorf("config: GATEWAY_PROJECT_POLICY_BOUNDS: %w", err)
		}
		c.policyBounds = bounds
	}
	for _, v := range policyValues {
		lo, hi := v.Range(c)
		if lo > hi {
			return fmt.Errorf("config: GATEWAY_PROJECT_POLICY_BOUNDS: %s allows nothing: the lowest value is %d and the highest %d", v.Path, lo, hi)
		}
		opLo, opHi := v.OperatorRange(c)
		if host := v.HostValue(c); (host < opLo || host > opHi) && (host != 0 || !v.hostMayBeOff) {
			return fmt.Errorf("config: the server's own value for %s is %d, outside what GATEWAY_PROJECT_POLICY_BOUNDS allows (%s); "+
				"change the server setting behind it or the bound", v.Path, host, describeBound(opLo, opHi))
		}
	}
	return nil
}

// describeBound says what an operator range allows, naming only the sides the
// operator set.
func describeBound(lo, hi int64) string {
	switch {
	case lo != math.MinInt64 && hi != math.MaxInt64:
		return fmt.Sprintf("%d to %d", lo, hi)
	case lo != math.MinInt64:
		return fmt.Sprintf("at least %d", lo)
	default:
		return fmt.Sprintf("at most %d", hi)
	}
}

func parsePolicyBounds(raw string) (map[string]PolicyBound, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var bounds map[string]PolicyBound
	if err := dec.Decode(&bounds); err != nil {
		return nil, fmt.Errorf(`must be a JSON object of {"<setting path>": {"min": n, "max": n}}: %w`, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON object")
	}
	paths := make([]string, 0, len(bounds))
	for path := range bounds {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		v, ok := LookupPolicyValue(path)
		if !ok {
			return nil, fmt.Errorf("%q is not a policy value a project sets", path)
		}
		b := bounds[path]
		if b.Min == nil && b.Max == nil {
			return nil, fmt.Errorf("%s names neither a min nor a max", path)
		}
		if b.Min != nil && b.Max != nil && *b.Min > *b.Max {
			return nil, fmt.Errorf("%s: min %d is above max %d", path, *b.Min, *b.Max)
		}
		if b.Min != nil && (*b.Min < v.Floor || *b.Min > v.Ceiling) {
			return nil, fmt.Errorf("%s: min %d is outside the %d to %d a project can ever hold", path, *b.Min, v.Floor, v.Ceiling)
		}
		if b.Max != nil && (*b.Max < v.Floor || *b.Max > v.Ceiling) {
			return nil, fmt.Errorf("%s: max %d is outside the %d to %d a project can ever hold", path, *b.Max, v.Floor, v.Ceiling)
		}
	}
	return bounds, nil
}

func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// PasswordMinLen is the shortest password a project on the host's defaults
// accepts: the configured value, or the default when unset.
func (c *Config) PasswordMinLen() int {
	if c.PasswordMinLength <= 0 {
		return DefaultPasswordMinLength
	}
	return c.PasswordMinLength
}

// EmailTokenExpiry is how long an email-verification or password-reset token
// lasts: the configured value, or the default when unset.
func (c *Config) EmailTokenExpiry() time.Duration {
	return secondsOrDefault(c.EmailTokenExpirySeconds, DefaultEmailTokenExpirySeconds)
}

// TenantInvitationExpiry is how long a tenant invitation stays valid: the
// configured value, or the default when unset.
func (c *Config) TenantInvitationExpiry() time.Duration {
	return secondsOrDefault(c.TenantInvitationExpirySeconds, DefaultTenantInvitationExpirySeconds)
}

// EmailCodeTTL is how long an emailed sign-in code lasts: the configured
// value, or the default when unset.
func (c *Config) EmailCodeTTL() time.Duration {
	return secondsOrDefault(c.PasswordlessCodeTTLSeconds, DefaultEmailCodeTTLSeconds)
}

// MagicLinkTTL is how long an emailed sign-in link lasts: the configured
// value, or the default when unset.
func (c *Config) MagicLinkTTL() time.Duration {
	return secondsOrDefault(c.PasswordlessMagicLinkTTLSeconds, DefaultMagicLinkTTLSeconds)
}

// PhoneCodeTTL is how long a phone-verification code lasts: the configured
// value, or the default when unset.
func (c *Config) PhoneCodeTTL() time.Duration {
	return secondsOrDefault(c.PhoneCodeTTLSeconds, DefaultPhoneCodeTTLSeconds)
}

// MaxEmailCodeAttempts is how many wrong guesses an emailed sign-in code
// takes before it is dead: the configured value, or the default when unset.
func (c *Config) MaxEmailCodeAttempts() int {
	if c.PasswordlessCodeMaxAttempts <= 0 {
		return DefaultCodeMaxAttempts
	}
	return c.PasswordlessCodeMaxAttempts
}

// CodeGuessWindow is how long a wrong guess at an emailed or texted code counts
// against its address's budget (lifetimes.code_guess_budget): the budget is a
// number of wrong guesses per address per window in a project, whatever the
// codes the guesses were at. The first wrong guess opens the window and the
// address is refused until it ends; sending more codes does not reset it.
const CodeGuessWindow = time.Hour

// CodeGuessBudgetPerAddress is how many wrong guesses at emailed or texted
// codes one address takes within CodeGuessWindow before it is refused: the
// configured value, or the default when unset.
func (c *Config) CodeGuessBudgetPerAddress() int {
	if c.CodeGuessBudget <= 0 {
		return DefaultCodeGuessBudget
	}
	return c.CodeGuessBudget
}

// MaxPhoneCodeAttempts is how many wrong guesses a phone-verification code
// takes before it is dead: the configured value, or the default when unset.
func (c *Config) MaxPhoneCodeAttempts() int {
	if c.PhoneCodeMaxAttempts <= 0 {
		return DefaultCodeMaxAttempts
	}
	return c.PhoneCodeMaxAttempts
}
