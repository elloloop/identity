package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/config"
)

// A policy switch is on or off; absent leaves it to the section's source.
const (
	PolicySwitchOn  = "on"
	PolicySwitchOff = "off"
)

var policySwitches = []string{PolicySwitchOn, PolicySwitchOff}

// ProjectSessionsConfig is how long the project's tokens last.
type ProjectSessionsConfig struct {
	// Source is where a value the section leaves unset comes from: none (or
	// project) the compiled default, host_default the server's own value.
	Source string `json:"source"`
	// AccessTokenSeconds is the lifetime of an access token. 0 selects the
	// default.
	AccessTokenSeconds int `json:"access_token_seconds"`
	// RefreshTokenSeconds is the lifetime of a refresh token, and so of a
	// session that is not used again. 0 selects the default.
	RefreshTokenSeconds int `json:"refresh_token_seconds"`
}

// ProjectLifetimesConfig is how long the links of a password reset and of an
// invitation and a QR sign-in last, and how many wrong guesses a code takes.
// How long a code or link that proves an address or a number lasts is
// ways.times.proof_seconds.
type ProjectLifetimesConfig struct {
	// Source is where a value the section leaves unset comes from: none (or
	// project) the compiled default, host_default the server's own value.
	Source                  string `json:"source"`
	PasswordResetSeconds    int    `json:"password_reset_seconds"`
	QRLoginSeconds          int    `json:"qr_login_seconds"`
	TenantInvitationSeconds int    `json:"tenant_invitation_seconds"`
	EmailCodeMaxAttempts    int    `json:"email_code_max_attempts"`
	PhoneCodeMaxAttempts    int    `json:"phone_code_max_attempts"`
	CodeGuessBudget         int    `json:"code_guess_budget"`
}

// ProjectCooldownsConfig is the wait the project holds between one address's
// messages.
type ProjectCooldownsConfig struct {
	// Source is where a value the section leaves unset comes from: none (or
	// project) the compiled default, host_default the server's own value.
	Source             string `json:"source"`
	EmailSendSeconds   int    `json:"email_send_seconds"`
	SignupEmailSeconds int    `json:"signup_email_seconds"`
	PhoneCodeSeconds   int    `json:"phone_code_seconds"`
}

// policySections are the four sections of a project's config the policy
// values live in.
type policySections struct {
	login     ProjectLoginConfig
	sessions  ProjectSessionsConfig
	lifetimes ProjectLifetimesConfig
	cooldowns ProjectCooldownsConfig
}

func (c ProjectConfig) policySections() policySections {
	return policySections{login: c.Login, sessions: c.Sessions, lifetimes: c.Lifetimes, cooldowns: c.Cooldowns}
}

func (s *ProjectScope) policySections() policySections {
	return policySections{login: s.LoginDefaults, sessions: s.Sessions, lifetimes: s.Lifetimes, cooldowns: s.Cooldowns}
}

// resolvedSources gives each section the source it resolves to in project
// projectID (sourceForProject, the one place that decides whether the host's
// own project takes the host's defaults): a section that names a source, even
// none, keeps it, and a host's own project with none takes host_default.
func (p policySections) resolvedSources(cfg *config.Config, projectID string) policySections {
	for _, source := range []*string{&p.login.Source, &p.sessions.Source, &p.lifetimes.Source, &p.cooldowns.Source} {
		*source = sourceForProject(cfg, projectID, *source, true)
	}
	return p
}

// policySource is the source of the section a policy value is in.
func (p policySections) policySource(path string) string {
	switch section, _, _ := strings.Cut(path, settingPathSeparator); section {
	case "login":
		return p.login.Source
	case "sessions":
		return p.sessions.Source
	case "lifetimes":
		return p.lifetimes.Source
	default:
		return p.cooldowns.Source
	}
}

// value reads the project's own value at path as the number the policy
// compares: seconds or a count, or 0 or 1 for a switch. set is false for a
// value the project leaves unset. A switch that is not on or off is an
// error.
func (p policySections) value(path string) (value int64, set bool, err error) {
	switch path {
	case config.PolicyRequireVerifiedEmail:
		return policySwitch(path, p.login.RequireVerifiedEmail)
	case config.PolicyPasswordSignup:
		return policySwitch(path, p.login.PasswordSignup)
	case config.PolicyPasskeySignup:
		return policySwitch(path, p.login.PasskeySignup)
	case config.PolicyPasswordlessSignup:
		return policySwitch(path, p.login.PasswordlessSignup)
	case config.PolicyPasswordReset:
		return policySwitch(path, p.login.PasswordReset)
	case config.PolicyPasswordMinLength:
		return policyNumber(p.login.PasswordMinLength)
	case config.PolicyLockoutMaxFailedAttempts:
		return policyNumber(p.login.LockoutMaxFailedAttempts)
	case config.PolicyLockoutSeconds:
		return policyNumber(p.login.LockoutSeconds)
	case config.PolicyAccessTokenSeconds:
		return policyNumber(p.sessions.AccessTokenSeconds)
	case config.PolicyRefreshTokenSeconds:
		return policyNumber(p.sessions.RefreshTokenSeconds)
	case config.PolicyPasswordResetSeconds:
		return policyNumber(p.lifetimes.PasswordResetSeconds)
	case config.PolicyQRLoginSeconds:
		return policyNumber(p.lifetimes.QRLoginSeconds)
	case config.PolicyTenantInvitationSeconds:
		return policyNumber(p.lifetimes.TenantInvitationSeconds)
	case config.PolicyEmailCodeMaxAttempts:
		return policyNumber(p.lifetimes.EmailCodeMaxAttempts)
	case config.PolicyPhoneCodeMaxAttempts:
		return policyNumber(p.lifetimes.PhoneCodeMaxAttempts)
	case config.PolicyCodeGuessBudget:
		return policyNumber(p.lifetimes.CodeGuessBudget)
	case config.PolicyEmailSendCooldownSeconds:
		return policyNumber(p.cooldowns.EmailSendSeconds)
	case config.PolicySignupEmailCooldownSeconds:
		return policyNumber(p.cooldowns.SignupEmailSeconds)
	case config.PolicyPhoneCodeCooldownSeconds:
		return policyNumber(p.cooldowns.PhoneCodeSeconds)
	default:
		return 0, false, fmt.Errorf("%q is not a policy value", path)
	}
}

func policyNumber(n int) (int64, bool, error) {
	return int64(n), n != 0, nil
}

func policySwitch(path, value string) (int64, bool, error) {
	switch value {
	case "":
		return 0, false, nil
	case PolicySwitchOn:
		return 1, true, nil
	case PolicySwitchOff:
		return 0, true, nil
	default:
		return 0, false, fmt.Errorf("%w: %s must be %q or %q, not %q", ErrInvalidArgument, path, PolicySwitchOn, PolicySwitchOff, value)
	}
}

// validatePolicy holds every policy value the project sets to what a project
// may hold. With cfg it is the host's bounds as well as the compiled ones, and
// the refusal says which; without, the compiled ones alone, which is what a
// stored config is read against.
func (c ProjectConfig) validatePolicy(cfg *config.Config) error {
	sections := c.policySections()
	for _, section := range []struct{ path, source string }{
		{"login.source", sections.login.Source},
		{"sessions.source", sections.sessions.Source},
		{"lifetimes.source", sections.lifetimes.Source},
		{"cooldowns.source", sections.cooldowns.Source},
	} {
		if err := validateIntegrationSource(section.path, section.source); err != nil {
			return err
		}
	}
	for _, v := range config.PolicyValues() {
		value, set, err := sections.value(v.Path)
		if err != nil {
			return err
		}
		if !set && v.Kind != config.PolicySwitch && value != 0 {
			return fmt.Errorf("%w: %s must not be negative", ErrInvalidArgument, v.Path)
		}
		if !set {
			continue
		}
		lo, hi := v.Floor, v.Ceiling
		bound := "allows"
		if cfg != nil {
			lo, hi = v.Range(cfg)
			bound = "lets a project choose"
		}
		if value < lo || value > hi {
			return fmt.Errorf("%w: %s must be between %d and %d (the server %s %s)", ErrInvalidArgument, v.Path, lo, hi, bound, policyValueNoun(v))
		}
	}
	return nil
}

func policyValueNoun(v config.PolicyValue) string {
	switch v.Kind {
	case config.PolicySwitch:
		return "off (0) and on (1)"
	case config.PolicySeconds:
		return "seconds"
	default:
		return "attempts"
	}
}

// AuthPolicy is the policy in force for one project: the values that decide
// how its sign-ins, sessions, codes and links behave, each resolved from what
// the project set, whether it chose the host's defaults, and the host's bounds.
type AuthPolicy struct {
	cfg *config.Config
	// sections is nil when no project governs the call, which is the server's
	// own values throughout.
	sections *policySections
}

// resolveAuthPolicy returns the policy for the project scope names. Without a
// scope, which is a call no project governs, the server's own values apply.
//
// The host's own projects (the default, developer and staff projects) run on
// the server's values for every section that names no source, whether they
// have no stored config at all or a row with an empty one; sourceForProject
// decides that, and every scope, however it was built, is read here.
func resolveAuthPolicy(cfg *config.Config, scope *ProjectScope) AuthPolicy {
	if cfg == nil {
		cfg = &config.Config{}
	}
	if scope == nil {
		return AuthPolicy{cfg: cfg}
	}
	sections := scope.policySections().resolvedSources(cfg, scope.ProjectID)
	return AuthPolicy{cfg: cfg, sections: &sections}
}

// authPolicy is the policy in force for the project ctx belongs to.
func (s *AuthService) authPolicy(ctx context.Context) AuthPolicy {
	return resolveAuthPolicy(s.cfg, ProjectScopeFromContext(ctx))
}

// value is the policy value at path: what the project sets, or else the
// server's value for a project on the host's defaults, or else the compiled
// default. A value the project chose, or the compiled default, is held within
// what a project may hold (the compiled bounds and the host's), so a bound the
// host tightened after a project chose is enforced rather than left to the next
// write, and a project that sets nothing is bounded like one that does. The
// server's own value is held to the host's bounds alone: it is what the
// deployment already runs on, and boot has refused one outside them. A cooldown
// the server itself runs without (0) is the operator's own choice, not a
// project's, so it stays 0.
func (p AuthPolicy) value(path string) int64 {
	v, ok := policyValueByPath[path]
	if !ok {
		panic("auth policy: " + path + " is not a policy value")
	}
	raw, fromHost := p.unbounded(v)
	if fromHost {
		if raw == 0 && v.AllowsHostOff() {
			return 0
		}
		lo, hi := v.OperatorRange(p.cfg)
		return min(max(raw, lo), hi)
	}
	lo, hi := v.Range(p.cfg)
	return min(max(raw, lo), hi)
}

// unbounded is the value before the host's bounds, and whether it is the
// server's own.
func (p AuthPolicy) unbounded(v config.PolicyValue) (value int64, fromHost bool) {
	if p.sections == nil {
		return v.HostValue(p.cfg), true
	}
	if own, set, err := p.sections.value(v.Path); err == nil && set {
		return own, false
	}
	if p.sections.policySource(v.Path) == IntegrationSourceHostDefault {
		return v.HostValue(p.cfg), true
	}
	return v.Default, false
}

var policyValueByPath = func() map[string]config.PolicyValue {
	byPath := make(map[string]config.PolicyValue)
	for _, v := range config.PolicyValues() {
		byPath[v.Path] = v
	}
	return byPath
}()

func (p AuthPolicy) seconds(path string) time.Duration {
	return time.Duration(p.value(path)) * time.Second
}

func (p AuthPolicy) on(path string) bool { return p.value(path) == 1 }

// RequireVerifiedEmail reports whether an account with an unproven address
// gets no session.
func (p AuthPolicy) RequireVerifiedEmail() bool { return p.on(config.PolicyRequireVerifiedEmail) }

// PasswordSignupEnabled reports whether the project's people may create a
// password account themselves.
func (p AuthPolicy) PasswordSignupEnabled() bool { return p.on(config.PolicyPasswordSignup) }

// PasskeySignupEnabled reports whether the project's people may sign up with
// a passkey.
func (p AuthPolicy) PasskeySignupEnabled() bool { return p.on(config.PolicyPasskeySignup) }

// PasswordlessSignupEnabled reports whether a verified code or link creates
// an account for an address the project does not know.
func (p AuthPolicy) PasswordlessSignupEnabled() bool { return p.on(config.PolicyPasswordlessSignup) }

// PasswordResetEnabled reports whether the project's people may reset their
// own password.
func (p AuthPolicy) PasswordResetEnabled() bool { return p.on(config.PolicyPasswordReset) }

// PasswordMinLength is the shortest password the project accepts.
func (p AuthPolicy) PasswordMinLength() int { return int(p.value(config.PolicyPasswordMinLength)) }

// MaxFailedLogins is the consecutive failed sign-ins that lock an account.
func (p AuthPolicy) MaxFailedLogins() int { return int(p.value(config.PolicyLockoutMaxFailedAttempts)) }

// LoginLockout is how long a locked account stays locked.
func (p AuthPolicy) LoginLockout() time.Duration { return p.seconds(config.PolicyLockoutSeconds) }

// AccessTokenExpiry is the lifetime of an access token.
func (p AuthPolicy) AccessTokenExpiry() time.Duration {
	return p.seconds(config.PolicyAccessTokenSeconds)
}

// RefreshExpiry is the lifetime of a refresh token.
func (p AuthPolicy) RefreshExpiry() time.Duration {
	return p.seconds(config.PolicyRefreshTokenSeconds)
}

// PasswordResetExpiry is how long a reset link an operator or an owner sends
// lasts.
func (p AuthPolicy) PasswordResetExpiry() time.Duration {
	return p.seconds(config.PolicyPasswordResetSeconds)
}

// QRLoginExpiry is how long a QR sign-in lasts.
func (p AuthPolicy) QRLoginExpiry() time.Duration { return p.seconds(config.PolicyQRLoginSeconds) }

// TenantInvitationExpiry is how long a tenant invitation stays valid.
func (p AuthPolicy) TenantInvitationExpiry() time.Duration {
	return p.seconds(config.PolicyTenantInvitationSeconds)
}

// EmailSendCooldown is the wait between two emails to one address.
func (p AuthPolicy) EmailSendCooldown() time.Duration {
	return p.seconds(config.PolicyEmailSendCooldownSeconds)
}

// PhoneCodeCooldown is the wait between two phone codes to one account.
func (p AuthPolicy) PhoneCodeCooldown() time.Duration {
	return p.seconds(config.PolicyPhoneCodeCooldownSeconds)
}

// MaxEmailCodeAttempts is how many wrong guesses an emailed code takes.
func (p AuthPolicy) MaxEmailCodeAttempts() int64 { return p.value(config.PolicyEmailCodeMaxAttempts) }

// MaxPhoneCodeAttempts is how many wrong guesses a phone code takes.
func (p AuthPolicy) MaxPhoneCodeAttempts() int64 { return p.value(config.PolicyPhoneCodeMaxAttempts) }

// CodeGuessBudget is how many wrong guesses at emailed or texted codes one
// address takes in an hour in a project, across every code sent to it there,
// before it is refused until the hour ends.
func (p AuthPolicy) CodeGuessBudget() int64 { return p.value(config.PolicyCodeGuessBudget) }
