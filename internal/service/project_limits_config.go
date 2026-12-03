package service

import (
	"fmt"

	"github.com/elloloop/identity/internal/config"
)

// RateLimitSurface names a customer-facing surface whose per-address limit a
// project may tighten (rate_limits.<surface>_per_ip).
type RateLimitSurface string

// The surfaces. Each is one GATEWAY_RATE_LIMIT_<SURFACE>_PER_IP, which is the
// ceiling a project's own value is held under.
const (
	RateLimitSurfaceLogin         RateLimitSurface = "login"
	RateLimitSurfaceSignup        RateLimitSurface = "signup"
	RateLimitSurfaceReset         RateLimitSurface = "reset"
	RateLimitSurfaceVerify        RateLimitSurface = "verify"
	RateLimitSurfacePasswordless  RateLimitSurface = "passwordless"
	RateLimitSurfacePhone         RateLimitSurface = "phone"
	RateLimitSurfaceAssurance     RateLimitSurface = "assurance"
	RateLimitSurfaceIDV           RateLimitSurface = "idv"
	RateLimitSurfaceInvitation    RateLimitSurface = "invitation"
	RateLimitSurfaceUsernameTaken RateLimitSurface = "username_taken"
)

// ProjectRateLimitsConfig is a project's own budget for each customer-facing
// surface: how many requests one client address may make in the host's
// window. Every limit is counted per project and address, so one project being
// flooded never spends another's budget.
//
// A value of 0 chooses none and the host's limit applies. A project may only
// tighten: its value is at most the host's (GATEWAY_RATE_LIMIT_<SURFACE>_PER_IP),
// the operator's ceiling, and is held to it where read as well as where
// written. Surfaces with no customer meaning (bootstrap, SCIM, the OpenID
// Connect token endpoint, non-human identities, the directory) stay the host's.
type ProjectRateLimitsConfig struct {
	LoginPerIP         int `json:"login_per_ip"`
	SignupPerIP        int `json:"signup_per_ip"`
	ResetPerIP         int `json:"reset_per_ip"`
	VerifyPerIP        int `json:"verify_per_ip"`
	PasswordlessPerIP  int `json:"passwordless_per_ip"`
	PhonePerIP         int `json:"phone_per_ip"`
	AssurancePerIP     int `json:"assurance_per_ip"`
	IDVPerIP           int `json:"idv_per_ip"`
	InvitationPerIP    int `json:"invitation_per_ip"`
	UsernameTakenPerIP int `json:"username_taken_per_ip"`
}

// perIP is the project's own limit for surface, 0 when it chose none.
func (c ProjectRateLimitsConfig) perIP(surface RateLimitSurface) int {
	switch surface {
	case RateLimitSurfaceLogin:
		return c.LoginPerIP
	case RateLimitSurfaceSignup:
		return c.SignupPerIP
	case RateLimitSurfaceReset:
		return c.ResetPerIP
	case RateLimitSurfaceVerify:
		return c.VerifyPerIP
	case RateLimitSurfacePasswordless:
		return c.PasswordlessPerIP
	case RateLimitSurfacePhone:
		return c.PhonePerIP
	case RateLimitSurfaceAssurance:
		return c.AssurancePerIP
	case RateLimitSurfaceIDV:
		return c.IDVPerIP
	case RateLimitSurfaceInvitation:
		return c.InvitationPerIP
	case RateLimitSurfaceUsernameTaken:
		return c.UsernameTakenPerIP
	}
	return 0
}

func (c ProjectRateLimitsConfig) bounds(h HostBounds) []projectBound {
	surfaces := []RateLimitSurface{
		RateLimitSurfaceLogin, RateLimitSurfaceSignup, RateLimitSurfaceReset, RateLimitSurfaceVerify,
		RateLimitSurfacePasswordless, RateLimitSurfacePhone, RateLimitSurfaceAssurance, RateLimitSurfaceIDV,
		RateLimitSurfaceInvitation, RateLimitSurfaceUsernameTaken,
	}
	out := make([]projectBound, 0, len(surfaces))
	for _, surface := range surfaces {
		out = append(out, projectBound{
			path:    "rate_limits." + string(surface) + "_per_ip",
			value:   c.perIP(surface),
			bound:   h.RateLimitPerIP(surface),
			ceiling: config.MaxProjectRateLimitPerIP,
		})
	}
	return out
}

// ProjectInvitationsConfig is a project's own caps on the tenant invitations
// it sends. They protect the mail the host's transport delivers, so each is
// held to the host's value (GATEWAY_TENANT_INVITATION_*): a project may send
// fewer, over a longer window, with a longer wait before inviting the same
// address again, and never more. 0 chooses none, and the host's value
// applies.
type ProjectInvitationsConfig struct {
	// MaxPerTenant caps the invitations one tenant sends in each window.
	MaxPerTenant int `json:"max_per_tenant"`
	// MaxPerInviter caps the invitations one user sends from all their
	// tenants together in each window.
	MaxPerInviter int `json:"max_per_inviter"`
	// MaxPerRecipient caps the invitations one tenant sends one address in
	// each window.
	MaxPerRecipient int `json:"max_per_recipient"`
	// WindowSeconds is the window the caps count over.
	WindowSeconds int `json:"window_seconds"`
	// ResendCooldownSeconds is how long a tenant waits before inviting the
	// same address again.
	ResendCooldownSeconds int `json:"resend_cooldown_seconds"`
}

func (c ProjectInvitationsConfig) bounds(h HostBounds) []projectBound {
	return []projectBound{
		{"invitations.max_per_tenant", c.MaxPerTenant, h.InvitationsMaxPerTenant(), config.MaxTenantInvitationMaxPerTenant},
		{"invitations.max_per_inviter", c.MaxPerInviter, h.InvitationsMaxPerInviter(), config.MaxTenantInvitationMaxPerInviter},
		{"invitations.max_per_recipient", c.MaxPerRecipient, h.InvitationsMaxPerRecipient(), config.MaxTenantInvitationMaxPerRecipient},
		{"invitations.window_seconds", c.WindowSeconds, h.InvitationsWindowSeconds(), config.MaxTenantInvitationWindowSeconds},
		{"invitations.resend_cooldown_seconds", c.ResendCooldownSeconds, h.InvitationsResendCooldownSeconds(), config.MaxTenantInvitationResendCooldownSeconds},
	}
}

// ProjectManagedHelpConfig is a project's own caps on the help-request
// notices its managed accounts cause, held to the host's value
// (GATEWAY_MANAGED_HELP_*): a project may allow fewer, never more. 0 chooses
// none, and the host's value applies.
type ProjectManagedHelpConfig struct {
	// MaxPerTenant caps the notices one tenant's owners and admins are sent
	// in a day.
	MaxPerTenant int `json:"max_per_tenant"`
	// MaxPerSource caps the notices one client address may cause for one
	// tenant in a day.
	MaxPerSource int `json:"max_per_source"`
}

func (c ProjectManagedHelpConfig) bounds(h HostBounds) []projectBound {
	return []projectBound{
		{"managed_help.max_per_tenant", c.MaxPerTenant, h.ManagedHelpMaxPerTenant(), config.MaxManagedHelpMaxPerTenant},
		{"managed_help.max_per_source", c.MaxPerSource, h.ManagedHelpMaxPerSource(), config.MaxManagedHelpMaxPerSource},
	}
}

// ProjectRetentionConfig is how long a project keeps what it holds about its
// people. Each value lies within the range the host sets
// (GATEWAY_*_MIN and GATEWAY_*_MAX): the host answers for the law it is
// subject to, and a project chooses within it. 0 chooses none, and the host's
// value applies.
type ProjectRetentionConfig struct {
	// AccountDeletionGraceDays is how long an account its owner asked to
	// delete is kept before it is purged.
	AccountDeletionGraceDays int `json:"account_deletion_grace_days"`
	// AnonymousDays is how long an anonymous user is kept after its last
	// activity. It must outlive a refresh token, the only credential such a
	// user holds, so the host's range starts above that lifetime.
	AnonymousDays int `json:"anonymous_days"`
	// ExportMaxAuditEvents caps the audit events a data export of one of the
	// project's users includes.
	ExportMaxAuditEvents int `json:"export_max_audit_events"`
}

func (c ProjectRetentionConfig) bounds(h HostBounds) []projectBound {
	return []projectBound{
		{"retention.account_deletion_grace_days", c.AccountDeletionGraceDays, h.AccountDeletionGraceDays(), config.MaxAccountDeletionGraceDays},
		{"retention.anonymous_days", c.AnonymousDays, h.AnonymousRetentionDays(), config.MaxAnonymousRetentionDays},
		{"retention.export_max_audit_events", c.ExportMaxAuditEvents, h.ExportMaxAuditEvents(), config.MaxExportMaxAuditEvents},
	}
}

// projectBound is one project value held to the range the host allows it,
// and to ceiling, the most the server can honour whatever the host allows.
type projectBound struct {
	path    string
	value   int
	bound   config.IntRange
	ceiling int
}

// checkBounds refuses the first value outside its range. 0 is a project
// choosing none, which is always allowed, and so is a value that is what the
// project already has stored: a host narrowing a range after a project chose
// within it does not make the project's other settings unwritable. Such a
// value is read as the nearest end of the range (config.IntRange.Resolve).
func checkBounds(bounds []projectBound, stored map[string]int) error {
	for _, b := range bounds {
		if b.value == 0 || b.bound.Contains(b.value) {
			continue
		}
		if had, ok := stored[b.path]; ok && had == b.value {
			continue
		}
		return fmt.Errorf("%w: %s must be 0 (the host's value, %d) or between %d and %d, not %d",
			ErrInvalidArgument, b.path, b.bound.Default, b.bound.Min, b.bound.Max, b.value)
	}
	return nil
}

// checkCeilings refuses the first value outside 0 to its ceiling: the check
// that needs no knowledge of the host, so a stored config is read the same
// whatever the host later allows.
func checkCeilings(bounds []projectBound) error {
	for _, b := range bounds {
		if b.value < 0 || b.value > b.ceiling {
			return fmt.Errorf("%w: %s must be between 0 and %d, not %d", ErrInvalidArgument, b.path, b.ceiling, b.value)
		}
	}
	return nil
}

// limitBounds is every bounded value of the project's limits and retention.
func (c ProjectConfig) limitBounds(h HostBounds) [][]projectBound {
	return [][]projectBound{
		c.RateLimits.bounds(h), c.Tenants.bounds(h), c.Invitations.bounds(h),
		c.ManagedHelp.bounds(h), c.Retention.bounds(h),
	}
}

// validateLimits checks the project's limits and retention without knowing
// the host: each is 0 or at most what the server can honour.
func (c ProjectConfig) validateLimits() error {
	for _, bounds := range c.limitBounds(HostBounds{}) {
		if err := checkCeilings(bounds); err != nil {
			return err
		}
	}
	return nil
}

// validateAgainst checks the values of the project's limits and retention that
// differ from stored, the config they replace, against the range the host
// allows them, which validateLimits cannot know.
func (c ProjectConfig) validateAgainst(h HostBounds, stored ProjectConfig) error {
	had := map[string]int{}
	for _, bounds := range stored.limitBounds(h) {
		for _, b := range bounds {
			had[b.path] = b.value
		}
	}
	for _, bounds := range c.limitBounds(h) {
		if err := checkBounds(bounds, had); err != nil {
			return err
		}
	}
	return nil
}
