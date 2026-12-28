package service

import (
	"time"

	"github.com/elloloop/identity/internal/config"
)

// HostBounds is what the host lets each project choose for the settings that
// protect the host (rate limits, per-owner caps, retention): for each, the
// value a project that chooses none gets, and the range its own choice lies
// in. It is read from the server's configuration, so the operator is the one
// who sets the ceilings; a project only tunes within them.
//
// A caps-and-limits ceiling is the host's own value: a project may only
// tighten it (fewer requests, fewer invitations, a longer window or wait).
// Retention has a floor and a ceiling, as the host answers for the law it is
// subject to.
//
// The zero value holds the compiled defaults, so a service built without one
// is still bounded.
type HostBounds struct {
	cfg *config.Config
}

// NewHostBounds reads the bounds from the server's configuration.
func NewHostBounds(cfg *config.Config) HostBounds {
	return HostBounds{cfg: cfg}
}

func (h HostBounds) config() *config.Config {
	if h.cfg == nil {
		return &config.Config{}
	}
	return h.cfg
}

// tighten is the range of a count a project may only lower: from one up to the
// host's value, which is also what a project that chooses none gets.
func tighten(host int) config.IntRange {
	return config.IntRange{Default: host, Min: 1, Max: host}
}

// lengthen is the range of a wait or window a project may only raise: from the
// host's value up to ceiling.
func lengthen(host, ceiling int) config.IntRange {
	return config.IntRange{Default: host, Min: host, Max: max(ceiling, host)}
}

// RateLimitPerIP is the range of a surface's per-address limit. A host that
// has switched the limit off (0) sets no ceiling, and a project that chooses
// none is not limited either; a project may still choose one for itself.
func (h HostBounds) RateLimitPerIP(surface RateLimitSurface) config.IntRange {
	host := h.hostRateLimitPerIP(surface)
	if host <= 0 {
		return config.IntRange{Min: 1, Max: config.MaxProjectRateLimitPerIP}
	}
	return tighten(host)
}

func (h HostBounds) hostRateLimitPerIP(surface RateLimitSurface) int {
	c := h.config()
	switch surface {
	case RateLimitSurfaceLogin:
		return c.RateLimitLoginPerIP
	case RateLimitSurfaceSignup:
		return c.RateLimitSignupPerIP
	case RateLimitSurfaceReset:
		return c.RateLimitResetPerIP
	case RateLimitSurfaceVerify:
		return c.RateLimitVerifyPerIP
	case RateLimitSurfacePasswordless:
		return c.RateLimitPasswordlessPerIP
	case RateLimitSurfacePhone:
		return c.RateLimitPhonePerIP
	case RateLimitSurfaceAssurance:
		return c.RateLimitAssurancePerIP
	case RateLimitSurfaceIDV:
		return c.RateLimitIDVPerIP
	case RateLimitSurfaceInvitation:
		return c.RateLimitInvitationPerIP
	case RateLimitSurfaceUsernameTaken:
		return c.RateLimitUsernameTakenPerIP
	}
	return 0
}

func (h HostBounds) TenantsMaxPerUser() config.IntRange {
	return tighten(h.config().SelfServiceTenantsLimit())
}

func (h HostBounds) TenantsWindowSeconds() config.IntRange {
	return lengthen(int(h.config().SelfServiceTenantsWindow().Seconds()), config.MaxSelfServiceTenantsWindowSeconds)
}

func (h HostBounds) InvitationsMaxPerTenant() config.IntRange {
	return tighten(h.config().TenantInvitationLimit())
}

func (h HostBounds) InvitationsMaxPerInviter() config.IntRange {
	return tighten(h.config().TenantInvitationInviterLimit())
}

func (h HostBounds) InvitationsMaxPerRecipient() config.IntRange {
	return tighten(h.config().TenantInvitationRecipientLimit())
}

func (h HostBounds) InvitationsWindowSeconds() config.IntRange {
	return lengthen(int(h.config().TenantInvitationWindow().Seconds()), config.MaxTenantInvitationWindowSeconds)
}

func (h HostBounds) InvitationsResendCooldownSeconds() config.IntRange {
	return lengthen(int(h.config().TenantInvitationResendCooldown().Seconds()), config.MaxTenantInvitationResendCooldownSeconds)
}

func (h HostBounds) ManagedHelpMaxPerTenant() config.IntRange {
	return tighten(h.config().ManagedHelpTenantLimit())
}

func (h HostBounds) ManagedHelpMaxPerSource() config.IntRange {
	return tighten(h.config().ManagedHelpSourceLimit())
}

// AccountDeletionGraceDays is the range of the grace window, in days, before
// an account its owner asked to delete is purged.
func (h HostBounds) AccountDeletionGraceDays() config.IntRange {
	return h.config().AccountDeletionGraceRange()
}

// AnonymousRetentionDays is the range of the window, in days, an anonymous
// user is kept after its last activity. Its default is 0 where the host keeps
// them forever.
func (h HostBounds) AnonymousRetentionDays() config.IntRange {
	return h.config().AnonymousRetentionRange()
}

// ExportMaxAuditEvents is the range of the audit events a data export
// includes.
func (h HostBounds) ExportMaxAuditEvents() config.IntRange {
	return h.config().ExportAuditEventsRange()
}

// The values below are what is in force for the request's project: its own
// choice, held to the range the host allows, or the host's value where it
// chose none (config.IntRange.Resolve). A request that carries no project, as
// on a driver with no control plane, is the host's value throughout.

func projectOrZero(scope *ProjectScope) ProjectScope {
	if scope == nil {
		return ProjectScope{}
	}
	return *scope
}

// InvitationLimitsFor is the caps and cooldown an invitation created at now
// in the project is held to.
func (h HostBounds) InvitationLimitsFor(scope *ProjectScope, now time.Time) InvitationLimits {
	chosen := projectOrZero(scope).Invitations
	window := time.Duration(h.InvitationsWindowSeconds().Resolve(chosen.WindowSeconds)) * time.Second
	cooldown := time.Duration(h.InvitationsResendCooldownSeconds().Resolve(chosen.ResendCooldownSeconds)) * time.Second
	return InvitationLimits{
		MaxPerTenant:          h.InvitationsMaxPerTenant().Resolve(chosen.MaxPerTenant),
		WindowStartMs:         now.Add(-window).UnixMilli(),
		ResendCooldownStartMs: now.Add(-cooldown).UnixMilli(),
		MaxPerInviter:         h.InvitationsMaxPerInviter().Resolve(chosen.MaxPerInviter),
		MaxPerRecipient:       h.InvitationsMaxPerRecipient().Resolve(chosen.MaxPerRecipient),
	}
}

// TenantCreationLimitFor is how many tenants one user of the project may
// create in each window, and that window.
func (h HostBounds) TenantCreationLimitFor(scope *ProjectScope) (perUser int, window time.Duration) {
	chosen := projectOrZero(scope).Tenants
	return h.TenantsMaxPerUser().Resolve(chosen.MaxPerUser),
		time.Duration(h.TenantsWindowSeconds().Resolve(chosen.WindowSeconds)) * time.Second
}

// ManagedHelpLimitsFor is how many help-request notices one tenant of the
// project is sent a day, and how many one client address may cause for it.
func (h HostBounds) ManagedHelpLimitsFor(scope *ProjectScope) (perTenant, perSource int) {
	chosen := projectOrZero(scope).ManagedHelp
	return h.ManagedHelpMaxPerTenant().Resolve(chosen.MaxPerTenant),
		h.ManagedHelpMaxPerSource().Resolve(chosen.MaxPerSource)
}

// AccountDeletionGraceDaysFor is how many days the project keeps an account
// its owner asked to delete.
func (h HostBounds) AccountDeletionGraceDaysFor(scope *ProjectScope) int {
	return h.AccountDeletionGraceDays().Resolve(projectOrZero(scope).Retention.AccountDeletionGraceDays)
}

// AnonymousRetentionDaysFor is how many days the project keeps an anonymous
// user after its last activity; 0 keeps them forever.
func (h HostBounds) AnonymousRetentionDaysFor(scope *ProjectScope) int {
	return h.AnonymousRetentionDays().Resolve(projectOrZero(scope).Retention.AnonymousDays)
}

// ExportMaxAuditEventsFor is how many audit events a data export of one of
// the project's users includes.
func (h HostBounds) ExportMaxAuditEventsFor(scope *ProjectScope) int {
	return h.ExportMaxAuditEvents().Resolve(projectOrZero(scope).Retention.ExportMaxAuditEvents)
}

// InvitationLimits bounds the invitations of a project. Each is a mail from the
// deployment's sender, so the limits keep a tenant's admin from mailing
// addresses without end, however many tenants they make to spread the sending
// over. None is ever zero: 0 in its setting selects the default.
type InvitationLimits struct {
	// MaxPerTenant is how many a tenant sends from WindowStartMs on.
	MaxPerTenant  int
	WindowStartMs int64
	// ResendCooldownStartMs is from when on an invitation of the same tenant to
	// the same address keeps another one back.
	ResendCooldownStartMs int64
	// MaxPerInviter is how many one inviter sends from WindowStartMs on, from
	// all the tenants of the project together.
	MaxPerInviter int
	// MaxPerRecipient is how many of a tenant's invitations an address gets from
	// WindowStartMs on. Each tenant has its own count, so one that reached it
	// never stops another.
	MaxPerRecipient int
}
