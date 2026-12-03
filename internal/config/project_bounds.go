package config

import (
	"fmt"
	"time"
)

// The retention settings a project may choose for itself, within the range
// the host allows (GATEWAY_*_MIN and GATEWAY_*_MAX).
const (
	// DefaultAccountDeletionGraceDays is the self-service deletion grace
	// window when GATEWAY_ACCOUNT_DELETION_GRACE_DAYS is unset.
	DefaultAccountDeletionGraceDays = 30

	// MinProjectRetentionValue is the smallest value any retention setting
	// takes, and the default of every GATEWAY_*_MIN.
	MinProjectRetentionValue = 1

	// DefaultAccountDeletionGraceDaysCeiling and
	// DefaultExportMaxAuditEventsCeiling are the largest values a project
	// may choose while the host sets no GATEWAY_*_MAX, or more than that
	// when the host's own value is larger.
	DefaultAccountDeletionGraceDaysCeiling = 3650
	DefaultExportMaxAuditEventsCeiling     = 10000

	// MaxAccountDeletionGraceDays bounds GATEWAY_ACCOUNT_DELETION_GRACE_DAYS_MAX
	// so the purge instant, in milliseconds, cannot overflow.
	MaxAccountDeletionGraceDays = 36500

	// MaxExportMaxAuditEvents bounds GATEWAY_EXPORT_MAX_AUDIT_EVENTS_MAX: an
	// export reads that many audit rows in one call.
	MaxExportMaxAuditEvents = 100000

	// MaxProjectRateLimitPerIP is the most a project may set a per-address
	// limit to while the host has switched that limit off.
	MaxProjectRateLimitPerIP = 100000
)

// IntRange is what the host lets a project choose for one integer setting:
// the value a project that chooses none gets (Default), and the range its
// own choice must lie in. A project's value of 0 means it chose none.
type IntRange struct {
	Default int
	Min     int
	Max     int
}

// Contains reports whether v is a value a project may choose.
func (r IntRange) Contains(v int) bool {
	return v >= r.Min && v <= r.Max
}

// Resolve is the value in force for a project that chose project: the
// default when it chose none, and otherwise its choice held to the range, so a
// value stored before the host narrowed the range never exceeds it.
func (r IntRange) Resolve(project int) int {
	if project <= 0 {
		return r.Default
	}
	return min(max(project, r.Min), r.Max)
}

func positiveOrDefault(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// AccountDeletionGraceRange is the grace window, in days, a project may
// choose for deleting its own accounts.
func (c *Config) AccountDeletionGraceRange() IntRange {
	def := positiveOrDefault(c.AccountDeletionGraceDays, DefaultAccountDeletionGraceDays)
	return IntRange{
		Default: def,
		Min:     positiveOrDefault(c.AccountDeletionGraceDaysMin, MinProjectRetentionValue),
		Max:     positiveOrDefault(c.AccountDeletionGraceDaysMax, max(DefaultAccountDeletionGraceDaysCeiling, def)),
	}
}

// AnonymousRetentionRange is the window, in days, a project may choose for
// its own anonymous users. Its default is the host's window, 0 where the host
// keeps them forever. Its floor never lets a project reap an anonymous user
// while its refresh token, the only credential it holds, is still valid.
func (c *Config) AnonymousRetentionRange() IntRange {
	refreshDays := int(c.RefreshExpiry() / (secondsPerDay * time.Second))
	return IntRange{
		Default: max(c.AnonymousRetentionDays, 0),
		Min:     max(positiveOrDefault(c.AnonymousRetentionDaysMin, MinProjectRetentionValue), refreshDays+1),
		Max:     positiveOrDefault(c.AnonymousRetentionDaysMax, MaxAnonymousRetentionDays),
	}
}

// ExportAuditEventsRange is the cap on audit events a project may choose for
// its own users' data exports.
func (c *Config) ExportAuditEventsRange() IntRange {
	def := positiveOrDefault(c.ExportMaxAuditEvents, DefaultExportMaxAuditEvents)
	return IntRange{
		Default: def,
		Min:     positiveOrDefault(c.ExportMaxAuditEventsMin, MinProjectRetentionValue),
		Max:     positiveOrDefault(c.ExportMaxAuditEventsMax, max(DefaultExportMaxAuditEventsCeiling, def)),
	}
}

// validateProjectBounds refuses, at boot, a retention range that is empty,
// that cannot be honoured, or that leaves the host's own value outside it: a
// project that chose nothing gets the host's value, so it must be one a
// project could have chosen. The anonymous window is the exception to the
// last rule at 0, which keeps anonymous users forever.
func (c *Config) validateProjectBounds() error {
	checks := []struct {
		minEnv, maxEnv, valueEnv string
		min, max, value          int
		ceiling                  int
		allowZeroValue           bool
		unit                     string
	}{
		{
			"GATEWAY_ACCOUNT_DELETION_GRACE_DAYS_MIN", "GATEWAY_ACCOUNT_DELETION_GRACE_DAYS_MAX", "GATEWAY_ACCOUNT_DELETION_GRACE_DAYS",
			c.AccountDeletionGraceDaysMin, c.AccountDeletionGraceDaysMax, c.AccountDeletionGraceDays,
			MaxAccountDeletionGraceDays, false, "days",
		},
		{
			"GATEWAY_ANONYMOUS_RETENTION_DAYS_MIN", "GATEWAY_ANONYMOUS_RETENTION_DAYS_MAX", "GATEWAY_ANONYMOUS_RETENTION_DAYS",
			c.AnonymousRetentionDaysMin, c.AnonymousRetentionDaysMax, c.AnonymousRetentionDays,
			MaxAnonymousRetentionDays, true, "days",
		},
		{
			"GATEWAY_EXPORT_MAX_AUDIT_EVENTS_MIN", "GATEWAY_EXPORT_MAX_AUDIT_EVENTS_MAX", "GATEWAY_EXPORT_MAX_AUDIT_EVENTS",
			c.ExportMaxAuditEventsMin, c.ExportMaxAuditEventsMax, c.ExportMaxAuditEvents,
			MaxExportMaxAuditEvents, false, "events",
		},
	}
	ranges := []IntRange{c.AccountDeletionGraceRange(), c.AnonymousRetentionRange(), c.ExportAuditEventsRange()}
	for i, check := range checks {
		if check.min < 0 || check.max < 0 || check.max > check.ceiling {
			return fmt.Errorf("config: %s=%d and %s=%d must be between 0 and %d (0 selects the default)",
				check.minEnv, check.min, check.maxEnv, check.max, check.ceiling)
		}
		r := ranges[i]
		if r.Min > r.Max {
			return fmt.Errorf("config: %s (%d %s, raised to clear the refresh-token lifetime where it applies) is above %s (%d)",
				check.minEnv, r.Min, check.unit, check.maxEnv, r.Max)
		}
		if check.allowZeroValue && check.value <= 0 {
			continue
		}
		if check.value > 0 && !r.Contains(check.value) {
			return fmt.Errorf("config: %s=%d must be within %s and %s (%d to %d %s): a project that chooses no value gets it",
				check.valueEnv, check.value, check.minEnv, check.maxEnv, r.Min, r.Max, check.unit)
		}
	}
	return nil
}
