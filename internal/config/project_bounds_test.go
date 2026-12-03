package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIntRange_ResolveAndContains(t *testing.T) {
	r := IntRange{Default: 30, Min: 7, Max: 90}
	assert.Equal(t, 30, r.Resolve(0), "none chosen: the host's value")
	assert.Equal(t, 30, r.Resolve(-4), "a negative is none chosen")
	assert.Equal(t, 45, r.Resolve(45))
	assert.Equal(t, 7, r.Resolve(1), "below the floor reads as the floor")
	assert.Equal(t, 90, r.Resolve(1000), "above the ceiling reads as the ceiling")
	assert.True(t, r.Contains(7))
	assert.True(t, r.Contains(90))
	assert.False(t, r.Contains(6))
	assert.False(t, r.Contains(91))
}

func TestProjectRetentionRanges_DefaultsAreTheHostsValues(t *testing.T) {
	c := &Config{}
	assert.Equal(t, IntRange{Default: DefaultAccountDeletionGraceDays, Min: 1, Max: DefaultAccountDeletionGraceDaysCeiling}, c.AccountDeletionGraceRange())
	assert.Equal(t, IntRange{Default: DefaultExportMaxAuditEvents, Min: 1, Max: DefaultExportMaxAuditEventsCeiling}, c.ExportAuditEventsRange())
	anonymous := c.AnonymousRetentionRange()
	assert.Zero(t, anonymous.Default, "a host that sets none keeps anonymous users forever")
	assert.Equal(t, MaxAnonymousRetentionDays, anonymous.Max)
}

// A host's own value is never outside the range its projects choose within,
// even when it is above the default ceiling.
func TestProjectRetentionRanges_AHostValueAboveTheDefaultCeilingRaisesIt(t *testing.T) {
	c := &Config{AccountDeletionGraceDays: 5000, ExportMaxAuditEvents: 50000}
	assert.Equal(t, 5000, c.AccountDeletionGraceRange().Max)
	assert.Equal(t, 50000, c.ExportAuditEventsRange().Max)
	require.NoError(t, c.validateProjectBounds())
}

// Whatever the operator sets as the floor, a project's anonymous window must
// outlive a refresh token, the only credential an anonymous user holds.
func TestAnonymousRetentionRange_FloorOutlivesTheRefreshToken(t *testing.T) {
	c := &Config{RefreshExpirySeconds: 10 * secondsPerDay, AnonymousRetentionDaysMin: 3}
	assert.Equal(t, 11, c.AnonymousRetentionRange().Min)
	c.AnonymousRetentionDaysMin = 20
	assert.Equal(t, 20, c.AnonymousRetentionRange().Min)
}

func TestValidateProjectBounds_FailsClosed(t *testing.T) {
	for name, c := range map[string]*Config{
		"a negative minimum":                        {AccountDeletionGraceDaysMin: -1},
		"a minimum above the maximum":               {AccountDeletionGraceDaysMin: 60, AccountDeletionGraceDaysMax: 30, AccountDeletionGraceDays: 45},
		"a maximum past what the purge can compute": {AccountDeletionGraceDaysMax: MaxAccountDeletionGraceDays + 1},
		"a host value below the range":              {AccountDeletionGraceDays: 3, AccountDeletionGraceDaysMin: 7},
		"a host value above the range":              {AccountDeletionGraceDays: 100, AccountDeletionGraceDaysMax: 90},
		"an export range the host value is above":   {ExportMaxAuditEvents: 500, ExportMaxAuditEventsMax: 100},
		"an export maximum past the ceiling":        {ExportMaxAuditEventsMax: MaxExportMaxAuditEvents + 1},
		"an anonymous maximum past the sweep":       {AnonymousRetentionDaysMax: MaxAnonymousRetentionDays + 1},
		"an anonymous host window above the range":  {AnonymousRetentionDays: 400, AnonymousRetentionDaysMax: 365},
		"an anonymous floor above its maximum":      {AnonymousRetentionDaysMin: 50, AnonymousRetentionDaysMax: 40},
		"an anonymous maximum under the refresh":    {RefreshExpirySeconds: 30 * secondsPerDay, AnonymousRetentionDaysMax: 20},
	} {
		assert.Error(t, c.validateProjectBounds(), name)
	}
	assert.NoError(t, (&Config{
		AccountDeletionGraceDays: 30, AccountDeletionGraceDaysMin: 7, AccountDeletionGraceDaysMax: 90,
		AnonymousRetentionDays: 45, AnonymousRetentionDaysMax: 365, ExportMaxAuditEvents: 500,
	}).validateProjectBounds())
}
