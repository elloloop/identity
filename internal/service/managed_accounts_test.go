package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Managed accounts are a per-project opt-in: both keys default off, the
// self-service extension needs the first, and either is valid with every
// access mode.
func TestParseProjectConfig_AdmitManagedAccounts(t *testing.T) {
	off, err := ParseProjectConfig(`{"access":{"mode":"invite"}}`)
	require.NoError(t, err)
	assert.False(t, off.Access.AdmitManagedAccounts, "off by default")
	assert.False(t, off.Access.AdmitManagedAccountsSelfService, "off by default")

	_, err = ParseProjectConfig(`{"access":{"mode":"invite","admit_managed_accounts_self_service":true}}`)
	require.ErrorContains(t, err, "admit_managed_accounts_self_service is only valid with admit_managed_accounts")

	for _, mode := range []string{AccessModeOpen, AccessModeClosed, AccessModeInvite, ""} {
		cfg, err := ParseProjectConfig(`{"access":{"mode":"` + mode + `","admit_managed_accounts":true,"admit_managed_accounts_self_service":true}}`)
		require.NoError(t, err, mode)
		assert.True(t, cfg.Access.AdmitManagedAccounts, mode)
		assert.True(t, cfg.Access.AdmitManagedAccountsSelfService, mode)
	}
}
