package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const inviteOnlyJSON = `{"access":{"mode":"invite","admit_tenant_invitations":true}}`

func TestParseProjectConfig_AdmitTenantInvitationsNeedsInviteMode(t *testing.T) {
	for _, mode := range []string{AccessModeOpen, AccessModeClosed} {
		_, err := ParseProjectConfig(`{"access":{"mode":"` + mode + `","admit_tenant_invitations":true}}`)
		require.Error(t, err, mode)
	}
	_, err := ParseProjectConfig(`{"access":{"mode":"allowlist","allowed_domains":["example.com"],"admit_tenant_invitations":true}}`)
	require.Error(t, err)
	cfg, err := ParseProjectConfig(inviteOnlyJSON)
	require.NoError(t, err)
	assert.True(t, cfg.Access.AdmitTenantInvitations)
}
