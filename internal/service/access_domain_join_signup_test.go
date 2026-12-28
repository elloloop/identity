package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	domainJoinJSON = `{"access":{"mode":"invite","admit_domain_join":true}}`
)

func TestParseProjectConfig_AdmitDomainJoinNeedsInviteMode(t *testing.T) {
	for _, mode := range []string{AccessModeOpen, AccessModeClosed, ""} {
		_, err := ParseProjectConfig(`{"access":{"mode":"` + mode + `","admit_domain_join":true}}`)
		require.Error(t, err, mode)
	}
	_, err := ParseProjectConfig(`{"access":{"mode":"allowlist","allowed_domains":["example.com"],"admit_domain_join":true}}`)
	require.Error(t, err)
	cfg, err := ParseProjectConfig(domainJoinJSON)
	require.NoError(t, err)
	assert.True(t, cfg.Access.AdmitDomainJoin)
	off, err := ParseProjectConfig(`{"access":{"mode":"invite"}}`)
	require.NoError(t, err)
	assert.False(t, off.Access.AdmitDomainJoin, "off by default")
}
