package app

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/netguard"
)

// A project names its own SMTP host, so unless a deployment injects a dialer
// the connection goes through the outbound guard: an address on the server's
// own network is refused before any connection is made, and a port the guard
// does not list is refused first.
func TestProjectSMTPDialer_DefaultsToTheOutboundGuard(t *testing.T) {
	t.Parallel()
	dialer, err := projectSMTPDialer(Deps{Config: &config.Config{}})
	require.NoError(t, err)

	for _, host := range []string{"127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"} {
		_, err := dialer.DialSMTP(context.Background(), host, 587, nil)
		require.Error(t, err, host)
		assert.ErrorIs(t, err, netguard.ErrBlocked, host)
	}
	_, err = dialer.DialSMTP(context.Background(), "203.0.113.9", 6379, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not allowed")
}

func TestProjectSMTPDialer_TheOperatorsAllowListWidensIt(t *testing.T) {
	t.Parallel()
	dialer, err := projectSMTPDialer(Deps{Config: &config.Config{OutboundAllowCIDRs: "127.0.0.0/8"}})
	require.NoError(t, err)
	// Nothing listens on the port, so the error is the dial's own, not the guard's.
	_, err = dialer.DialSMTP(context.Background(), "127.0.0.1", 2525, nil)
	require.Error(t, err)
	assert.NotErrorIs(t, err, netguard.ErrBlocked)
}

func TestProjectSMTPDialer_AMalformedPolicyIsRefused(t *testing.T) {
	t.Parallel()
	_, err := projectSMTPDialer(Deps{Config: &config.Config{OutboundAllowCIDRs: "not-a-cidr"}})
	require.Error(t, err)
}

type recordedDialer struct{ called bool }

func (d *recordedDialer) DialSMTP(context.Context, string, int, *tls.Config) (net.Conn, error) {
	d.called = true
	return nil, errors.New("injected")
}

func TestProjectSMTPDialer_AnInjectedDialerIsUsed(t *testing.T) {
	t.Parallel()
	injected := &recordedDialer{}
	dialer, err := projectSMTPDialer(Deps{Config: &config.Config{}, SMTPDialer: injected})
	require.NoError(t, err)
	_, _ = dialer.DialSMTP(context.Background(), "smtp.example.com", 587, nil)
	assert.True(t, injected.called)
}
