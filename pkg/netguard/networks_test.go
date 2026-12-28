package netguard

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPolicyAllowing(t *testing.T) {
	t.Parallel()
	inside := netip.MustParseAddr("10.1.2.3")
	configured := netip.MustParseAddr("192.168.0.1")
	allow, err := ParseCIDRs("192.168.0.0/16")
	require.NoError(t, err)
	nat64, err := ParseNAT64Prefixes("fd00:64::/96")
	require.NoError(t, err)

	t.Run("beside what the policy permits", func(t *testing.T) {
		t.Parallel()
		before := NewPolicy(allow, nat64)
		after, err := before.Allowing([]netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")})
		require.NoError(t, err)

		assert.NoError(t, after.Check(inside))
		assert.NoError(t, after.Check(configured))
		assert.NoError(t, after.Check(rfc6052(t, "fd00:64::/96", "8.8.8.8")), "the prefix is unwrapped as before")
		assert.ErrorIs(t, after.Check(netip.MustParseAddr("10.2.0.1")), ErrBlocked, "the network beside it")
		assert.ErrorIs(t, before.Check(inside), ErrBlocked, "the policy it was made from")
	})
	t.Run("of the default policy", func(t *testing.T) {
		t.Parallel()
		var before *Policy
		after, err := before.Allowing([]netip.Prefix{netip.MustParsePrefix("10.1.2.3/32")})
		require.NoError(t, err)
		assert.NoError(t, after.Check(inside))
		assert.ErrorIs(t, after.Check(configured), ErrBlocked)
	})
	t.Run("none", func(t *testing.T) {
		t.Parallel()
		after, err := NewPolicy(allow, nil).Allowing(nil)
		require.NoError(t, err)
		assert.NoError(t, after.Check(configured))
		assert.ErrorIs(t, after.Check(inside), ErrBlocked)
	})
	t.Run("an IPv4 network written as IPv6", func(t *testing.T) {
		t.Parallel()
		after, err := NewPolicy(nil, nil).Allowing([]netip.Prefix{netip.MustParsePrefix("::ffff:10.1.0.0/112")})
		require.NoError(t, err)
		assert.NoError(t, after.Check(inside))
	})
}

func TestPolicyAllowingRefuses(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		network netip.Prefix
		says    string
	}{
		"every address":     {netip.MustParsePrefix("0.0.0.0/0"), "matches every address"},
		"every IPv6 one":    {netip.MustParsePrefix("::/0"), "matches every address"},
		"bits of a host":    {netip.MustParsePrefix("10.0.0.1/8"), "write 10.0.0.0/8"},
		"not a network":     {netip.Prefix{}, "is not a CIDR"},
		"wider than mapped": {netip.MustParsePrefix("::ffff:0:0/80"), "wider than its IPv4 part"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			good := netip.MustParsePrefix("10.0.0.0/8")
			policy, err := NewPolicy(nil, nil).Allowing([]netip.Prefix{good, tc.network})
			assert.ErrorContains(t, err, tc.says)
			assert.Nil(t, policy)
		})
	}
}
