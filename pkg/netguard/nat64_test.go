package netguard

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// rfc6052 builds the address the RFC 6052 table (section 2.2) gives for v4
// inside prefix, spelling out each layout rather than computing it.
func rfc6052(t *testing.T, prefix, v4 string) netip.Addr {
	t.Helper()
	p := netip.MustParsePrefix(prefix)
	b := p.Addr().As16()
	o := netip.MustParseAddr(v4).As4()
	switch p.Bits() {
	case 32:
		copy(b[4:8], o[:])
	case 40:
		copy(b[5:8], o[:3])
		b[9] = o[3]
	case 48:
		copy(b[6:8], o[:2])
		copy(b[9:11], o[2:])
	case 56:
		b[7] = o[0]
		copy(b[9:12], o[1:])
	case 64:
		copy(b[9:13], o[:])
	case 96:
		copy(b[12:16], o[:])
	default:
		t.Fatalf("no RFC 6052 layout for /%d", p.Bits())
	}
	return netip.AddrFrom16(b)
}

func TestRFC6052HelperMatchesTheRFCExamples(t *testing.T) {
	// The example addresses of RFC 6052 section 2.4 for 192.0.2.33.
	for prefix, want := range map[string]string{
		"2001:db8::/32":         "2001:db8:c000:221::",
		"2001:db8:100::/40":     "2001:db8:1c0:2:21::",
		"2001:db8:122::/48":     "2001:db8:122:c000:2:2100::",
		"2001:db8:122:300::/56": "2001:db8:122:3c0:0:221::",
		"2001:db8:122:344::/64": "2001:db8:122:344:c0:2:2100:0",
		"2001:db8:122:344::/96": "2001:db8:122:344::c000:221",
	} {
		if got := rfc6052(t, prefix, "192.0.2.33"); got != netip.MustParseAddr(want) {
			t.Errorf("%s: helper built %s, RFC says %s", prefix, got, want)
		}
	}
}

func TestPolicyUnwrapsConfiguredNAT64Prefixes(t *testing.T) {
	prefixes := []string{
		"2a0f:aaaa::/32", "2a0f:bbbb:100::/40", "2a0f:cccc:1::/48",
		"2a0f:dddd:1:100::/56", "2a0f:eeee:1:2::/64", "2a0f:ffff:1:2::/96",
	}
	var nat64 []netip.Prefix
	for _, p := range prefixes {
		nat64 = append(nat64, netip.MustParsePrefix(p))
	}
	configured := NewPolicy(nil, nat64)
	var unconfigured *Policy

	for _, prefix := range prefixes {
		t.Run(prefix, func(t *testing.T) {
			private := rfc6052(t, prefix, "10.1.2.3")
			metadata := rfc6052(t, prefix, "169.254.169.254")
			public := rfc6052(t, prefix, "93.184.216.34")

			for _, addr := range []netip.Addr{private, metadata} {
				err := configured.Check(addr)
				if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "wraps") {
					t.Errorf("configured: Check(%s) = %v, want a refusal of the IPv4 address inside", addr, err)
				}
				// Without the operator naming the prefix the address looks like
				// any other global one, which is the hole this setting closes.
				if err := unconfigured.Check(addr); err != nil {
					t.Errorf("unconfigured: Check(%s) = %v, want it allowed as an ordinary global address", addr, err)
				}
			}
			if err := configured.Check(public); err != nil {
				t.Errorf("configured: Check(%s) = %v, want the public IPv4 inside allowed", public, err)
			}
		})
	}

	if err := configured.Check(netip.MustParseAddr("2a0f:aaaa:5db8:d822::1")); err != nil {
		t.Errorf("an address outside every configured prefix must be judged on its own: %v", err)
	}
}

func TestPolicyConfiguredNAT64PrefixOverridesBlockedRange(t *testing.T) {
	// A network may run its prefix inside a range that is otherwise refused,
	// such as the local-use prefix of RFC 8215; what matters is the IPv4 inside.
	prefix := netip.MustParsePrefix("64:ff9b:1::/48")
	p := NewPolicy(nil, []netip.Prefix{prefix})
	if err := p.Check(rfc6052(t, prefix.String(), "93.184.216.34")); err != nil {
		t.Errorf("public IPv4 inside a configured prefix: %v", err)
	}
	if err := p.Check(rfc6052(t, prefix.String(), "10.1.2.3")); !errors.Is(err, ErrBlocked) {
		t.Errorf("private IPv4 inside a configured prefix: %v, want ErrBlocked", err)
	}
}

func TestNewPolicyCopiesNAT64Prefixes(t *testing.T) {
	nat64 := []netip.Prefix{netip.MustParsePrefix("2a0f:ffff:1:2::/96")}
	p := NewPolicy(nil, nat64)
	nat64[0] = netip.MustParsePrefix("2a0f:1111::/96")
	if err := p.Check(rfc6052(t, "2a0f:ffff:1:2::/96", "10.0.0.1")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("a later change to the caller's slice altered the policy: %v", err)
	}
}

func TestParseNAT64Prefixes(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []string
		err  string
	}{
		{name: "empty", raw: "", want: nil},
		{name: "one", raw: "2001:db8:64::/96", want: []string{"2001:db8:64::/96"}},
		{name: "every length", raw: "2001:db8::/32, 2001:db8:100::/40\n2001:db8:1::/48 2001:db8:1:100::/56,2001:db8:1:2::/64", want: []string{
			"2001:db8::/32", "2001:db8:100::/40", "2001:db8:1::/48", "2001:db8:1:100::/56", "2001:db8:1:2::/64",
		}},
		{name: "not a cidr", raw: "2001:db8::", err: "is not a CIDR"},
		{name: "ipv4", raw: "10.0.0.0/8", err: "not an IPv6 network"},
		{name: "mapped", raw: "::ffff:10.0.0.0/104", err: "not an IPv6 network"},
		{name: "length not in RFC 6052", raw: "2001:db8::/80", err: "RFC 6052 allows"},
		{name: "length 128", raw: "2001:db8::1/128", err: "RFC 6052 allows"},
		{name: "host bits", raw: "2001:db8:1::/32", err: "write 2001:db8::/32"},
		{name: "second entry bad", raw: "2001:db8::/32, nope", err: `"nope"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseNAT64Prefixes(tc.raw)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("ParseNAT64Prefixes(%q) error = %v, want one containing %q", tc.raw, err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseNAT64Prefixes(%q) = %v", tc.raw, err)
			}
			var gotStr []string
			for _, p := range got {
				gotStr = append(gotStr, p.String())
			}
			if strings.Join(gotStr, " ") != strings.Join(tc.want, " ") {
				t.Fatalf("ParseNAT64Prefixes(%q) = %v, want %v", tc.raw, gotStr, tc.want)
			}
		})
	}
}
