package netguard

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestPolicyCheckDefault(t *testing.T) {
	tests := []struct {
		name string
		addr string
		// reason is a substring of the refusal, or "" when the address is allowed.
		reason string
	}{
		// IPv4 refused ranges.
		{"unspecified", "0.0.0.0", "this-network"},
		{"this-network", "0.1.2.3", "this-network"},
		{"private 10/8 low", "10.0.0.0", "RFC 1918"},
		{"private 10/8 high", "10.255.255.255", "RFC 1918"},
		{"cgnat low", "100.64.0.1", "carrier-grade NAT"},
		{"cgnat high", "100.127.255.254", "carrier-grade NAT"},
		{"loopback", "127.0.0.1", "loopback"},
		{"loopback high", "127.255.255.254", "loopback"},
		{"metadata", "169.254.169.254", "link-local"},
		{"link-local", "169.254.0.1", "link-local"},
		{"private 172.16/12 low", "172.16.0.1", "RFC 1918"},
		{"private 172.16/12 high", "172.31.255.255", "RFC 1918"},
		{"protocol assignments", "192.0.0.8", "IETF protocol"},
		{"test-net-1", "192.0.2.10", "documentation"},
		{"6to4 relay anycast", "192.88.99.1", "6to4"},
		{"private 192.168/16", "192.168.1.1", "RFC 1918"},
		{"benchmarking", "198.19.255.255", "benchmarking"},
		{"test-net-2", "198.51.100.7", "documentation"},
		{"test-net-3", "203.0.113.7", "documentation"},
		{"multicast", "224.0.0.1", "multicast"},
		{"multicast high", "239.255.255.250", "multicast"},
		{"reserved", "240.0.0.1", "reserved"},
		{"broadcast", "255.255.255.255", "reserved or broadcast"},

		// IPv4 allowed neighbours of the refused ranges.
		{"public", "93.184.216.34", ""},
		{"just below 10/8", "9.255.255.255", ""},
		{"just above 10/8", "11.0.0.0", ""},
		{"just below cgnat", "100.63.255.255", ""},
		{"just above cgnat", "100.128.0.0", ""},
		{"just below 172.16/12", "172.15.255.255", ""},
		{"just above 172.16/12", "172.32.0.0", ""},
		{"just below link-local", "169.253.255.255", ""},
		{"just above link-local", "169.255.0.0", ""},
		{"just below 192.168/16", "192.167.255.255", ""},
		{"just below benchmarking", "198.17.255.255", ""},
		{"just above benchmarking", "198.20.0.0", ""},
		{"just below multicast", "223.255.255.255", ""},

		// IPv6 refused ranges.
		{"v6 unspecified", "::", "unspecified"},
		{"v6 loopback", "::1", "loopback"},
		{"v6 ipv4-compatible loopback", "::127.0.0.1", "IPv4-compatible"},
		{"v6 ipv4-compatible public", "::8.8.8.8", "IPv4-compatible"},
		{"v6 ULA fc", "fc00::1", "unique local"},
		{"v6 ULA fd", "fd12:3456:789a::1", "unique local"},
		{"v6 link-local", "fe80::1", "link-local"},
		{"v6 link-local with zone", "fe80::1%eth0", "link-local"},
		{"v6 site-local", "fec0::1", "site-local"},
		{"v6 multicast", "ff02::1", "multicast"},
		{"v6 discard", "100::1", "discard"},
		{"v6 local-use NAT64", "64:ff9b:1::1", "local-use NAT64"},
		{"v6 teredo", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "Teredo"},
		{"v6 IETF assignments", "2001:1::1", "IETF protocol"},
		{"v6 documentation", "2001:db8::1", "documentation"},
		{"v6 documentation 3fff", "3fff::1", "documentation"},
		{"v6 outside global unicast", "4000::1", "not a global unicast"},
		{"v6 reserved low", "1::1", "not a global unicast"},
		{"v6 SRv6 SIDs", "5f00::1", "not a global unicast"},

		// IPv4 carried inside IPv6.
		{"mapped loopback", "::ffff:127.0.0.1", "loopback"},
		{"mapped metadata", "::ffff:169.254.169.254", "link-local"},
		{"mapped private", "::ffff:10.1.2.3", "RFC 1918"},
		{"mapped hex form private", "::ffff:c0a8:0101", "RFC 1918"},
		{"mapped unspecified", "::ffff:0.0.0.0", "this-network"},
		{"nat64 loopback", "64:ff9b::7f00:1", "wraps 127.0.0.1"},
		{"nat64 metadata", "64:ff9b::a9fe:a9fe", "wraps 169.254.169.254"},
		{"6to4 private", "2002:0a00:0001::1", "wraps 10.0.0.1"},
		{"6to4 loopback", "2002:7f00:0001::1", "wraps 127.0.0.1"},

		// IPv6 allowed.
		{"v6 public", "2606:4700:4700::1111", ""},
		{"v6 public google", "2001:4860:4860::8888", ""},
		{"mapped public", "::ffff:93.184.216.34", ""},
		{"nat64 public", "64:ff9b::5db8:d822", ""},
		{"6to4 public", "2002:5db8:d822::1", ""},
	}
	var p *Policy
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := p.Check(netip.MustParseAddr(tc.addr))
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("Check(%s) = %v, want allowed", tc.addr, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Check(%s) allowed, want refusal containing %q", tc.addr, tc.reason)
			}
			if !errors.Is(err, ErrBlocked) {
				t.Fatalf("Check(%s) = %v, want it to wrap ErrBlocked", tc.addr, err)
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("Check(%s) = %q, want it to mention %q", tc.addr, err, tc.reason)
			}
		})
	}
}

func TestPolicyCheckInvalidAddress(t *testing.T) {
	var p *Policy
	if err := p.Check(netip.Addr{}); !errors.Is(err, ErrBlocked) {
		t.Fatalf("Check(zero) = %v, want ErrBlocked", err)
	}
}

func TestPolicyAllowRanges(t *testing.T) {
	allow, err := ParseCIDRs("10.20.0.0/16, 192.168.5.0/24 fd00:1234::/32")
	if err != nil {
		t.Fatal(err)
	}
	p := NewPolicy(allow, nil)
	tests := []struct {
		addr    string
		allowed bool
	}{
		{"10.20.0.1", true},
		{"10.20.255.255", true},
		{"10.21.0.1", false},
		{"10.19.255.255", false},
		{"192.168.5.200", true},
		{"192.168.6.1", false},
		{"fd00:1234::1", true},
		{"fd00:1235::1", false},
		{"::ffff:10.20.3.4", true},
		{"::ffff:10.21.3.4", false},
		{"64:ff9b::a14:0301", true},
		{"64:ff9b::a15:0301", false},
		{"127.0.0.1", false},
		{"169.254.169.254", false},
	}
	for _, tc := range tests {
		t.Run(tc.addr, func(t *testing.T) {
			err := p.Check(netip.MustParseAddr(tc.addr))
			if tc.allowed && err != nil {
				t.Fatalf("Check(%s) = %v, want allowed by the operator range", tc.addr, err)
			}
			if !tc.allowed && !errors.Is(err, ErrBlocked) {
				t.Fatalf("Check(%s) = %v, want refused", tc.addr, err)
			}
		})
	}
}

func TestNewPolicyCopiesRanges(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	p := NewPolicy(allow, nil)
	allow[0] = netip.MustParsePrefix("11.0.0.0/8")
	if err := p.Check(netip.MustParseAddr("10.1.1.1")); err != nil {
		t.Fatalf("a later change to the caller's slice altered the policy: %v", err)
	}
}

func FuzzPolicyCheck(f *testing.F) {
	for _, seed := range []string{
		"127.0.0.1", "::1", "10.0.0.1", "169.254.169.254", "::ffff:127.0.0.1", "64:ff9b::7f00:1",
		"2002:7f00:1::1", "fe80::1%eth0", "93.184.216.34", "2606:4700:4700::1111", "::", "0.0.0.0",
		"fd00::1", "100.64.0.1", "224.0.0.1", "::127.0.0.1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return
		}
		var p *Policy
		err = p.Check(addr)

		// The verdict is a pure function of the address.
		if again := p.Check(addr); (err == nil) != (again == nil) {
			t.Fatalf("Check(%s) is not deterministic", addr)
		}
		// A refusal always carries the sentinel and never panics building its message.
		if err != nil {
			if !errors.Is(err, ErrBlocked) {
				t.Fatalf("Check(%s) = %v, want ErrBlocked", addr, err)
			}
			_ = err.Error()
		}
		// Neither a zone nor an IPv4-mapped spelling changes the verdict.
		plain := addr.WithZone("")
		if got := p.Check(plain); (got == nil) != (err == nil) {
			t.Fatalf("Check(%s) disagrees with Check(%s) once the zone is dropped", addr, plain)
		}
		if plain.Is4() {
			mapped := netip.AddrFrom16(plain.As16())
			if got := p.Check(mapped); (got == nil) != (err == nil) {
				t.Fatalf("Check(%s) disagrees with its mapped form %s", plain, mapped)
			}
		}
		// Anything the standard library calls non-global must be refused.
		unmapped := plain.Unmap()
		nonGlobal := unmapped.IsLoopback() || unmapped.IsPrivate() || unmapped.IsLinkLocalUnicast() ||
			unmapped.IsLinkLocalMulticast() || unmapped.IsMulticast() || unmapped.IsUnspecified() ||
			unmapped.IsInterfaceLocalMulticast()
		if nonGlobal && err == nil {
			t.Fatalf("Check(%s) allowed an address the standard library classifies as non-global", addr)
		}
	})
}
