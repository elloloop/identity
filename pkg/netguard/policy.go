// Package netguard guards the connections identity makes to a host or URL
// that a project supplied. A project owner must not be able to point the
// server at its own loopback, at another machine on the private network, or
// at a cloud metadata service, so every such connection goes through a
// Dialer whose Policy checks the address a name resolved to, at the moment of
// the dial.
//
// Checking the resolved address at dial time, rather than the name when the
// setting is saved, is what defeats DNS rebinding: a name that was public
// when it was written and resolves to a private address later is refused when
// it is used.
package netguard

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrBlocked is the error every refused address wraps, so a caller can tell a
// guard refusal from a network failure with errors.Is.
var ErrBlocked = errors.New("outbound address not allowed")

// BlockedError says which address was refused and why.
type BlockedError struct {
	Addr   netip.Addr
	Reason string
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("outbound connection to %s refused: %s", e.Addr, e.Reason)
}

// Unwrap lets errors.Is(err, ErrBlocked) match.
func (e *BlockedError) Unwrap() error { return ErrBlocked }

type blockedRange struct {
	prefix netip.Prefix
	reason string
}

const (
	reasonNotGlobal      = "not a global unicast address"
	reasonInvalidAddress = "not a valid address"
)

// blockedRanges lists the special-purpose ranges that are never reachable
// from the public internet, from the IANA special-purpose registries. Order
// matters only for the reason reported: the first match names the address.
var blockedRanges = []blockedRange{
	{netip.MustParsePrefix("0.0.0.0/8"), "this-network or unspecified address"},
	{netip.MustParsePrefix("10.0.0.0/8"), "private network (RFC 1918)"},
	{netip.MustParsePrefix("100.64.0.0/10"), "carrier-grade NAT (RFC 6598)"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local, including cloud metadata services"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private network (RFC 1918)"},
	{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignments"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation range"},
	{netip.MustParsePrefix("192.88.99.0/24"), "6to4 relay anycast"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private network (RFC 1918)"},
	{netip.MustParsePrefix("198.18.0.0/15"), "network benchmarking"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation range"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation range"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved or broadcast"},

	{netip.MustParsePrefix("::/128"), "unspecified address"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	{netip.MustParsePrefix("::/96"), "IPv4-compatible IPv6 address"},
	{netip.MustParsePrefix("100::/64"), "discard-only range"},
	{netip.MustParsePrefix("64:ff9b:1::/48"), "local-use NAT64"},
	{netip.MustParsePrefix("2001::/23"), "IETF protocol assignments, including Teredo"},
	{netip.MustParsePrefix("2001:db8::/32"), "documentation range"},
	{netip.MustParsePrefix("3fff::/20"), "documentation range"},
	{netip.MustParsePrefix("fc00::/7"), "unique local address (private network)"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
	{netip.MustParsePrefix("fec0::/10"), "site-local"},
	{netip.MustParsePrefix("ff00::/8"), "multicast"},
}

// nat64ReservedOctet is the octet RFC 6052 leaves out of an embedded IPv4
// address (bits 64 to 71).
const nat64ReservedOctet = 8

var (
	globalUnicastV6 = netip.MustParsePrefix("2000::/3")
	nat64WellKnown  = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour       = netip.MustParsePrefix("2002::/16")
)

// Policy decides which resolved addresses an outbound connection may reach.
// Every address that is not global unicast is refused, except those inside a
// range the operator allowed for a self-hosted setup. A nil *Policy is the
// default policy: nothing is allowed back in and only the well-known NAT64
// prefix is unwrapped.
type Policy struct {
	allow []netip.Prefix
	nat64 []netip.Prefix
}

// NewPolicy returns a policy that also permits the operator's allow ranges, as
// ParseCIDRs returns them, and unwraps the operator's network-specific NAT64
// prefixes, as ParseNAT64Prefixes returns them, besides the well-known one.
func NewPolicy(allow, nat64 []netip.Prefix) *Policy {
	return &Policy{
		allow: append([]netip.Prefix(nil), allow...),
		nat64: append([]netip.Prefix(nil), nat64...),
	}
}

// Check returns nil when a connection to addr is permitted, and a
// *BlockedError otherwise. An IPv6 form that wraps an IPv4 address (mapped,
// NAT64, 6to4) is judged by the IPv4 address inside it.
func (p *Policy) Check(addr netip.Addr) error {
	if !addr.IsValid() {
		return &BlockedError{Addr: addr, Reason: reasonInvalidAddress}
	}
	addr = addr.Unmap().WithZone("")
	if p.allows(addr) {
		return nil
	}
	if inner, ok := p.embeddedIPv4(addr); ok {
		if err := p.Check(inner); err != nil {
			return &BlockedError{Addr: addr, Reason: fmt.Sprintf("wraps %s: %s", inner, reasonOf(err))}
		}
		return nil
	}
	for _, r := range blockedRanges {
		if r.prefix.Contains(addr) {
			return &BlockedError{Addr: addr, Reason: r.reason}
		}
	}
	if addr.Is6() && !globalUnicastV6.Contains(addr) {
		return &BlockedError{Addr: addr, Reason: reasonNotGlobal}
	}
	return nil
}

func (p *Policy) allows(addr netip.Addr) bool {
	if p == nil {
		return false
	}
	for _, r := range p.allow {
		if r.Contains(addr) {
			return true
		}
	}
	return false
}

// embeddedIPv4 returns the IPv4 address carried by a NAT64 (RFC 6052) or
// 6to4 (RFC 3056) address, which a gateway turns into a connection to that
// IPv4 address. The well-known NAT64 prefix is always unwrapped; a network that
// runs its own prefix names it in the policy.
func (p *Policy) embeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	if sixToFour.Contains(addr) {
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	if nat64WellKnown.Contains(addr) {
		return nat64Embedded(b, nat64WellKnown.Bits()), true
	}
	if p != nil {
		for _, prefix := range p.nat64 {
			if prefix.Contains(addr) {
				return nat64Embedded(b, prefix.Bits()), true
			}
		}
	}
	return netip.Addr{}, false
}

// nat64Embedded reads the IPv4 address out of addr, which sits in a NAT64
// prefix of the given length. RFC 6052 section 2.2 places the four octets
// right after the prefix and skips bits 64 to 71, which must stay zero.
func nat64Embedded(addr [16]byte, prefixBits int) netip.Addr {
	var v4 [4]byte
	idx := prefixBits / 8
	for i := range v4 {
		if idx == nat64ReservedOctet {
			idx++
		}
		v4[i] = addr[idx]
		idx++
	}
	return netip.AddrFrom4(v4)
}

func reasonOf(err error) string {
	var blocked *BlockedError
	if errors.As(err, &blocked) {
		return blocked.Reason
	}
	return err.Error()
}
