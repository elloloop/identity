package service

import "net/netip"

// ipv6RateLimitPrefixBits is the prefix an IPv6 caller is budgeted by. One
// subscriber is routinely handed a whole /64 and can send from any address
// in it, so a budget per address would give one caller 2^64 of them.
const ipv6RateLimitPrefixBits = 64

// RateLimitSubject is who a per-address budget charges for a request from
// ip: an IPv4 address itself, and an IPv6 address's /64. An IPv4-mapped
// IPv6 address counts as its IPv4 address, and a zone is ignored. Every
// limiter keyed on the client's address keys on this, never on the address
// as given. A value that is not an address is returned unchanged, so it is
// still a budget of its own.
func RateLimitSubject(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.Prefix(ipv6RateLimitPrefixBits)
	if err != nil {
		return ip
	}
	return prefix.String()
}
