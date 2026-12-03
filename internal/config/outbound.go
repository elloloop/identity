package config

import (
	"fmt"

	"github.com/elloloop/identity/pkg/netguard"
)

// OutboundPolicy is the policy every connection made on behalf of a project
// is checked against: public addresses, plus the operator's
// GATEWAY_OUTBOUND_ALLOW_CIDRS ranges, with the operator's
// GATEWAY_OUTBOUND_NAT64_PREFIXES unwrapped. It fails on a malformed list,
// which Validate surfaces at boot.
func (c *Config) OutboundPolicy() (*netguard.Policy, error) {
	allow, err := netguard.ParseCIDRs(c.OutboundAllowCIDRs)
	if err != nil {
		return nil, fmt.Errorf("config: GATEWAY_OUTBOUND_ALLOW_CIDRS: %w", err)
	}
	nat64, err := netguard.ParseNAT64Prefixes(c.OutboundNAT64Prefixes)
	if err != nil {
		return nil, fmt.Errorf("config: GATEWAY_OUTBOUND_NAT64_PREFIXES: %w", err)
	}
	return netguard.NewPolicy(allow, nat64), nil
}
