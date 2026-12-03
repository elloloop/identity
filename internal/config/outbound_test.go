package config

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/elloloop/identity/pkg/netguard"
)

func TestOutboundAllowCIDRs_DefaultsToEmpty(t *testing.T) {
	clearGatewayEnv(t)
	cfg := Load()
	if cfg.OutboundAllowCIDRs != "" {
		t.Fatalf("OutboundAllowCIDRs = %q, want empty by default", cfg.OutboundAllowCIDRs)
	}
	policy, err := cfg.OutboundPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.Check(netip.MustParseAddr("10.0.0.1")); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("default policy allowed a private address: %v", err)
	}
}

func TestOutboundAllowCIDRs_LoadsAndAllows(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("GATEWAY_OUTBOUND_ALLOW_CIDRS", "10.20.0.0/16, fd00:20::/32")
	cfg := Load()
	policy, err := cfg.OutboundPolicy()
	if err != nil {
		t.Fatal(err)
	}
	for addr, allowed := range map[string]bool{
		"10.20.1.1":    true,
		"fd00:20::1":   true,
		"10.21.0.1":    false,
		"169.254.1.1":  false,
		"127.0.0.1":    false,
		"fd00:21::1":   false,
		"93.184.216.1": true,
	} {
		err := policy.Check(netip.MustParseAddr(addr))
		if allowed != (err == nil) {
			t.Errorf("Check(%s) = %v, allowed want %v", addr, err, allowed)
		}
	}
}

func TestOutboundNAT64Prefixes_DefaultsToEmptyAndUnwrapsWhenSet(t *testing.T) {
	clearGatewayEnv(t)
	if got := Load().OutboundNAT64Prefixes; got != "" {
		t.Fatalf("OutboundNAT64Prefixes = %q, want empty by default", got)
	}

	// 10.1.2.3 inside a /96 prefix of the operator's network.
	inside := netip.MustParseAddr("2a0f:ffff:1:2::a01:203")
	policy, err := Load().OutboundPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.Check(inside); err != nil {
		t.Fatalf("with no prefix named the address looks public: %v", err)
	}

	t.Setenv("GATEWAY_OUTBOUND_NAT64_PREFIXES", "2a0f:ffff:1:2::/96")
	policy, err = Load().OutboundPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.Check(inside); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("with the prefix named, Check = %v, want the private IPv4 inside refused", err)
	}
}

func TestValidate_OutboundNAT64PrefixesRefusesMalformedList(t *testing.T) {
	for name, raw := range map[string]string{
		"not a cidr":  "nat64.example.test",
		"ipv4":        "10.0.0.0/8",
		"bad length":  "2001:db8::/80",
		"host bits":   "2001:db8:1::/32",
		"one bad one": "2001:db8::/32, nope",
	} {
		t.Run(name, func(t *testing.T) {
			clearGatewayEnv(t)
			cfg := Load()
			cfg.OutboundNAT64Prefixes = raw
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "GATEWAY_OUTBOUND_NAT64_PREFIXES") {
				t.Fatalf("Validate = %v, want a refusal naming GATEWAY_OUTBOUND_NAT64_PREFIXES", err)
			}
		})
	}
}

func TestOutboundAllowCIDRs_AcceptsCommasAndWhitespace(t *testing.T) {
	clearGatewayEnv(t)
	cfg := Load()
	cfg.OutboundAllowCIDRs = "10.20.0.0/16 10.30.0.0/16,10.40.0.0/16\n10.50.0.0/16"
	policy, err := cfg.OutboundPolicy()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.20.0.1", "10.30.0.1", "10.40.0.1", "10.50.0.1"} {
		if err := policy.Check(netip.MustParseAddr(addr)); err != nil {
			t.Errorf("Check(%s) = %v, want it allowed by its range", addr, err)
		}
	}
}

func TestValidate_OutboundAllowCIDRsRefusesMalformedList(t *testing.T) {
	for name, raw := range map[string]string{
		"not a cidr": "internal.example.test",
		"host bits":  "10.0.0.1/8",
		"everything": "0.0.0.0/0",
		"one bad":    "10.0.0.0/8, nope",
	} {
		t.Run(name, func(t *testing.T) {
			clearGatewayEnv(t)
			cfg := Load()
			cfg.OutboundAllowCIDRs = raw
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "GATEWAY_OUTBOUND_ALLOW_CIDRS") {
				t.Fatalf("Validate = %v, want a refusal naming GATEWAY_OUTBOUND_ALLOW_CIDRS", err)
			}
		})
	}
}
