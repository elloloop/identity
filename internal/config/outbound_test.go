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
