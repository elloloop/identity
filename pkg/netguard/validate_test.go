package netguard

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseCIDRs(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []string
		err  string
	}{
		{name: "empty", raw: "", want: nil},
		{name: "blank", raw: " \n\t ", want: nil},
		{name: "one", raw: "10.0.0.0/8", want: []string{"10.0.0.0/8"}},
		{name: "commas and spaces", raw: "10.0.0.0/8, 192.168.0.0/16\nfd00::/8", want: []string{"10.0.0.0/8", "192.168.0.0/16", "fd00::/8"}},
		{name: "trailing comma", raw: "10.0.0.0/8,", want: []string{"10.0.0.0/8"}},
		{name: "single host", raw: "10.1.2.3/32", want: []string{"10.1.2.3/32"}},
		{name: "mapped range becomes ipv4", raw: "::ffff:10.0.0.0/104", want: []string{"10.0.0.0/8"}},
		{name: "not a cidr", raw: "10.0.0.0", err: `"10.0.0.0" is not a CIDR`},
		{name: "garbage", raw: "internal", err: `"internal" is not a CIDR`},
		{name: "host bits", raw: "10.0.0.1/8", err: "write 10.0.0.0/8"},
		{name: "everything v4", raw: "0.0.0.0/0", err: "matches every address"},
		{name: "everything v6", raw: "::/0", err: "matches every address"},
		{name: "wide mapped", raw: "::ffff:0:0/80", err: "wider than its IPv4 part"},
		{name: "second entry bad", raw: "10.0.0.0/8, nope", err: `"nope"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseCIDRs(tc.raw)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("ParseCIDRs(%q) error = %v, want one containing %q", tc.raw, err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseCIDRs(%q) = %v", tc.raw, err)
			}
			var gotStr []string
			for _, p := range got {
				gotStr = append(gotStr, p.String())
			}
			if strings.Join(gotStr, " ") != strings.Join(tc.want, " ") {
				t.Fatalf("ParseCIDRs(%q) = %v, want %v", tc.raw, gotStr, tc.want)
			}
		})
	}
}

func TestParseCIDRsReturnsMaskedPrefixes(t *testing.T) {
	got, err := ParseCIDRs("fe80::1%eth0/10")
	if err == nil {
		t.Fatalf("ParseCIDRs accepted a zoned prefix: %v", got)
	}
	got, err = ParseCIDRs("10.0.0.0/8")
	if err != nil || got[0] != netip.MustParsePrefix("10.0.0.0/8") {
		t.Fatalf("ParseCIDRs = %v, %v", got, err)
	}
}

func TestValidateHTTPSURL(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		err  string
	}{
		{name: "https", raw: "https://idp.example.com/.well-known/openid-configuration"},
		{name: "https with port", raw: "https://idp.example.com:8443/jwks"},
		{name: "ip literal is a dial-time matter", raw: "https://203.0.113.9/jwks"},
		{name: "http", raw: "http://idp.example.com/jwks", err: "must be an absolute https:// URL"},
		{name: "no scheme", raw: "idp.example.com/jwks", err: "must be an absolute https:// URL"},
		{name: "other scheme", raw: "ftp://idp.example.com/jwks", err: "must be an absolute https:// URL"},
		{name: "no host", raw: "https:///jwks", err: "has no host"},
		{name: "credentials", raw: "https://user:pass@idp.example.com/jwks", err: "must not embed credentials"},
		{name: "user only", raw: "https://user@idp.example.com/jwks", err: "must not embed credentials"},
		{name: "port zero", raw: "https://idp.example.com:0/jwks", err: "invalid port"},
		{name: "port too large", raw: "https://idp.example.com:70000/jwks", err: "invalid port"},
		{name: "unparseable", raw: "https://idp.example.com/%zz", err: "is not a valid URL"},
		{name: "unparseable with credentials", raw: "https://user:pass@idp.example.com/%zz", err: "is not a valid URL"},
		{name: "http with credentials", raw: "http://user:pass@idp.example.com/jwks", err: "must be an absolute https:// URL"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateHTTPSURL(tc.raw, "oauth.oidc.issuer")
			if tc.err == "" {
				if err != nil {
					t.Fatalf("ValidateHTTPSURL(%q) = %v", tc.raw, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("ValidateHTTPSURL(%q) = %v, want it to contain %q", tc.raw, err, tc.err)
			}
			if !strings.Contains(err.Error(), "oauth.oidc.issuer") {
				t.Fatalf("error %q does not name the setting", err)
			}
			if strings.Contains(err.Error(), "pass") || strings.Contains(err.Error(), tc.raw) {
				t.Fatalf("error %q repeats the URL", err)
			}
		})
	}
}
