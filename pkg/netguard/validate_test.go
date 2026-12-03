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

func TestValidateHost(t *testing.T) {
	tests := []struct {
		name string
		host string
		err  string
	}{
		{name: "name", host: "smtp.example.com"},
		{name: "single label", host: "mailhost"},
		{name: "trailing dot", host: "smtp.example.com."},
		{name: "underscore", host: "smtp_1.example.com"},
		{name: "ipv4", host: "203.0.113.9"},
		{name: "ipv6", host: "2001:db8::25"},
		{name: "empty", host: "", err: "is required"},
		{name: "scheme", host: "smtp://smtp.example.com", err: "bare host name"},
		{name: "port", host: "smtp.example.com:587", err: "bare host name"},
		{name: "path", host: "smtp.example.com/x", err: "bare host name"},
		{name: "credentials", host: "user@smtp.example.com", err: "bare host name"},
		{name: "space", host: "smtp .example.com", err: "bare host name"},
		{name: "bracketed ipv6", host: "[::1]", err: "bare host name"},
		{name: "empty label", host: "smtp..example.com", err: "not a valid host name"},
		{name: "leading hyphen", host: "-smtp.example.com", err: "not a valid host name"},
		{name: "trailing hyphen", host: "smtp-.example.com", err: "not a valid host name"},
		{name: "non-ascii", host: "smtp.exämple.com", err: "not a valid host name"},
		{name: "long label", host: strings.Repeat("a", 64) + ".example.com", err: "not a valid host name"},
		{name: "long name", host: strings.Repeat("a.", 130) + "com", err: "longer than"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateHost(tc.host, "email.smtp.host")
			if tc.err == "" {
				if err != nil {
					t.Fatalf("ValidateHost(%q) = %v", tc.host, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("ValidateHost(%q) = %v, want it to contain %q", tc.host, err, tc.err)
			}
		})
	}
}

func TestValidatePort(t *testing.T) {
	tests := []struct {
		name    string
		port    int
		allowed []int
		err     string
	}{
		{name: "listed", port: 587, allowed: SMTPPorts},
		{name: "any when no list", port: 8443},
		{name: "unlisted", port: 22, allowed: SMTPPorts, err: "use one of 25, 465, 587, 2525"},
		{name: "zero", port: 0, allowed: SMTPPorts, err: "not a valid port"},
		{name: "negative", port: -1, err: "not a valid port"},
		{name: "too large", port: 65536, err: "not a valid port"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePort(tc.port, tc.allowed, "email.smtp.port")
			if tc.err == "" {
				if err != nil {
					t.Fatalf("ValidatePort(%d) = %v", tc.port, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("ValidatePort(%d) = %v, want it to contain %q", tc.port, err, tc.err)
			}
		})
	}
}
