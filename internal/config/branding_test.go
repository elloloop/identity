package config

import (
	"strings"
	"testing"
)

func TestLoad_BrandingDefaults(t *testing.T) {
	c := Load()
	if c.BrandingOwnersMayChooseHostDefault {
		t.Error("owners may choose the host's branding by default; only the operator should")
	}
	if c.TOTPIssuer != DefaultTOTPIssuer {
		t.Errorf("issuer = %q, want the neutral %q", c.TOTPIssuer, DefaultTOTPIssuer)
	}
	if c.HasBrandingHostDefault() {
		t.Error("an unconfigured host reports branding defaults")
	}

	t.Setenv("GATEWAY_BRANDING_OWNERS_MAY_CHOOSE_HOST_DEFAULT", "true")
	if !Load().BrandingOwnersMayChooseHostDefault {
		t.Error("GATEWAY_BRANDING_OWNERS_MAY_CHOOSE_HOST_DEFAULT=true is not read")
	}
}

func TestHasBrandingHostDefault(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"a product name":  func(c *Config) { c.EmailBrandProductName = "Acme" },
		"a From address":  func(c *Config) { c.EmailBrandFrom = "no-reply@acme.example" },
		"a From name":     func(c *Config) { c.EmailBrandFromName = "Acme" },
		"a logo":          func(c *Config) { c.EmailBrandLogoURL = "https://acme.example/logo.png" },
		"a colour":        func(c *Config) { c.EmailBrandPrimaryColor = "#fff" },
		"a support email": func(c *Config) { c.EmailBrandSupportEmail = "help@acme.example" },
		"an unsubscribe":  func(c *Config) { c.EmailListUnsubscribe = "<mailto:stop@acme.example>" },
		"an issuer":       func(c *Config) { c.TOTPIssuer = "Acme" },
	} {
		c := &Config{TOTPIssuer: DefaultTOTPIssuer}
		if c.HasBrandingHostDefault() {
			t.Fatal("an empty host reports branding defaults")
		}
		mutate(c)
		if !c.HasBrandingHostDefault() {
			t.Errorf("a host with %s reports none", name)
		}
	}
}

func TestValidateBrandingHostDefaults(t *testing.T) {
	if err := baseSMSConfig().Validate(); err != nil {
		t.Fatalf("a config with no branding must validate: %v", err)
	}
	for _, tc := range []struct {
		name     string
		mutate   func(*Config)
		wantText string
	}{
		{"an unsubscribe without brackets", func(c *Config) { c.EmailListUnsubscribe = "mailto:stop@acme.example" }, "GATEWAY_EMAIL_LIST_UNSUBSCRIBE"},
		{"an unsubscribe with a line break", func(c *Config) { c.EmailListUnsubscribe = "<mailto:a@acme.example>\r\nBcc: x@example.test" }, "GATEWAY_EMAIL_LIST_UNSUBSCRIBE"},
		{"an issuer with a colon", func(c *Config) { c.TOTPIssuer = "Acme:Auth" }, "GATEWAY_TOTP_ISSUER"},
		{"an issuer too long", func(c *Config) { c.TOTPIssuer = strings.Repeat("a", MaxTOTPIssuerLen+1) }, "GATEWAY_TOTP_ISSUER"},
	} {
		c := baseSMSConfig()
		tc.mutate(c)
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.wantText) {
			t.Errorf("%s: err = %v, want one naming %s", tc.name, err, tc.wantText)
		}
	}
	good := baseSMSConfig()
	good.EmailListUnsubscribe = "<mailto:stop@acme.example>, <https://acme.example/stop>"
	good.TOTPIssuer = "Acme Auth"
	if err := good.Validate(); err != nil {
		t.Errorf("valid branding defaults refused: %v", err)
	}
}
