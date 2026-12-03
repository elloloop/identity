package config

import "testing"

func TestLoad_LinksDefaults(t *testing.T) {
	c := Load()
	if c.LinksOwnersMayChooseHostDefault {
		t.Error("owners may choose the host's links by default; only the operator should")
	}
	if c.AppBaseURL != DefaultAppBaseURL {
		t.Errorf("app base = %q, want the local default %q", c.AppBaseURL, DefaultAppBaseURL)
	}
	if c.HasLinksHostDefault() {
		t.Error("an unconfigured host reports link defaults")
	}

	t.Setenv(EnvLinksOwnersMayChooseHostDefault, "true")
	if !Load().LinksOwnersMayChooseHostDefault {
		t.Errorf("%s=true is not read", EnvLinksOwnersMayChooseHostDefault)
	}
}

func TestHasLinksHostDefault(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"an app base":        func(c *Config) { c.AppBaseURL = "https://app.example.com" },
		"an email link base": func(c *Config) { c.EmailLinkBaseURL = "https://hub.example.com" },
		"an invitation page": func(c *Config) { c.TenantInvitationPageURL = "https://app.example.com/join" },
		"a members page":     func(c *Config) { c.TenantMembersPageURL = "https://app.example.com/members" },
	} {
		c := &Config{AppBaseURL: DefaultAppBaseURL}
		if c.HasLinksHostDefault() {
			t.Fatal("a host on the local default reports link defaults")
		}
		mutate(c)
		if !c.HasLinksHostDefault() {
			t.Errorf("a host with %s reports none", name)
		}
	}
	if (&Config{}).HasLinksHostDefault() {
		t.Error("a host with no app base reports link defaults")
	}
}
