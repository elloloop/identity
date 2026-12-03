package config

import (
	"strings"
	"testing"
)

// a valid (>= MinSCIMBearerTokenLength) bearer token for the enabled cases.
const validSCIMToken = "0123456789abcdef0123456789abcdef" // 32 chars

func baseSCIMConfig() *Config {
	c := Load()
	c.RevocationMode = RevocationModeTTL
	return c
}

func TestValidateSCIM_DisabledIsAlwaysValid(t *testing.T) {
	c := baseSCIMConfig()
	c.SCIMEnabled = false
	c.SCIMBearerToken = "" // no token or project id needed when disabled
	c.SCIMProjectID = ""
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled SCIM must validate: %v", err)
	}
}

// Each project's token is set with the SCIM token RPCs, so SCIM may be on
// with no token in the environment (the boot refuses that on a driver
// without a control plane, where the environment is the only source).
func TestValidateSCIM_EnabledWithoutEnvironmentToken(t *testing.T) {
	c := baseSCIMConfig()
	c.SCIMEnabled = true
	c.SCIMBearerToken = ""
	c.SCIMProjectID = ""
	if err := c.Validate(); err != nil {
		t.Fatalf("enabled SCIM with neither variable must validate: %v", err)
	}
}

func TestValidateSCIM_ProjectIDRequiresToken(t *testing.T) {
	c := baseSCIMConfig()
	c.SCIMEnabled = true
	c.SCIMBearerToken = ""
	c.SCIMProjectID = "proj-1"
	if err := c.Validate(); err == nil {
		t.Fatal("a SCIM project id with no bearer token must fail")
	}
	c.SCIMBearerToken = validSCIMToken
	if err := c.Validate(); err != nil {
		t.Fatalf("enabled SCIM with a token and project id must validate: %v", err)
	}
}

func TestValidateSCIM_BearerTokenMinLength(t *testing.T) {
	c := baseSCIMConfig()
	c.SCIMEnabled = true
	c.SCIMProjectID = "proj-1"
	// A short token (below the entropy floor) is rejected.
	c.SCIMBearerToken = strings.Repeat("a", MinSCIMBearerTokenLength-1)
	if err := c.Validate(); err == nil {
		t.Fatalf("bearer token shorter than %d chars must fail", MinSCIMBearerTokenLength)
	}
	// Exactly the minimum length passes.
	c.SCIMBearerToken = strings.Repeat("a", MinSCIMBearerTokenLength)
	if err := c.Validate(); err != nil {
		t.Fatalf("bearer token of exactly %d chars must validate: %v", MinSCIMBearerTokenLength, err)
	}
}

func TestValidateSCIM_EnabledRequiresProjectID(t *testing.T) {
	c := baseSCIMConfig()
	c.SCIMEnabled = true
	c.SCIMBearerToken = validSCIMToken
	c.SCIMProjectID = ""
	if err := c.Validate(); err == nil {
		t.Fatal("a SCIM token with no project id must fail (the token must be scoped to one project)")
	}
	c.SCIMProjectID = "proj-1"
	if err := c.Validate(); err != nil {
		t.Fatalf("enabled SCIM with a token and project id must validate: %v", err)
	}
}

func TestLoadSCIMDefaults(t *testing.T) {
	t.Setenv("GATEWAY_SCIM_ENABLED", "")
	t.Setenv("GATEWAY_SCIM_BEARER_TOKEN", "")
	t.Setenv("GATEWAY_SCIM_PROJECT_ID", "")
	c := Load()
	if c.SCIMEnabled {
		t.Fatal("SCIM must default to disabled")
	}
	if c.SCIMBearerToken != "" {
		t.Fatalf("SCIM bearer token default = %q, want empty", c.SCIMBearerToken)
	}
	if c.SCIMProjectID != "" {
		t.Fatalf("SCIM project id default = %q, want empty", c.SCIMProjectID)
	}
}
