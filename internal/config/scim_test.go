package config

import (
	"testing"
)

// 32 chars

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
	if err := validated(c); err != nil {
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
	if err := validated(c); err != nil {
		t.Fatalf("enabled SCIM with neither variable must validate: %v", err)
	}
}

// The pair is checked where it is used, not by the configuration's
// validation: with a control plane it is read only until it has been
// imported, and a stale value must not stop the server.
func TestValidateSCIM_LeavesThePairToItsUse(t *testing.T) {
	c := baseSCIMConfig()
	c.SCIMEnabled = true
	c.SCIMBearerToken = "short"
	c.SCIMProjectID = ""
	if err := validated(c); err != nil {
		t.Fatalf("Validate = %v, want the SCIM pair left to its use", err)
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
