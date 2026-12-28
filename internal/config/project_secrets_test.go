package config

import (
	"cmp"
	"encoding/base64"
	"strings"
	"testing"
)

func validSecretsKey() string {
	return base64.StdEncoding.EncodeToString(make([]byte, projectSecretsKeyBytes))
}

// validated is what Validate says of a configuration made by hand. It sets the key every server needs where the test
// set none, so that a test hears of its own mistake or of none.
func validated(c *Config) error {
	c.ProjectSecretsKey = cmp.Or(c.ProjectSecretsKey, validSecretsKey())
	return c.Validate()
}

func TestValidateProjectSecrets_RequiresKey(t *testing.T) {
	c := &Config{}
	err := c.validateProjectSecrets()
	if err == nil || !strings.Contains(err.Error(), "GATEWAY_PROJECT_SECRETS_KEY is required") {
		t.Fatalf("no key must fail, got %v", err)
	}
}

func TestValidateProjectSecrets_WithKeyOK(t *testing.T) {
	c := &Config{ProjectSecretsKey: validSecretsKey()}
	if err := c.validateProjectSecrets(); err != nil {
		t.Fatalf("a valid key must pass: %v", err)
	}
}

func TestValidateProjectSecrets_MalformedBase64Rejected(t *testing.T) {
	c := &Config{ProjectSecretsKey: "not base64!!"}
	if err := c.validateProjectSecrets(); err == nil || !strings.Contains(err.Error(), "not valid base64") {
		t.Fatalf("malformed base64 must fail, got %v", err)
	}
}

func TestValidateProjectSecrets_WrongLengthRejected(t *testing.T) {
	c := &Config{ProjectSecretsKey: base64.StdEncoding.EncodeToString(make([]byte, 16))}
	if err := c.validateProjectSecrets(); err == nil || !strings.Contains(err.Error(), "must decode to 32 bytes") {
		t.Fatalf("wrong-length key must fail, got %v", err)
	}
}
