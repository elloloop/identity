package service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWithProduct(t *testing.T) {
	ctx := t.Context()
	assert.Empty(t, ProductFromContext(ctx))
	named := WithProduct(ctx, "notes")
	assert.Equal(t, "notes", ProductFromContext(named))
	assert.Equal(t, "notes", ProductFromContext(WithProduct(named, "")), "no name takes none away")
}

func TestPKCEBoundOAuthCode(t *testing.T) {
	random := strings.Repeat("0a", oauthOneTimeCodeBytes)
	assert.True(t, PKCEBoundOAuthCode(pkceBoundOAuthCodePrefix+random))
	for name, code := range map[string]string{
		"empty":            "",
		"the prefix alone": pkceBoundOAuthCodePrefix,
		"no prefix":        random,
		"short":            pkceBoundOAuthCodePrefix + random[1:],
		"long":             pkceBoundOAuthCodePrefix + random + "0",
		"not hex":          pkceBoundOAuthCodePrefix + random[1:] + "g",
		"capitals":         pkceBoundOAuthCodePrefix + strings.ToUpper(random),
	} {
		assert.False(t, PKCEBoundOAuthCode(code), name)
	}
}

// The SCIM store refuses provisioning by this.
func TestEmailAccountsOff(t *testing.T) {
	assert.True(t, ProjectAccountsConfig{EmailSignup: SignupOff}.EmailAccountsOff())
	assert.True(t, ProjectAccountsConfig{EmailSignup: " OFF "}.EmailAccountsOff())
	assert.False(t, ProjectAccountsConfig{}.EmailAccountsOff())
	assert.False(t, ProjectAccountsConfig{EmailSignup: SignupAdmin}.EmailAccountsOff())
}
