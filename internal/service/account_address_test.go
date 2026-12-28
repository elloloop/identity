package service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

func TestProjectAccountsConfig(t *testing.T) {
	cfg, err := ParseProjectConfig(`{"accounts":{"domain":" Accounts.Example.COM. "}}`)
	require.NoError(t, err)
	require.Equal(t, "accounts.example.com", cfg.Accounts.Domain)

	cfg, err = ParseProjectConfig(`{"accounts":{"domain":"bücher.example"}}`)
	require.NoError(t, err)
	require.Equal(t, "xn--bcher-kva.example", cfg.Accounts.Domain)

	cfg, err = ParseProjectConfig(`{}`)
	require.NoError(t, err)
	require.Empty(t, cfg.Accounts.Domain)

	for _, bad := range []string{"localhost", "-bad-.example", "a b.example", ".example", "a..b.example", "x-.example"} {
		_, err := ParseProjectConfig(`{"accounts":{"domain":"` + bad + `"}}`)
		require.Error(t, err, bad)
	}

	def, err := NewDefaultProjectAccounts(&config.Config{DefaultEmailDomain: "Accounts.Example.com"})
	require.NoError(t, err)
	require.Equal(t, "accounts.example.com", def.Domain)
	_, err = NewDefaultProjectAccounts(&config.Config{DefaultEmailDomain: "nodot"})
	require.Error(t, err)
}

func TestProjectAccountsConfig_DomainFitsAnAddress(t *testing.T) {
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + ".example"
	require.Greater(t, len(long), maxAccountDomain)
	_, err := ParseProjectConfig(`{"accounts":{"domain":"` + long + `"}}`)
	require.Error(t, err)
}
