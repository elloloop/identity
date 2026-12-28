package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

func TestProjectAccountsConfig_SignupModes(t *testing.T) {
	cfg, err := ParseProjectConfig(`{"accounts":{"email_signup":" Admin ","username_signup":"SELF"}}`)
	require.NoError(t, err)
	require.Equal(t, SignupAdmin, cfg.Accounts.emailSignup())
	require.Equal(t, SignupSelf, cfg.Accounts.usernameSignup())

	cfg, err = ParseProjectConfig(`{}`)
	require.NoError(t, err)
	require.Equal(t, SignupSelf, cfg.Accounts.emailSignup(), "email self-signup stays the default")
	require.Equal(t, SignupOff, cfg.Accounts.usernameSignup(), "usernames are off unless chosen")

	for _, bad := range []string{`{"accounts":{"email_signup":"open"}}`, `{"accounts":{"username_signup":"yes"}}`} {
		_, err := ParseProjectConfig(bad)
		require.Error(t, err, bad)
	}

	def, err := NewDefaultProjectAccounts(&config.Config{DefaultProjectEmailSignup: "off", DefaultProjectUsernameSignup: "admin"})
	require.NoError(t, err)
	require.Equal(t, SignupOff, def.emailSignup())
	require.Equal(t, SignupAdmin, def.usernameSignup())
	_, err = NewDefaultProjectAccounts(&config.Config{DefaultProjectUsernameSignup: "everyone"})
	require.Error(t, err)

	require.Equal(t, SignupSelf, accountsFor(nil).emailSignup())
	require.Equal(t, SignupOff, accountsFor(nil).usernameSignup())
}

func TestRateLimitSubject(t *testing.T) {
	for ip, want := range map[string]string{
		"198.51.100.7":                  "198.51.100.7",
		"::ffff:198.51.100.7":           "198.51.100.7",
		"2001:db8:1:2::1":               "2001:db8:1:2::/64",
		"2001:db8:1:2:aaaa:bbbb:cccc:d": "2001:db8:1:2::/64",
		"fe80::1%eth0":                  "fe80::/64",
		"2001:db8:1:3::1":               "2001:db8:1:3::/64",
		"not an address":                "not an address",
		"":                              "",
	} {
		require.Equal(t, want, RateLimitSubject(ip), ip)
	}
}
