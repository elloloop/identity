package config

import (
	"os"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/settings"
)

// A deployment that still sets a setting of machine registration, which v6.0.0
// removed, does not boot: it would otherwise start believing machines are
// served. Presence fails, whatever the value.
func TestRemovedMachineRegistrationSettingsFailBoot(t *testing.T) {
	for name, value := range map[string]string{"GATEWAY_AGENT_MACHINE_ENABLED": "false", "GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP": "60"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			err := Load().Validate()
			require.ErrorContains(t, err, name+" (removed in v6.0.0; use GATEWAY_NON_HUMAN_IDENTITIES_ENABLED)")
			require.ErrorContains(t, err, "docs/UPGRADE.md")
		})
	}
}

// v6.0.0 renamed the switch of the accounts that are not a human's and the seven settings of
// delegated access, and turned the per-owner cap into a project setting. A
// deployment that still sets the old name would otherwise boot with the
// feature off, or with its protocol budgets at their defaults, and nothing
// to say so; each now fails boot, naming what replaces it.
func TestRenamedV5VariablesFailBootNamingTheirReplacement(t *testing.T) {
	for name, replacement := range map[string]string{
		"GATEWAY_AGENTS_ENABLED":                        "GATEWAY_NON_HUMAN_IDENTITIES_ENABLED",
		"GATEWAY_AGENTS_MAX_PER_OWNER":                  "the project setting non_human_identities.max_per_owner",
		"GATEWAY_AGENT_OAUTH_ENABLED":                   programsOnReplacement,
		"GATEWAY_AGENT_OAUTH_ACCESS_SECONDS":            programsTokenReplacement,
		"GATEWAY_AGENT_OAUTH_CONSENT_SECONDS":           programsLongestReplacement,
		"GATEWAY_AGENT_OAUTH_REFRESH_IDLE_SECONDS":      programsUnusedReplacement,
		"GATEWAY_AGENT_OAUTH_RESOURCE_CREDENTIALS_JSON": programsServiceReplacement,
		"GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP":           programsProtocolReplacement,
		"GATEWAY_AGENT_OAUTH_INTROSPECTION_PER_IP":      programsIntrospectReplacement,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "1")
			err := Load().Validate()
			require.ErrorContains(t, err, name+" (removed in v6.0.0; use "+replacement+")")
			require.ErrorContains(t, err, "docs/UPGRADE.md")
		})
	}
}

// v8.0.0 removed delegation: each of its variables stops the start and says what to set instead.
func TestAVariableOfDelegationFailsBootNamingWhatToSetInstead(t *testing.T) {
	for name, replacement := range map[string]string{
		"ENABLED":                   "the project setting ways.programs.on",
		"ACCESS_SECONDS":            "the project setting ways.programs.token_seconds",
		"CONSENT_SECONDS":           "the project setting ways.programs.longest_days",
		"REFRESH_IDLE_SECONDS":      "the project setting ways.programs.unused_days",
		"PROTOCOL_PER_IP":           "GATEWAY_OIDC_PROVIDER_TOKEN_PER_IP",
		"INTROSPECTION_PER_IP":      "nothing: this server holds how often a service may ask",
		"RESOURCE_CREDENTIALS_JSON": "the call RegisterProjectResourceServer",
	} {
		t.Run(name, func(t *testing.T) {
			variable := "GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_" + name
			const secret = "s3cret-that-no-line-repeats"
			t.Setenv(variable, secret)
			err := Load().Validate()
			require.ErrorContains(t, err, variable+" (removed in v8.0.0; use "+replacement)
			require.NotContains(t, err.Error(), secret)
		})
	}
}

// What people see and the ways to sign in are two variables. Each single one of them that is still set stops the start
// and says what to use.
func TestRemovedVariablesOfTheLook(t *testing.T) {
	const look, ways = " in GATEWAY_PROJECT_LOOK", " in GATEWAY_PROJECT_WAYS"
	page := "nothing: the page is under link_base" + look
	proof := "times.proof_seconds" + ways
	for name, replacement := range map[string]string{
		"EMAIL_BRAND_PRODUCT_NAME":                "name" + look,
		"EMAIL_BRAND_FROM":                        "sender_address" + look,
		"EMAIL_BRAND_FROM_NAME":                   "sender_name" + look,
		"EMAIL_BRAND_LOGO_URL":                    "logo_url and logo_hosts" + look,
		"EMAIL_BRAND_PRIMARY_COLOR":               "color" + look,
		"EMAIL_BRAND_SUPPORT_EMAIL":               "support" + look,
		"EMAIL_LINK_BASE_URL":                     "link_base" + look,
		"APP_BASE_URL":                            "link_base" + look,
		"TOTP_ISSUER":                             "authenticator_name" + look,
		"TENANT_INVITATION_PAGE_URL":              page,
		"TENANT_MEMBERS_PAGE_URL":                 page,
		"EMAIL_LIST_UNSUBSCRIBE":                  "nothing: a message says itself whether it can be stopped",
		"BRANDING_OWNERS_MAY_CHOOSE_HOST_DEFAULT": "GATEWAY_LOOK_OWNERS_MAY_CHOOSE_HOST_DEFAULT",
		"LINKS_OWNERS_MAY_CHOOSE_HOST_DEFAULT":    "GATEWAY_LOOK_OWNERS_MAY_CHOOSE_HOST_DEFAULT",
		"SELF_SERVICE_TENANTS_ENABLED":            "companies" + ways,
		"MANAGED_ACCESS_TOKEN_EXPIRY_SECONDS":     "times.tenant_account_token_seconds" + ways,
		"ACCOUNT_MERGE_ENABLED":                   "merge_accounts" + ways,
		"ACCOUNT_MERGE_REAUTH_MAX_AGE_SECONDS":    "times.recent_seconds" + ways,
		"PASSWORDLESS_CODE_TTL_SECONDS":           proof,
		"PASSWORDLESS_MAGIC_LINK_TTL_SECONDS":     proof,
		"PHONE_CODE_TTL_SECONDS":                  proof,
		"EMAIL_TOKEN_EXPIRY_SECONDS":              proof,
		"LOGIN_CHALLENGE_EXPIRY_SECONDS":          proof,
		"PASSKEY_CHALLENGE_EXPIRY_SECONDS":        proof,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("GATEWAY_"+name, "")
			err := Load().Validate()
			require.ErrorContains(t, err, "GATEWAY_"+name+" (removed in v8.0.0; use "+replacement+")")
			require.ErrorContains(t, err, "docs/UPGRADE.md")
		})
	}

	// A variable that nothing reads stops no start: it is named for one warning.
	for _, name := range unreadEnvVars {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "1")
			cfg := Load()
			require.Equal(t, []string{name}, cfg.UnreadVariables())
			require.NoError(t, detectRemovedEnvVars())
		})
	}

	t.Run("the look of the embedded example", func(t *testing.T) {
		source, err := os.ReadFile("../../examples/embedded/main.go")
		require.NoError(t, err)
		text := regexp.MustCompile("ProjectLookJSON: *`([^`]*)`").FindSubmatch(source)
		require.NotNil(t, text)
		read, err := settings.ReadHost("", string(text[1]), func(identity.ProjectLook) error { return nil })
		require.NoError(t, err)
		require.Equal(t, "Embedded Demo", read.Look.Name)
		require.Equal(t, "http://localhost:8080", read.Look.LinkBase)
	})
}

// v8.0.0 has one database. A server that is still told to keep its accounts in memory or in a file would otherwise start
// on whatever GATEWAY_POSTGRES_DSN names, with none of them.
func TestTheChoiceOfADatabaseFailsBoot(t *testing.T) {
	for name, value := range map[string]string{
		"GATEWAY_REPO_DRIVER": "postgres", "GATEWAY_SQLITE_PATH": "/data/identity.db", "GATEWAY_SQLITE_MAX_CONNS": "4",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			err := Load().Validate()
			require.ErrorContains(t, err, name+" (removed in v8.0.0; use GATEWAY_POSTGRES_DSN alone: Postgres is the one database)")
			require.ErrorContains(t, err, "docs/UPGRADE.md")
		})
	}
}
