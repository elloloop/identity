package older

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/settings"
)

// strictCases are the settings that restrict, each of another kind than it must be, with what has to hold of the ways.
var strictCases = map[string]struct {
	config string
	holds  func(ways identity.ProjectWays) (is, want any)
}{
	"login.allowed_methods": {`{"login":{"allowed_methods":["password"]}}`, func(w identity.ProjectWays) (any, any) {
		return w.Allowed, []string{identity.WayEmailCode, identity.WayPhoneCode, identity.WayAuthenticator, identity.WayRecoveryCode}
	}},
	"login.require_2fa": {`{"login":{"require_2fa":"true"}}`, func(w identity.ProjectWays) (any, any) { return w.TwoSteps, true }},
	"login.lockout_seconds": {`{"login":{"lockout_seconds":"soon"}}`, func(w identity.ProjectWays) (any, any) {
		return w.Times.ProofKeptSeconds >= 604800, true
	}},
	"tenants.self_service": {`{"tenants":{"self_service":"false"}}`, func(w identity.ProjectWays) (any, any) { return w.Companies, companiesStaff }},
	"recovery_emails": {`{"recovery_emails":"off"}`, func(w identity.ProjectWays) (any, any) {
		return []int{w.MaxEmails, w.Times.RecoveryHoldDays}, []int{2, 30}
	}},
	"recovery_emails.enabled": {`{"recovery_emails":{"enabled":"false","max":9}}`, func(w identity.ProjectWays) (any, any) { return w.MaxEmails, 2 }},
	"recovery_emails.max":     {`{"recovery_emails":{"enabled":true,"max":"1"}}`, func(w identity.ProjectWays) (any, any) { return w.MaxEmails, 2 }},
	"recovery_emails.hold_seconds": {`{"recovery_emails":{"enabled":true,"hold_seconds":"2592000"}}`, func(w identity.ProjectWays) (any, any) {
		return w.Times.RecoveryHoldDays, 30
	}},
	"sessions.managed_access_token_seconds": {`{"sessions":{"managed_access_token_seconds":"60"}}`, func(w identity.ProjectWays) (any, any) {
		return w.Times.TenantAccountTokenSeconds, int64(30)
	}},
	"lifetimes.email_code_seconds":  {`{"lifetimes":{"email_code_seconds":"60"}}`, func(w identity.ProjectWays) (any, any) { return w.Times.ProofSeconds, int64(60) }},
	"lifetimes.phone_code_seconds":  {`{"lifetimes":{"phone_code_seconds":"60"}}`, func(w identity.ProjectWays) (any, any) { return w.Times.ProofSeconds, int64(60) }},
	"lifetimes.email_token_seconds": {`{"lifetimes":{"email_token_seconds":"60"}}`, func(w identity.ProjectWays) (any, any) { return w.Times.ProofSeconds, int64(60) }},
	"lifetimes.magic_link_seconds":  {`{"lifetimes":{"magic_link_seconds":"60"}}`, func(w identity.ProjectWays) (any, any) { return w.Times.ProofSeconds, int64(60) }},
	"non_human_identities.key_max_lifetime_days": {`{"non_human_identities":{"key_max_lifetime_days":"1"}}`, func(w identity.ProjectWays) (any, any) {
		return w.NonHumanKeyMaxAgeSeconds, int64(86400)
	}},
	"phone.enabled": {`{"phone":{"enabled":"false"}}`, func(w identity.ProjectWays) (any, any) {
		return slices.Contains(w.Allowed, identity.WayPhoneCode), false
	}},
	"console.owner_editable_settings": {`{"console":{"owner_editable_settings":"cors"}}`, func(identity.ProjectWays) (any, any) { return nil, nil }},
}

// What restricts and cannot be read is never looser afterwards than anything it could have been.
func TestWhatRestrictsIsTakenAtItsStrictest(t *testing.T) {
	t.Parallel()
	host := Host{Phones: true, LockoutSeconds: 900}
	for path, tc := range strictCases {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			old, config, _, toCarry, err := readOlder(tc.config)
			require.NoError(t, err)
			assert.True(t, toCarry)
			ways := waysOf("one", old, host, settings.DefaultWays())
			is, want := tc.holds(ways)
			assert.EqualValues(t, want, is)
			require.NoError(t, settings.CheckWays(ways), "it is not put back to what a project starts with")

			left, err := without(config)
			require.NoError(t, err)
			switch path {
			case "login.lockout_seconds":
				assert.JSONEq(t, `{"login":{"lockout_seconds":604800}}`, left)
			case "console.owner_editable_settings":
				assert.JSONEq(t, `{"console":{"owner_editable_settings":[]}}`, left, "no list would let owners change the usual")
			default:
				assert.JSONEq(t, `{}`, left)
			}
		})
	}
}

// One bad value of a product, or a section that is none, never takes an age limit away.
func TestAnAgeLimitIsNeverLost(t *testing.T) {
	t.Parallel()
	_, config, _, _, err := readOlder(`{"products":{"desk":{"minimum_age_band":"adult","branding":{"product_name":7}},"shop":{"minimum_age_band":"teen"}}}`)
	require.NoError(t, err)
	assert.JSONEq(t, `{"products":{"desk":{"minimum_age_band":"adult"},"shop":{"minimum_age_band":"teen"}}}`, config)

	for _, config := range []string{`{"products":["desk"]}`, `{"products":{"desk":"adult","shop":{"minimum_age_band":"teen"}}}`} {
		_, _, _, _, err := readOlder(config)
		require.ErrorIs(t, err, errNoObject, config)
	}
}
