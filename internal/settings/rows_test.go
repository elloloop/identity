package settings

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestStoppable(t *testing.T) {
	t.Parallel()
	kinds := stoppable()
	assert.Equal(t, []string{
		"guests_paused", "help_asked", "invitation_reported", "member_left", "place_ended", "place_ends_soon", "place_paused",
		"place_restored", "program_answered", "program_asked", "release_asked", "rule_changed",
	}, kinds)
	assert.Contains(t, identity.Kinds, "sign_in_code")
	assert.NotContains(t, kinds, "sign_in_code")
}

func TestDefaultOf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, path, want string }{
		{"a number", "ways.max_emails", `5`},
		{"a switch", "ways.company_sign_in", `true`},
		{"a switch that is off", "ways.merge_accounts", `false`},
		{"a word", "look.source", `"project"`},
		{"an empty text", "look.name", `""`},
		{"a list", "ways.allowed", `["email_code","phone_code","password","passkey","provider","company","authenticator","recovery_code"]`},
		{"an empty list", "look.stopped", `[]`},
		{"a part of the default rule that is set", "ways.default_rule.non_human.may_add", `"owners_and_admins"`},
		{"a switch of the default rule that is set", "ways.default_rule.guests_allowed", `true`},
		{"a part of the default rule that is left out", "ways.default_rule.members.two_steps", `false`},
		{"a list of the default rule that is left out", "ways.default_rule.children.ways", `[]`},
		{"a time", "ways.times.setup_code_seconds", `3600`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			value, err := Default(tc.path)
			require.NoError(t, err)
			assert.JSONEq(t, tc.want, string(value))
		})
	}
	for _, path := range []string{"", "ways", "ways.times", "ways.default_rule", "ways.max_emials", "ways.max_emails.more", "look.source ", "name"} {
		value, err := Default(path)
		require.Error(t, err, "%q is no setting", path)
		assert.Nil(t, value)
	}
	for _, row := range Rows() {
		value, err := Default(row.Path)
		require.NoError(t, err)
		assert.NotEqual(t, "null", string(value), row.Path)
	}
}
