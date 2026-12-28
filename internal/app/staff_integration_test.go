package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
)

// Alice works in the staff project with a passkey, Bob has nothing but an address, and Carol is a non-human operator.
// Erin has a passkey too, and her company switched her only address off.
func TestStaffStaysIn(t *testing.T) {
	t.Parallel()
	const staff = "staff-project"
	w := newAreasWorld(t, map[string]string{staff: `{"access":{"mode":"open"}}`}, func(deps *Deps) {
		deps.Config.StaffProjectID = staff
	})
	ctx := w.in(t, staff)
	w.person(t, staff, "alice", "alice@acme.example.com")
	w.person(t, staff, "bob", "bob@acme.example.com")
	w.state(t, staff, w.person(t, staff, "erin", "erin@acme.example.com"), "state = 'suspended'")
	for _, row := range []string{
		`INSERT INTO passkeys (id, project_id, credential_id, user_id, public_key, created_at_ms)
		VALUES ('key', $1, 'key', 'alice', 'a public key', 1), ('erins', $1, 'erins', 'erin', 'a public key', 1)`,
		`INSERT INTO users (id, project_id, name, status, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
		VALUES ('carol', $1, 'Carol', 'active', 'non_human', 'alice', 1, 1)`,
	} {
		_, err := w.db.Exec(ctx, row, staff)
		require.NoError(t, err)
	}
	stays := staffStaysIn(w.h, w.areas)

	for name, tc := range map[string]struct {
		who, next string
		want      bool
	}{
		"open":                                {"alice", `{"access":{"mode":"open"}}`, true},
		"by invitation":                       {"alice", `{"access":{"mode":"invite"}}`, true},
		"closed":                              {"alice", `{"access":{"mode":"closed"}}`, false},
		"no mode":                             {"alice", `{}`, false},
		"on the list":                         {"alice", `{"access":{"mode":"allowlist","allowed_emails":["alice@acme.example.com"]}}`, true},
		"off the list":                        {"alice", `{"access":{"mode":"allowlist","allowed_domains":["beta.example.com"]}}`, false},
		"on a blocked domain":                 {"alice", `{"access":{"mode":"open","blocked_domains":["acme.example.com"]}}`, false},
		"without the way they have":           {"alice", `{"access":{"mode":"open"},"ways":{"allowed":["email_code"],"company_sign_in":false}}`, false},
		"somebody with an address alone":      {"bob", `{"access":{"mode":"open"}}`, false},
		"somebody whose name is switched off": {"erin", `{"access":{"mode":"open"}}`, false},
		"a non-human operator":                {"carol", `{"access":{"mode":"closed"}}`, true},
		"somebody who is not there any more":  {"dave", `{"access":{"mode":"open"}}`, false},
	} {
		next, err := service.ParseProjectConfig(tc.next)
		require.NoError(t, err, name)
		got, err := stays(t.Context(), tc.who, next)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, got, name)
	}

	// The service that keeps the settings asks it, before anything is stored.
	before := keptStored(t, w.db, staff)
	asAlice := identity.WithCaller(ctx, identity.Caller{
		Procedure: "UpsertProjectConfig", UserID: "alice", ProjectID: staff, SID: "a-session", Operator: true,
	})
	_, _, err := w.h.kept.admin.UpsertProjectConfig(asAlice, staff, `{"access":{"mode":"closed"}}`, nil)
	require.ErrorIs(t, err, service.ErrStaffLockout)
	assert.Equal(t, before, keptStored(t, w.db, staff))
	_, _, err = w.h.kept.admin.UpsertProjectConfig(asAlice, staff, `{"access":{"mode":"invite"}}`, nil)
	require.NoError(t, err)
}
