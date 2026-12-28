package older

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// lookRight is the statement that puts right what stops the move, by the kind of the finding. Each takes the project
// and the id of the finding.
var lookRight = map[string]string{
	FoundUnreadable: `UPDATE users SET email = 'alice@xn--bro-hoa.example' WHERE project_id = $1 AND id = $2`,
	FoundNumber:     `UPDATE users SET phone_number = '+12025550103' WHERE project_id = $1 AND id = $2`,
	FoundRule:       `UPDATE login_policies SET allowed_methods = 'password' WHERE project_id = $1 AND tenant_id = $2`,
	FoundLoose: `UPDATE login_policies SET sso_connection_json = jsonb_set(sso_connection_json, '{must_match}', '{"org":"acme-1"}')
		WHERE project_id = $1 AND tenant_id = $2`,
	FoundUnknown: `UPDATE login_policies SET sso_connection_json = '{}' WHERE project_id = $1 AND tenant_id = $2`,
	FoundLockedOut: `UPDATE login_policies SET sso_required = false, allowed_methods = ''
		WHERE project_id = $1 AND tenant_id = $2`,
	// The id is the path that the setting has afterwards.
	FoundSetting: `UPDATE projects SET config_json = config_json #- '{non_human_identities,key_max_lifetime_days}'
		WHERE id = $1 AND $2 = 'ways.non_human_key_max_age_seconds'`,
}

// lookNames is every address and number in the older tables of a project.
func lookNames(t *testing.T, db *store.DB, projectID string) []string {
	t.Helper()
	rows, err := db.Query(lookCtx(t.Context(), projectID), `
		SELECT email FROM users WHERE project_id = $1 AND email <> ''
		UNION SELECT recovery_email FROM users WHERE project_id = $1 AND recovery_email <> ''
		UNION SELECT phone_number FROM users WHERE project_id = $1 AND phone_number <> ''
		UNION SELECT email FROM user_recovery_emails WHERE project_id = $1
		UNION SELECT email_at_link_time FROM oauth_identities WHERE project_id = $1 AND email_at_link_time <> ''`, projectID)
	require.NoError(t, err)
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return names
}

func TestCheckFindsWhatTheMoveMeets(t *testing.T) {
	t.Parallel()
	db, _ := storetest.At(t, moveBefore)
	carryProject(t, db, "clean", "active", `{"cors":{"origins":["https://acme.example"]},"branding":{"product_name":"Acme"}}`)
	lookAdd(t, db, "clean", "users", lookRow{"id": "clean-stranger", "email": "grace@acme.example", "email_verified": true})
	every := lookEvery(t, db, "every", "clean-stranger")
	carryProject(t, db, "shut", "suspended", lookSettings)
	lookAdd(t, db, "shut", "users", lookRow{"id": "shut-nothing"})
	seed, err := os.ReadFile("testdata/older_everything.sql")
	require.NoError(t, err)
	_, err = db.Exec(lookCtx(t.Context(), "clean"), string(seed))
	require.NoError(t, err)

	projects := slices.Sorted(maps.Keys(carryRows(t, db)))
	require.Greater(t, len(projects), 3, "the seed has projects of its own")
	before := lookDigest(t, db, projects...)
	s := lookService(db)
	found, err := s.Look(t.Context())
	require.NoError(t, err)
	assert.Equal(t, before, lookDigest(t, db, projects...), "it writes nothing")

	of := func(found []Finding, projectID string) []Finding {
		return slices.DeleteFunc(slices.Clone(found), func(f Finding) bool { return f.ProjectID != projectID })
	}
	assert.Empty(t, of(found, "clean"))
	assert.Equal(t, every, of(found, "every"))
	assert.Equal(t, []Finding{
		{ProjectID: "shut", Kind: FoundSetting, ID: "ways.non_human_key_max_age_seconds"},
		{ProjectID: "shut", Kind: FoundSettingLost, ID: "phone.reassign_after_seconds"},
		{ProjectID: "shut", Kind: FoundNameless, ID: "branding.product_name"},
	}, of(found, "shut"))

	var text strings.Builder
	stop, err := Print(&text, found)
	require.NoError(t, err)
	assert.True(t, stop)
	for _, projectID := range projects {
		names := lookNames(t, db, projectID)
		if projectID != "shut" {
			assert.NotEmpty(t, names, projectID)
		}
		for _, name := range names {
			assert.NotContains(t, text.String(), name)
		}
	}

	var stopping []Finding
	for _, f := range slices.Concat(of(found, "every"), of(found, "shut")) {
		if !stops(f.Kind) {
			continue
		}
		stopping = append(stopping, f)
		done, err := db.Exec(lookCtx(t.Context(), f.ProjectID), lookRight[f.Kind], f.ProjectID, f.ID)
		require.NoError(t, err, f.Kind)
		assert.EqualValues(t, 1, done.RowsAffected(), f.Kind)
	}
	assert.Len(t, stopping, len(lookRight)+1, "one of every kind, and the setting of the suspended project too")

	found, err = s.Look(t.Context())
	require.NoError(t, err)
	left := slices.Concat(of(found, "clean"), of(found, "every"), of(found, "shut"))
	want := slices.DeleteFunc(slices.Concat(every, []Finding{
		{ProjectID: "shut", Kind: FoundSettingLost, ID: "phone.reassign_after_seconds"},
		{ProjectID: "shut", Kind: FoundNameless, ID: "branding.product_name"},
	}), func(f Finding) bool { return stops(f.Kind) })
	assert.Equal(t, want, left, "what needs nobody is still there")
	stop, err = Print(&text, left)
	require.NoError(t, err)
	assert.False(t, stop)
}
