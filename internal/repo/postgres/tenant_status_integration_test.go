package postgres

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The check of an access token reads the status of its tenant on each request.
func TestGetTenantStatus(t *testing.T) {
	ctx, f := assuranceRepos(t)
	_, err := f.other.pool.Exec(ctx,
		`INSERT INTO tenants (id, project_id, status, created_at_ms, updated_at_ms) VALUES ('t1', $1, 'claimed', 1, 1)`,
		grantOtherProject)
	require.NoError(t, err)
	tenants := NewTenantStore(f.other)

	for name, tc := range map[string]struct{ project, tenant, status string }{
		"its own":           {grantOtherProject, "t1", "claimed"},
		"no such tenant":    {grantOtherProject, "t2", ""},
		"another project's": {grantStaffProject, "t1", ""},
		"no project":        {"", "t1", ""},
		"no tenant":         {grantOtherProject, "", ""},
	} {
		status, err := tenants.GetTenantStatus(ctx, tc.project, tc.tenant)
		require.NoError(t, err, name)
		assert.Equal(t, tc.status, status, name)
	}
}
