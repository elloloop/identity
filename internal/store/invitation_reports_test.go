package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// reportsTenant adds a company to the project of ctx and returns its id.
func reportsTenant(ctx context.Context, t *testing.T, db *store.DB) string {
	t.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Acme', 'claimed', 1, 1)`, id, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return id
}

// reportsOf is a report of an invitation to Carol by a company, made at atMs.
func reportsOf(ctx context.Context, tenantID, invitationID string, atMs int64) identity.InvitationReport {
	return identity.InvitationReport{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, InvitationID: invitationID,
		ToDigest: []byte("digest of carol"), ReportedAtMs: atMs,
	}
}

func reportsPut(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.InvitationReport) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "invitation_reports", rows...))
}

// reportsRows returns what the project of ctx has in the table, by invitation.
func reportsRows(ctx context.Context, t *testing.T, db *store.DB) []identity.InvitationReport {
	t.Helper()
	rows, err := store.All[identity.InvitationReport](ctx, db, `
		SELECT `+store.Columns[identity.InvitationReport]()+`
		FROM invitation_reports WHERE project_id = $1 ORDER BY invitation_id`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

func TestInvitationReportsAdd(t *testing.T) {
	t.Parallel()

	t.Run("every column is kept", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		report := reportsOf(ctx, reportsTenant(ctx, t, db), "invitation", 1000)
		report.ToDigest = []byte{0, 1, 255}
		added, err := store.NewInvitationReports(db).Add(ctx, report)
		require.NoError(t, err)
		assert.True(t, added)
		assert.Equal(t, []identity.InvitationReport{report}, reportsRows(ctx, t, db))
	})
	t.Run("a second report of one invitation keeps the first", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		first := reportsOf(ctx, reportsTenant(ctx, t, db), "invitation", 1000)
		reportsPut(ctx, t, db, first)
		again := first
		again.ReportedAtMs = 2000
		added, err := store.NewInvitationReports(db).Add(ctx, again)
		require.NoError(t, err)
		assert.False(t, added)
		assert.Equal(t, []identity.InvitationReport{first}, reportsRows(ctx, t, db))
	})
	t.Run("two at once add one", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		reports := store.NewInvitationReports(db)
		report := reportsOf(ctx, reportsTenant(ctx, t, db), "invitation", 1000)
		var added [2]bool
		add := func(i int) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				added[i], err = reports.Add(ctx, report)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, add(0), add(1))
		assert.NotEqual(t, added[0], added[1], "one of them was the first")
		assert.Len(t, reportsRows(ctx, t, db), 1)
	})
	t.Run("the same invitation id in another project", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		elsewhere := storetest.Project(t, db)
		reportsPut(elsewhere, t, db, reportsOf(elsewhere, reportsTenant(elsewhere, t, db), "invitation", 1000))
		added, err := store.NewInvitationReports(db).Add(ctx, reportsOf(ctx, reportsTenant(ctx, t, db), "invitation", 2000))
		require.NoError(t, err)
		assert.True(t, added)
		assert.Len(t, reportsRows(elsewhere, t, db), 1)
	})
	t.Run("a context with no project", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		_, err := store.NewInvitationReports(db).Add(t.Context(), reportsOf(ctx, "acme", "invitation", 1000))
		require.ErrorIs(t, err, store.ErrNoProject)
	})
}

func TestInvitationReportsCountSince(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	acme, beta := reportsTenant(ctx, t, db), reportsTenant(ctx, t, db)
	theirs := reportsTenant(elsewhere, t, db)
	reportsPut(ctx, t, db,
		reportsOf(ctx, acme, "older", 999), reportsOf(ctx, acme, "at that moment", 1000), reportsOf(ctx, acme, "later", 5000),
		reportsOf(ctx, beta, "another company's", 5000))
	reportsPut(elsewhere, t, db, reportsOf(elsewhere, theirs, "another project's", 5000))

	for name, tc := range map[string]struct {
		tenantID string
		sinceMs  int64
		want     int
	}{
		"one at exactly that moment counts, and an older one does not": {acme, 1000, 2},
		"all of them":               {acme, 0, 3},
		"none since then":           {acme, 5001, 0},
		"another company":           {beta, 0, 1},
		"a company with none":       {reportsTenant(ctx, t, db), 0, 0},
		"another project's company": {theirs, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewInvitationReports(db).CountSince(ctx, identity.ProjectOf(ctx).ID, tc.tenantID, tc.sinceMs)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestInvitationReportsReportedBy(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	acme, beta := reportsTenant(ctx, t, db), reportsTenant(ctx, t, db)
	theirs := reportsTenant(elsewhere, t, db)
	reportsPut(ctx, t, db, reportsOf(ctx, acme, "invitation", 1000))
	reportsPut(elsewhere, t, db, reportsOf(elsewhere, theirs, "invitation", 1000))

	carol, dave := []byte("digest of carol"), []byte("digest of dave")
	for name, tc := range map[string]struct {
		tenantID string
		digests  [][]byte
		sinceMs  int64
		want     bool
	}{
		"reported at exactly that moment": {acme, [][]byte{carol}, 1000, true},
		"reported before it":              {acme, [][]byte{carol}, 1001, false},
		"somebody else reported":          {acme, [][]byte{dave}, 0, false},
		"to another company":              {beta, [][]byte{carol}, 0, false},
		"under the key from before":       {acme, [][]byte{dave, carol}, 0, true},
		"no digests":                      {acme, nil, 0, false},
		"in another project":              {theirs, [][]byte{carol}, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewInvitationReports(db).ReportedBy(ctx, identity.ProjectOf(ctx).ID, tc.tenantID, tc.digests, tc.sinceMs)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestInvitationReportsDeleteBefore(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	acme := reportsTenant(ctx, t, db)
	stays := reportsOf(ctx, acme, "at that moment", 1000)
	reportsPut(ctx, t, db, reportsOf(ctx, acme, "older", 999), reportsOf(ctx, acme, "much older", 1), stays)
	reportsPut(elsewhere, t, db, reportsOf(elsewhere, reportsTenant(elsewhere, t, db), "another project's", 1))

	reports := store.NewInvitationReports(db)
	n, err := reports.DeleteBefore(ctx, identity.ProjectOf(ctx).ID, 1000)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, []identity.InvitationReport{stays}, reportsRows(ctx, t, db))
	assert.Len(t, reportsRows(elsewhere, t, db), 1)

	n, err = reports.DeleteBefore(ctx, identity.ProjectOf(ctx).ID, 1000)
	require.NoError(t, err)
	assert.Zero(t, n, "nothing is left to delete")
}
