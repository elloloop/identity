package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// InvitationReports reads and writes invitation_reports: invitations somebody did not expect.
type InvitationReports struct{ db *DB }

// NewInvitationReports returns the store.
func NewInvitationReports(db *DB) *InvitationReports { return &InvitationReports{db: db} }

// Add keeps one report, and says false where that invitation was reported before. The primary key decides, so of two
// at the same moment one counts.
func (r *InvitationReports) Add(ctx context.Context, report identity.InvitationReport) (bool, error) {
	added, err := insertNew(ctx, r.db, "invitation_reports", "(project_id, invitation_id)", report)
	return added == 1, err
}

// CountSince says how many invitations of a company were reported since a moment. By invitation_reports_tenant.
func (r *InvitationReports) CountSince(ctx context.Context, projectID, tenantID string, sinceMs int64) (int, error) {
	var n int
	err := r.db.QueryRow(ctx, `
		SELECT count(*)
		FROM invitation_reports
		WHERE project_id = $1 AND tenant_id = $2 AND reported_at_ms >= $3`,
		projectID, tenantID, sinceMs).Scan(&n)
	return n, err
}

// ReportedBy says whether whoever reads an address reported an invitation of a company since a moment. digests are the
// address under each key in use. By invitation_reports_tenant: a company has few reports in the days that are asked
// for, as they hold it.
func (r *InvitationReports) ReportedBy(ctx context.Context, projectID, tenantID string, digests [][]byte, sinceMs int64) (bool, error) {
	var reported bool
	err := r.db.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM invitation_reports
			WHERE project_id = $1 AND tenant_id = $2 AND to_digest = ANY($3) AND reported_at_ms >= $4
		)`,
		projectID, tenantID, digests, sinceMs).Scan(&reported)
	return reported, err
}

// DeleteBefore deletes the reports from before a moment, and says how many.
func (r *InvitationReports) DeleteBefore(ctx context.Context, projectID string, beforeMs int64) (int, error) {
	tag, err := r.db.Exec(ctx, `
		DELETE FROM invitation_reports
		WHERE project_id = $1 AND reported_at_ms < $2`,
		projectID, beforeMs)
	return int(tag.RowsAffected()), err
}
