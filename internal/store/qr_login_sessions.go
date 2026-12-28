package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// QRLogins reads and writes requests to sign in on a new device by a code that a signed-in phone scans. Each change of
// status names the status it comes from, so of two at the same moment one is made.
//
// Table: qr_login_sessions
type QRLogins struct{ db *DB }

// NewQRLogins returns the store.
func NewQRLogins(db *DB) *QRLogins { return &QRLogins{db: db} }

// QRLoginRow is one request. Number is what the new device shows and the person types on the phone. ApprovedBySID is
// the session that approved it, whose proofs the new session gets.
type QRLoginRow struct {
	ID                 string `db:"id"`
	ProjectID          string `db:"project_id"`
	SessionID          string `db:"session_id"`
	Status             string `db:"status"`
	UserID             string `db:"user_id"`
	NewDeviceInfo      string `db:"new_device_info"`
	NewDeviceIP        string `db:"new_device_ip"`
	NewDeviceUserAgent string `db:"new_device_user_agent"`
	ApprovedDeviceInfo string `db:"approved_device_info"`
	PollSecretHash     string `db:"poll_secret_hash"`
	Number             string `db:"number"`
	ApprovedBySID      string `db:"approved_by_sid"`
	ExpiresAtMs        int64  `db:"expires_at_ms"`
	CreatedAtMs        int64  `db:"created_at_ms"`
	UpdatedAtMs        int64  `db:"updated_at_ms"`
}

// Insert writes a new request. A session id the project has already is an error, by qr_project_sid_uidx.
func (q *QRLogins) Insert(ctx context.Context, row QRLoginRow) error {
	return insert(ctx, q.db, "qr_login_sessions", row)
}

// Get returns a request, or nil. By qr_project_sid_uidx.
func (q *QRLogins) Get(ctx context.Context, sessionID string) (*QRLoginRow, error) {
	return one[QRLoginRow](ctx, q.db, `SELECT `+columns[QRLoginRow]()+`
		FROM qr_login_sessions WHERE project_id = $1 AND session_id = $2`, identity.ProjectOf(ctx).ID, sessionID)
}

// Decide moves a request that is pending and has not run out to approved or rejected, and says whether this call did.
// Of two approvals at the same moment one wins. Of to it reads who decided, on which session and device, and when.
func (q *QRLogins) Decide(ctx context.Context, to QRLoginRow) (bool, error) {
	tag, err := q.db.Exec(ctx, `
		UPDATE qr_login_sessions
		SET status = $3, user_id = $4, approved_by_sid = $5, approved_device_info = $6, updated_at_ms = $7
		WHERE project_id = $1 AND session_id = $2 AND status = 'pending' AND expires_at_ms > $7`,
		identity.ProjectOf(ctx).ID, to.SessionID, to.Status, to.UserID, to.ApprovedBySID, to.ApprovedDeviceInfo, to.UpdatedAtMs)
	return tag.RowsAffected() == 1, err
}

// Expire marks a request that is still pending or approved as expired, if its time ended at expiredBeforeMs or sooner.
func (q *QRLogins) Expire(ctx context.Context, sessionID string, atMs, expiredBeforeMs int64) error {
	_, err := q.db.Exec(ctx, `
		UPDATE qr_login_sessions SET status = 'expired', updated_at_ms = $3
		WHERE project_id = $1 AND session_id = $2 AND status IN ('pending', 'approved') AND expires_at_ms <= $4`,
		identity.ProjectOf(ctx).ID, sessionID, atMs, expiredBeforeMs)
	return err
}

// Consume uses an approved request up and says whether this call did it, so it signs in one device once.
func (q *QRLogins) Consume(ctx context.Context, sessionID string, atMs int64) (bool, error) {
	tag, err := q.db.Exec(ctx, `
		UPDATE qr_login_sessions SET status = 'consumed', updated_at_ms = $3
		WHERE project_id = $1 AND session_id = $2 AND status = 'approved'`, identity.ProjectOf(ctx).ID, sessionID, atMs)
	return tag.RowsAffected() == 1, err
}

// DropOld deletes requests that ran out before a time, whatever became of them, the oldest first, and says how many.
// One that somebody is deciding just then is left for the next time. By qr_project_expires_idx.
func (q *QRLogins) DropOld(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := q.db.Exec(ctx, `
		WITH old AS (
			SELECT id FROM qr_login_sessions WHERE project_id = $1 AND expires_at_ms < $2
			ORDER BY expires_at_ms, id LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM qr_login_sessions WHERE project_id = $1 AND id IN (SELECT id FROM old)`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}
