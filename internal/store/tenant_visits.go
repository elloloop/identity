package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// TenantVisits reads and writes which sessions are inside which companies. A visit somebody ended stays as a row with
// entered_at_ms and break_glass_at_ms 0 and ended_at_ms the time it was ended: whatever the session had proved by then
// no longer counts there. last_used_at_ms is only ever when the person was last in, 0 where they never were, and the
// latest visit of a place outlives its session, so a company can say who was there within a time.
//
// Table: tenant_visits
type TenantVisits struct{ db *DB }

// NewTenantVisits returns the store.
func NewTenantVisits(db *DB) *TenantVisits { return &TenantVisits{db: db} }

// Write writes a visit as it is after an entry, if the row is still as it was read, and says whether it was. was is the
// visit the door was asked with, the zero value where there was none.
//
// False says that somebody ended the visit since, or that another call entered first; the caller reads again. A visit
// that was only used since is still the same, and its last use is not moved back. When it was last ended stays.
func (t *TenantVisits) Write(ctx context.Context, visit, was identity.TenantVisit) (bool, error) {
	if was == (identity.TenantVisit{}) {
		written, err := insertNew(ctx, t.db, "tenant_visits", "(project_id, sid, tenant_id)", visit)
		return written == 1, err
	}
	tag, err := t.db.Exec(ctx, `
		UPDATE tenant_visits
		SET membership_id = $4, entered_at_ms = $5, last_used_at_ms = GREATEST(last_used_at_ms, $6), break_glass_at_ms = $7
		WHERE project_id = $1 AND sid = $2 AND tenant_id = $3
			AND entered_at_ms = $8 AND break_glass_at_ms = $9 AND ended_at_ms = $10`,
		identity.ProjectOf(ctx).ID, visit.SID, visit.TenantID,
		visit.MembershipID, visit.EnteredAtMs, visit.LastUsedAtMs, visit.GlassBrokenAtMs,
		was.EnteredAtMs, was.GlassBrokenAtMs, was.EndedAtMs)
	return tag.RowsAffected() == 1, err
}

// Use moves a visit's last use on, and says whether the session is still inside. It never moves it back, and does
// nothing for a visit that was ended or that only ever came in past the rule.
func (t *TenantVisits) Use(ctx context.Context, sid, tenantID string, atMs int64) (bool, error) {
	tag, err := t.db.Exec(ctx, `
		UPDATE tenant_visits SET last_used_at_ms = GREATEST(last_used_at_ms, $4)
		WHERE project_id = $1 AND sid = $2 AND tenant_id = $3 AND entered_at_ms > 0`,
		identity.ProjectOf(ctx).ID, sid, tenantID, atMs)
	return tag.RowsAffected() == 1, err
}

// VisitEnded is a session whose visit was ended, and whose it is.
type VisitEnded struct {
	SID    string `db:"sid"`
	UserID string `db:"user_id"`
}

// EndIn ends the visits at one company of the people named, and returns the sessions that were inside, in the order of
// their sids. Sessions of theirs that never entered get a row too, so that what they have proved so far does not let
// them in either. A session opened a moment later proves itself anew by being opened, so nothing need be done for it.
//
// It holds no session. An entry at the same moment either finds that its visit changed, or committed while this waited
// for the row: then the statement did not see it, and knows it by the last use that moved on.
func (t *TenantVisits) EndIn(ctx context.Context, tenantID string, userIDs []string, atMs int64) ([]VisitEnded, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	return all[VisitEnded](ctx, t.db, `
		WITH theirs AS (
			SELECT s.project_id, s.sid, s.user_id, m.tenant_id, m.id AS membership_id,
				COALESCE(v.entered_at_ms > 0 OR v.break_glass_at_ms > 0, false) AS inside,
				COALESCE(v.last_used_at_ms, 0) AS last_used_at_ms
			FROM sessions s
			JOIN tenant_memberships m ON m.project_id = s.project_id AND m.tenant_id = $2 AND m.user_id = s.user_id
			LEFT JOIN tenant_visits v ON v.project_id = s.project_id AND v.sid = s.sid AND v.tenant_id = m.tenant_id
			WHERE s.project_id = $1 AND s.user_id = ANY($3) AND s.revoked_at_ms = 0
		), ended AS (
			INSERT INTO tenant_visits (project_id, sid, tenant_id, membership_id,
				entered_at_ms, last_used_at_ms, break_glass_at_ms, ended_at_ms)
			SELECT project_id, sid, tenant_id, membership_id, 0, 0, 0, $4::bigint FROM theirs ORDER BY sid
			ON CONFLICT (project_id, sid, tenant_id) DO UPDATE
			SET membership_id = EXCLUDED.membership_id, entered_at_ms = 0, break_glass_at_ms = 0,
				ended_at_ms = EXCLUDED.ended_at_ms
			RETURNING sid, last_used_at_ms
		)
		SELECT theirs.sid, theirs.user_id FROM theirs JOIN ended ON ended.sid = theirs.sid
		WHERE theirs.inside OR ended.last_used_at_ms > theirs.last_used_at_ms
		ORDER BY theirs.sid`, identity.ProjectOf(ctx).ID, tenantID, userIDs, atMs)
}

// EndPlace ends every visit that hangs on one place in a company, and returns the live sessions that were inside, in
// the order of their sids. The place is paused, suspended or gone; of one that is gone nothing is kept once its
// sessions are over, as Sessions.Forget comes to a place only through its sessions. By tenant_visits_by_place.
//
// It is two statements, so the caller runs it inside a transaction: outside one it is an error.
func (t *TenantVisits) EndPlace(ctx context.Context, membershipID string, atMs int64) ([]VisitEnded, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	project := identity.ProjectOf(ctx).ID
	inside, err := all[VisitEnded](ctx, t.db, `
		WITH held AS (
			SELECT sid, tenant_id FROM tenant_visits
			WHERE project_id = $1 AND membership_id = $2 AND (entered_at_ms > 0 OR break_glass_at_ms > 0)
			ORDER BY sid FOR UPDATE
		), ended AS (
			UPDATE tenant_visits v SET entered_at_ms = 0, break_glass_at_ms = 0, ended_at_ms = $3
			FROM held WHERE v.project_id = $1 AND v.sid = held.sid AND v.tenant_id = held.tenant_id
			RETURNING v.sid
		)
		SELECT s.sid, s.user_id FROM sessions s
		WHERE s.project_id = $1 AND s.sid IN (SELECT sid FROM ended) AND s.revoked_at_ms = 0
		ORDER BY s.sid`, project, membershipID, atMs)
	if err != nil {
		return nil, err
	}
	_, err = t.db.Exec(ctx, `
		WITH done AS (
			SELECT v.sid, v.tenant_id FROM tenant_visits v
			WHERE v.project_id = $1 AND v.membership_id = $2
				AND NOT EXISTS (SELECT 1 FROM tenant_memberships m WHERE m.project_id = $1 AND m.id = $2)
				AND NOT EXISTS (SELECT 1 FROM sessions s
					WHERE s.project_id = $1 AND s.sid = v.sid AND s.revoked_at_ms = 0)
			ORDER BY v.sid FOR UPDATE OF v
		)
		DELETE FROM tenant_visits v USING done
		WHERE v.project_id = $1 AND v.sid = done.sid AND v.tenant_id = done.tenant_id`, project, membershipID)
	return inside, err
}
