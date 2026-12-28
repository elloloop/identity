package store

import (
	"context"
	"strconv"

	"github.com/elloloop/identity/internal/identity"
)

// TenantAudit reads the audit list as one company may see it: only what was written with that company's id. The lines
// themselves are written through identity.Events.
type TenantAudit struct{ db *DB }

// NewTenantAudit returns the store of db.
func NewTenantAudit(db *DB) *TenantAudit { return &TenantAudit{db: db} }

// AuditFilter says which lines of a company's list to read. Empty fields are not asked about. UserID finds what
// somebody did and what was done to them. FromMs is inside, and ToMs is not. BeforeMs and BeforeID are the last line of
// the page before.
type AuditFilter struct {
	Type     string
	UserID   string
	FromMs   int64
	ToMs     int64
	BeforeMs int64
	BeforeID string
	Limit    int
}

// ofCompany finds the lines of one company, the second argument. A line of no company is in no company's list. That
// tenant_id is not empty stands there for the index audit_events_by_tenant, which has no other lines.
const ofCompany = `project_id = $1 AND tenant_id = $2 AND tenant_id <> ''`

// Page returns lines of one company's list, the newest first. Of two lines of one millisecond the one with the greater
// id comes first, so a page goes on exactly where the one before ended.
//
// What the product's staff did stands there under the address "staff", and is not found by who of them did it, as a
// company is not told.
func (a *TenantAudit) Page(ctx context.Context, tenantID string, f AuditFilter) ([]identity.AuditEvent, error) {
	args := []any{identity.ProjectOf(ctx).ID, tenantID}
	place := func(value any) string {
		args = append(args, value)
		return "$" + strconv.Itoa(len(args))
	}
	where := ofCompany
	if f.Type != "" {
		where += " AND event_type = " + place(f.Type)
	}
	if f.UserID != "" {
		user := place(f.UserID)
		where += " AND (target = " + user + " OR (actor = " + user + " AND actor_address <> 'staff'))"
	}
	if f.FromMs != 0 {
		where += " AND occurred_at_ms >= " + place(f.FromMs)
	}
	if f.ToMs != 0 {
		where += " AND occurred_at_ms < " + place(f.ToMs)
	}
	if f.BeforeID != "" {
		where += " AND (occurred_at_ms, id) < (" + place(f.BeforeMs) + ", " + place(f.BeforeID) + ")"
	}
	limit := place(f.Limit)
	return all[identity.AuditEvent](ctx, a.db, `
		SELECT `+columns[identity.AuditEvent]()+`
		FROM audit_events
		WHERE `+where+`
		ORDER BY occurred_at_ms DESC, id DESC
		LIMIT `+limit, args...)
}

// Since counts a company's lines of one type since sinceMs, which is inside.
func (a *TenantAudit) Since(ctx context.Context, tenantID, eventType string, sinceMs int64) (int, error) {
	n, err := one[int](ctx, a.db, `
		SELECT count(*)
		FROM audit_events
		WHERE `+ofCompany+` AND event_type = $3 AND occurred_at_ms >= $4`,
		identity.ProjectOf(ctx).ID, tenantID, eventType, sinceMs)
	if err != nil || n == nil {
		return 0, err
	}
	return *n, nil
}

// Last returns the newest line of one type about one target, or nil. A domain that was given up has no row any more,
// and this is where the answer to a repeat of that call is read from.
func (a *TenantAudit) Last(ctx context.Context, tenantID, eventType, target string) (*identity.AuditEvent, error) {
	return one[identity.AuditEvent](ctx, a.db, `
		SELECT `+columns[identity.AuditEvent]()+`
		FROM audit_events
		WHERE `+ofCompany+` AND event_type = $3 AND target = $4 AND success
		ORDER BY occurred_at_ms DESC, id DESC
		LIMIT 1`,
		identity.ProjectOf(ctx).ID, tenantID, eventType, target)
}
