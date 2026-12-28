package store

import (
	"context"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// AuditEvents writes the audit list, and reads it for a project's admins. A company's own part of it is read by
// TenantAudit.
//
// Table: audit_events
type AuditEvents struct{ db *DB }

// NewAuditEvents returns the store.
func NewAuditEvents(db *DB) *AuditEvents { return &AuditEvents{db: db} }

// ProjectAuditFilter says which lines of a project's list to read. Empty fields are not asked about. FromMs and ToMs
// are both inside. BeforeMs and BeforeID are the last line of the page before.
type ProjectAuditFilter struct {
	ActorID, TargetID, Type string
	FromMs, ToMs            int64
	BeforeMs                int64
	BeforeID                string
	Limit                   int
}

// Actor is how a company knows somebody: by the address they belong to it by, or a non-human identity by its name.
type Actor struct {
	Address string `db:"address"`
	Name    string `db:"name"`
}

// Insert writes lines, in one statement. A line is never changed, and is deleted only when it is old.
func (a *AuditEvents) Insert(ctx context.Context, lines []identity.AuditEvent) error {
	return insert(ctx, a.db, "audit_events", lines...)
}

// Actor returns how a company knows an account, or two empty texts for one with no place there. A place in any status
// counts, as somebody may have left by what they just did.
func (a *AuditEvents) Actor(ctx context.Context, tenantID, userID string) (Actor, error) {
	found, err := one[Actor](ctx, a.db, `
		SELECT COALESCE(CASE WHEN i.kind <> 'username' THEN `+shownOf("i")+` END, '') AS address,
			CASE WHEN u.identity_kind = 'non_human' THEN u.name ELSE '' END AS name
		FROM tenant_memberships AS m
		JOIN users AS u ON u.project_id = m.project_id AND u.id = m.user_id
		LEFT JOIN identifiers AS i ON i.project_id = m.project_id AND i.id = m.identifier_id
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.user_id = $3`,
		identity.ProjectOf(ctx).ID, tenantID, userID)
	if err != nil || found == nil {
		return Actor{}, err
	}
	return *found, nil
}

// Page returns lines of the project's whole list, the newest first. Of two lines of one millisecond the one with the
// greater id comes first, so a page goes on exactly where the one before ended.
func (a *AuditEvents) Page(ctx context.Context, f ProjectAuditFilter) ([]identity.AuditEvent, error) {
	args := []any{identity.ProjectOf(ctx).ID}
	var where strings.Builder
	where.WriteString("project_id = $1")
	// and adds a condition, in which each ? is the next of values.
	and := func(condition string, values ...any) {
		where.WriteString(" AND ")
		for _, value := range values {
			before, after, _ := strings.Cut(condition, "?")
			args = append(args, value)
			where.WriteString(before + "$" + strconv.Itoa(len(args)))
			condition = after
		}
		where.WriteString(condition)
	}
	if f.ActorID != "" {
		and("actor = ?", f.ActorID)
	}
	if f.TargetID != "" {
		and("target = ?", f.TargetID)
	}
	if f.Type != "" {
		and("event_type = ?", f.Type)
	}
	if f.FromMs != 0 {
		and("occurred_at_ms >= ?", f.FromMs)
	}
	if f.ToMs != 0 {
		and("occurred_at_ms <= ?", f.ToMs)
	}
	if f.BeforeID != "" {
		and("(occurred_at_ms, id) < (?, ?)", f.BeforeMs, f.BeforeID)
	}
	args = append(args, f.Limit)
	return all[identity.AuditEvent](ctx, a.db, `
		SELECT `+columns[identity.AuditEvent]()+`
		FROM audit_events
		WHERE `+where.String()+`
		ORDER BY occurred_at_ms DESC, id DESC
		LIMIT $`+strconv.Itoa(len(args)), args...)
}

// DeleteBefore deletes lines written before a time, the oldest first and limit at most, and says how many.
func (a *AuditEvents) DeleteBefore(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := a.db.Exec(ctx, `
		DELETE FROM audit_events
		WHERE project_id = $1 AND id IN (
			SELECT id
			FROM audit_events
			WHERE project_id = $1 AND occurred_at_ms < $2
			ORDER BY occurred_at_ms
			LIMIT $3
		)`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}
