package store

import "context"

// HelpRequests reads and writes admin_help_requests, what people who cannot sign in ask of a project's admins, and
// managed_help_notices, which counts what a company's admins were sent for accounts the company made.
type HelpRequests struct{ db *DB }

// NewHelpRequests returns the store.
func NewHelpRequests(db *DB) *HelpRequests { return &HelpRequests{db: db} }

// The states of a request for help.
const (
	HelpPending  = "pending"
	HelpResolved = "resolved"
	HelpRejected = "rejected"
)

// HelpRequest is one request to the admins of a project. Email is what somebody typed: nothing says it is theirs.
//
// Table: admin_help_requests
type HelpRequest struct {
	ID              string `db:"id"`
	ProjectID       string `db:"project_id"`
	Email           string `db:"email"`
	Reason          string `db:"reason"`
	SourceIP        string `db:"source_ip"`
	UserAgent       string `db:"user_agent"`
	Status          string `db:"status"`
	ResolvedBy      string `db:"resolved_by"`
	ResolutionNotes string `db:"resolution_notes"`
	ResolvedAtMs    int64  `db:"resolved_at_ms"`
	CreatedAtMs     int64  `db:"created_at_ms"`
}

// HelpNotice is one time a company's admins were told that somebody asks for help with an account it made. SourceKey
// is a digest of the network it was asked from.
//
// Table: managed_help_notices
type HelpNotice struct {
	ID          string `db:"id"`
	ProjectID   string `db:"project_id"`
	TenantID    string `db:"tenant_id"`
	UserID      string `db:"user_id"`
	SourceKey   string `db:"source_key"`
	CreatedAtMs int64  `db:"created_at_ms"`
}

// HelpCounts are how often a company's admins were told since a moment: about one account, about all of the company's,
// and from one network about any company.
type HelpCounts struct {
	Account int `db:"account"`
	Tenant  int `db:"tenant"`
	Source  int `db:"source"`
}

// Add keeps a request while fewer than most of the same address wait since a moment, and says whether it did. Case is
// not told apart in the address.
//
// Two at the same moment may both be kept where there was room for one. The limit keeps a list readable and guards
// nothing.
func (h *HelpRequests) Add(ctx context.Context, r HelpRequest, most int, sinceMs int64) (bool, error) {
	tag, err := h.db.Exec(ctx, `
		INSERT INTO admin_help_requests (id, project_id, email, reason, source_ip, user_agent, status, resolved_by,
			resolution_notes, resolved_at_ms, created_at_ms)
		SELECT $1::text, $2::text, $3::text, $4::text, $5::text, $6::text, $7::text, $8::text, $9::text, $10::bigint, $11::bigint
		WHERE (
			SELECT count(*) FROM admin_help_requests
			WHERE project_id = $2 AND lower(email) = lower($3) AND status = 'pending' AND created_at_ms >= $12
		) < $13`,
		r.ID, r.ProjectID, r.Email, r.Reason, r.SourceIP, r.UserAgent, r.Status, r.ResolvedBy,
		r.ResolutionNotes, r.ResolvedAtMs, r.CreatedAtMs, sinceMs, most)
	return tag.RowsAffected() == 1, err
}

// List returns up to limit requests, newest first, after the one that beforeMs and beforeID name. An empty status is
// every state, and a beforeMs of 0 is the first page.
func (h *HelpRequests) List(ctx context.Context, projectID, status string, beforeMs int64, beforeID string, limit int) ([]HelpRequest, error) {
	return all[HelpRequest](ctx, h.db, `
		SELECT `+columns[HelpRequest]()+` FROM admin_help_requests
		WHERE project_id = $1 AND ($2::text = '' OR status = $2)
			AND ($3::bigint = 0 OR (created_at_ms, id) < ($3, $4::text))
		ORDER BY created_at_ms DESC, id DESC LIMIT $5`,
		projectID, status, beforeMs, beforeID, limit)
}

// CountPending says how many requests of a project wait.
func (h *HelpRequests) CountPending(ctx context.Context, projectID string) (int, error) {
	var n int
	err := h.db.QueryRow(ctx, `SELECT count(*) FROM admin_help_requests WHERE project_id = $1 AND status = 'pending'`,
		projectID).Scan(&n)
	return n, err
}

// Of returns one request, or nil.
func (h *HelpRequests) Of(ctx context.Context, projectID, id string) (*HelpRequest, error) {
	return one[HelpRequest](ctx, h.db, `
		SELECT `+columns[HelpRequest]()+` FROM admin_help_requests WHERE project_id = $1 AND id = $2`, projectID, id)
}

// Close ends a request that waits, as resolved or rejected, and returns it. Nil where none of that id waits. Of two
// admins at the same moment one closes it.
func (h *HelpRequests) Close(ctx context.Context, projectID, id, status, by, notes string, nowMs int64) (*HelpRequest, error) {
	return one[HelpRequest](ctx, h.db, `
		UPDATE admin_help_requests SET status = $3, resolved_by = $4, resolution_notes = $5, resolved_at_ms = $6
		WHERE project_id = $1 AND id = $2 AND status = 'pending'
		RETURNING `+columns[HelpRequest](), projectID, id, status, by, notes, nowMs)
}

// MadeFor returns the company that made an account, where the person may ask that company for help: their place in it
// is active, suspended or paused. Empty for an account a person made, for one whose place ended, and for none, and
// while the product's staff have the company suspended, as nobody there can change anything then.
func (h *HelpRequests) MadeFor(ctx context.Context, projectID, userID string) (string, error) {
	tenantID, err := one[string](ctx, h.db, `
		SELECT u.managed_by_tenant_id FROM users u
		JOIN tenants t ON t.project_id = u.project_id AND t.id = u.managed_by_tenant_id
		JOIN tenant_memberships m ON m.project_id = u.project_id AND m.tenant_id = t.id AND m.user_id = u.id
		WHERE u.project_id = $1 AND u.id = $2 AND t.status <> 'suspended' AND m.status IN ('active', 'suspended', 'paused')`,
		projectID, userID)
	if err != nil || tenantID == nil {
		return "", err
	}
	return *tenantID, nil
}

// NameFor returns what the admins of a company know an account by: its name, or where it has none the address it is in
// the company by. Empty where it has neither, as an address the person has elsewhere is not the company's to read.
func (h *HelpRequests) NameFor(ctx context.Context, projectID, tenantID, userID string) (string, error) {
	name, err := one[string](ctx, h.db, `
		SELECT COALESCE(NULLIF(u.name, ''), i.address, '') FROM users u
		LEFT JOIN tenant_memberships m ON m.project_id = u.project_id AND m.tenant_id = $2 AND m.user_id = u.id
		LEFT JOIN identifiers i ON i.project_id = m.project_id AND i.id = m.identifier_id AND i.user_id = u.id
		WHERE u.project_id = $1 AND u.id = $3`, projectID, tenantID, userID)
	if err != nil || name == nil {
		return "", err
	}
	return *name, nil
}

// LockTenant makes everybody else who asks for the same company wait until the transaction ends, so that what
// CountNotices says still holds when AddNotice runs. It takes no row, and so never waits for a change of the company.
// Outside a transaction it is an error.
func (h *HelpRequests) LockTenant(ctx context.Context, projectID, tenantID string) error {
	return hold(ctx, h.db, "managed_help:"+projectID+":"+tenantID)
}

// CountNotices says how often a company's admins were told since a moment.
func (h *HelpRequests) CountNotices(ctx context.Context, projectID, tenantID, userID, sourceKey string, sinceMs int64) (HelpCounts, error) {
	var c HelpCounts
	err := h.db.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE tenant_id = $2 AND user_id = $3), count(*) FILTER (WHERE tenant_id = $2),
			count(*) FILTER (WHERE source_key = $4)
		FROM managed_help_notices WHERE project_id = $1 AND created_at_ms >= $5`,
		projectID, tenantID, userID, sourceKey, sinceMs).Scan(&c.Account, &c.Tenant, &c.Source)
	return c, err
}

// AddNotice keeps that a company's admins were told.
func (h *HelpRequests) AddNotice(ctx context.Context, n HelpNotice) error {
	return insert(ctx, h.db, "managed_help_notices", n)
}

// OnRecord says whether a company's audit list has a line of one type about an account since a moment. By
// audit_project_event_type_idx, as a company has few lines of the type that is asked for among all that a day brings.
func (h *HelpRequests) OnRecord(ctx context.Context, projectID, tenantID, userID, eventType string, sinceMs int64) (bool, error) {
	var found bool
	err := h.db.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM audit_events
			WHERE project_id = $1 AND event_type = $4 AND occurred_at_ms >= $5 AND tenant_id = $2 AND target = $3
		)`, projectID, tenantID, userID, eventType, sinceMs).Scan(&found)
	return found, err
}

// DeleteNotices deletes the notices from before a moment, and says how many.
func (h *HelpRequests) DeleteNotices(ctx context.Context, projectID string, beforeMs int64) (int, error) {
	tag, err := h.db.Exec(ctx, `DELETE FROM managed_help_notices WHERE project_id = $1 AND created_at_ms < $2`, projectID, beforeMs)
	return int(tag.RowsAffected()), err
}
