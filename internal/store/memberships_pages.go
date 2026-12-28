package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// ListedMember is a member as the list of a company shows them. LastInAtMs is when they were last in the company, in
// whichever session, and 0 where they never were.
type ListedMember struct {
	Member
	LastInAtMs int64 `db:"last_in_at_ms"`
}

// MemberFilter says which members of a company to read. An empty field leaves out nobody.
type MemberFilter struct {
	// Query is what the name of an account begins with, and with ByAddress also the address they belong by. Case makes no
	// difference.
	Query     string
	ByAddress bool
	Role      string
	Status    string
	// AfterMs and AfterID are the last member of the page before.
	AfterMs int64
	AfterID string
	Limit   int
}

// Page returns members of a company in the order of List, those a filter leaves.
//
// The visits of a place outlive their sessions, so the last of them says when somebody was last in. It is looked up for
// the members of the page only, by tenant_visits_by_place.
func (m *Memberships) Page(ctx context.Context, projectID, tenantID string, f MemberFilter) ([]ListedMember, error) {
	// starts_with takes the query as it is, so a % in it is a % and nothing else.
	return all[ListedMember](ctx, m.db, `
		SELECT `+columns[identity.TenantMembership]("m")+`,
			COALESCE(`+shownOf("i")+`, '') AS through, COALESCE(`+shownOf("a")+`, '') AS asked_through,
			u.identity_kind AS account_kind, u.managed_by_tenant_id,
			COALESCE((
				SELECT max(been.last_used_at_ms) FROM tenant_visits been
				WHERE been.project_id = $1 AND been.membership_id = m.id
			), 0) AS last_in_at_ms
		FROM tenant_memberships m
		JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id
		LEFT JOIN identifiers i ON i.project_id = m.project_id AND i.id = m.identifier_id AND i.user_id = m.user_id
		LEFT JOIN identifiers a ON a.project_id = m.project_id AND a.id = m.asked_identifier_id AND a.user_id = m.user_id
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND (m.created_at_ms, m.id) > ($3, $4)
			AND ($5 = '' OR m.role = $5) AND ($6 = '' OR m.status = $6)
			AND ($7 = '' OR starts_with(lower(u.name), lower($7))
				OR ($8 AND starts_with(lower(COALESCE(`+shownOf("i")+`, '')), lower($7))))
		ORDER BY m.created_at_ms, m.id LIMIT $9`,
		projectID, tenantID, f.AfterMs, f.AfterID, f.Role, f.Status, f.Query, f.ByAddress, f.Limit)
}
