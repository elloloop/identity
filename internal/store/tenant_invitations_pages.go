package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// InvitationFilter says which invitations of a company to read. An empty field leaves out none.
type InvitationFilter struct {
	// Query is what the address begins with. Of a link or a code that sets up an account a company made, both that
	// account's address and the one it was sent to are looked at. Case makes no difference.
	Query string
	// Status is what an invitation is at NowMs. One that was pending and ran out is "expired", whatever its row says.
	Status string
	NowMs  int64
	// BeforeMs and BeforeID are the last invitation of the page before, and empty for the first page.
	BeforeMs int64
	BeforeID string
	Limit    int
}

// Page returns invitations of a company in the order of List, the newest first, those a filter leaves. By
// tenant_invitations_project_tenant_created_idx.
func (t *TenantInvitations) Page(ctx context.Context, projectID, tenantID string, f InvitationFilter) ([]identity.TenantInvitation, error) {
	// starts_with takes the query as it is, so a % in it is a % and nothing else.
	return all[identity.TenantInvitation](ctx, t.db, `SELECT `+columns[identity.TenantInvitation]()+`
		FROM tenant_invitations
		WHERE project_id = $1 AND tenant_id = $2 AND ($4 = '' OR (created_at_ms, id) < ($3, $4))
			AND ($5 = '' OR starts_with(lower(email), lower($5)) OR starts_with(lower(delivery_email), lower($5)))
			AND ($6 = '' OR $6 = CASE WHEN status = 'pending' AND expires_at_ms <= $7 THEN 'expired' ELSE status END)
		ORDER BY created_at_ms DESC, id DESC LIMIT $8`,
		projectID, tenantID, f.BeforeMs, f.BeforeID, f.Query, f.Status, f.NowMs, f.Limit)
}
