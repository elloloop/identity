package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Tenants keeps companies. Its row for a company is also what every change to that company's rule, domains, owners and
// state locks first, so two of them never cross, whether or not the company has a rule of its own yet.
//
// Table: tenants
type Tenants struct{ db *DB }

// NewTenants returns the store of db.
func NewTenants(db *DB) *Tenants { return &Tenants{db: db} }

// Add writes a new company. A row of another project is refused here, as no policy of the table does it. Two companies
// may have the same name.
func (t *Tenants) Add(ctx context.Context, row identity.Tenant) error {
	if row.ProjectID != identity.ProjectOf(ctx).ID {
		return ErrOtherProject
	}
	return insert(ctx, t.db, "tenants", row)
}

// ByID returns one company, or nil. By the primary key.
func (t *Tenants) ByID(ctx context.Context, id string) (*identity.Tenant, error) {
	return one[identity.Tenant](ctx, t.db, `SELECT `+columns[identity.Tenant]()+`
		FROM tenants WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id)
}

// Lock returns companies with their rows locked until the transaction ends, in the order of their ids, whatever order
// they are named in. One that is not there is left out. One statement locks them all, so two calls that name the same
// two companies never wait for each other. Outside a transaction it is an error, as nothing would be held. By the
// primary key.
func (t *Tenants) Lock(ctx context.Context, ids ...string) ([]identity.Tenant, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	if len(ids) == 0 {
		return nil, nil
	}
	return all[identity.Tenant](ctx, t.db, `SELECT `+columns[identity.Tenant]()+`
		FROM tenants WHERE project_id = $1 AND id = ANY($2)
		ORDER BY id FOR UPDATE`, identity.ProjectOf(ctx).ID, ids)
}

// Page returns up to limit companies, the newest first, after the one made at beforeMs with the id beforeID. With
// beforeID empty it starts at the newest. By tenants_project_created_idx, read backwards.
func (t *Tenants) Page(ctx context.Context, beforeMs int64, beforeID string, limit int) ([]identity.Tenant, error) {
	return all[identity.Tenant](ctx, t.db, tenantsPageQuery(), identity.ProjectOf(ctx).ID, beforeID, beforeMs, limit)
}

// tenantsPageQuery is the statement of Page.
func tenantsPageQuery() string {
	return `SELECT ` + columns[identity.Tenant]() + `
		FROM tenants WHERE project_id = $1 AND ($2 = '' OR (created_at_ms, id) < ($3, $2))
		ORDER BY created_at_ms DESC, id DESC LIMIT $4`
}

// Move gives a company another status, and returns it as it then is, or nil when it was not in the one it was to
// leave. The statement decides, so of two calls that move it at the same moment one does. By the primary key.
func (t *Tenants) Move(ctx context.Context, id, from, to string, nowMs int64) (*identity.Tenant, error) {
	return one[identity.Tenant](ctx, t.db, `
		UPDATE tenants SET status = $4, updated_at_ms = $5
		WHERE project_id = $1 AND id = $2 AND status = $3
		RETURNING `+columns[identity.Tenant](), identity.ProjectOf(ctx).ID, id, from, to, nowMs)
}

// MadeSince says how many companies an account has made since sinceMs, those suspended since included. Whoever counts
// before making one has locked the account's row first, so two at the same moment are counted one after the other. By
// tenants_project_created_by_idx, which has the companies somebody made and no others.
func (t *Tenants) MadeSince(ctx context.Context, userID string, sinceMs int64) (int, error) {
	made, err := one[int](ctx, t.db, `
		SELECT count(*) FROM tenants
		WHERE project_id = $1 AND created_by = $2 AND created_by <> '' AND created_at_ms >= $3`,
		identity.ProjectOf(ctx).ID, userID, sinceMs)
	if err != nil {
		return 0, err
	}
	return *made, nil
}
