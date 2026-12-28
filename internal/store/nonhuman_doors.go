package store

import "context"

// NonHumanDoors reads what decides whether a non-human identity may enter a company, and which work in one. It writes
// nothing.
type NonHumanDoors struct{ db *DB }

// NewNonHumanDoors returns the store.
func NewNonHumanDoors(db *DB) *NonHumanDoors { return &NonHumanDoors{db: db} }

// NonHumanStanding is one identity at one company's door, and the person it stands or falls with there: who first
// added the key for the company's own, its owner otherwise.
//
// TenantLive is false for a company that is suspended or gone. PlaceStatus and HumanStatus are the status of
// the two places there, empty for no place, and PlaceEndsAtMs and HumanEndsAtMs when they end, 0 for never.
// PlaceRole and PlaceDuties are what the identity may do there itself.
// HumanEnteredAtMs is when that person was last in the company, 0 for never. HumanOff says that their account itself is
// out of use or gone, which their place does not show: it stays as it is for when they come back.
//
// Tables: tenants, tenant_memberships, tenant_visits, users, all only read
type NonHumanStanding struct {
	TenantLive       bool     `db:"tenant_live"`
	PlaceStatus      string   `db:"place_status"`
	PlaceEndsAtMs    int64    `db:"place_ends_at_ms"`
	PlaceRole        string   `db:"place_role"`
	PlaceDuties      []string `db:"place_duties"`
	HumanStatus      string   `db:"human_status"`
	HumanEndsAtMs    int64    `db:"human_ends_at_ms"`
	HumanRole        string   `db:"human_role"`
	HumanDuties      []string `db:"human_duties"`
	HumanEnteredAtMs int64    `db:"human_entered_at_ms"`
	HumanOff         bool     `db:"human_off"`
}

// At reads how an identity, and the person it stands with, stand at a company. The company and the two places are locked
// against change until the transaction ends, so nobody is removed between the reading and the session it lets in.
// Outside a transaction it is an error, as nothing would be held. A company that is not there gives the zero value.
//
// The locks come first, in statements of their own: what is read after them is what the last change left, and not what
// stood there before the wait. By the primary keys of tenants and users, tenant_memberships_project_tenant_user_uidx and
// tenant_visits_by_place.
//
// The person's account is only read, as accounts are locked before companies and a caller may hold this one already. One
// that goes out of use at this very moment is seen when the session it let in is renewed.
func (d *NonHumanDoors) At(ctx context.Context, projectID, tenantID, identityID, humanID string) (NonHumanStanding, error) {
	if !Inside(ctx) {
		return NonHumanStanding{}, errNoTransaction
	}
	if _, err := d.db.Exec(ctx, `SELECT 1 FROM tenants WHERE project_id = $1 AND id = $2 FOR SHARE`, projectID, tenantID); err != nil {
		return NonHumanStanding{}, err
	}
	if _, err := d.db.Exec(ctx, `SELECT 1 FROM tenant_memberships
		WHERE project_id = $1 AND tenant_id = $2 AND user_id IN ($3, $4)
		ORDER BY user_id FOR SHARE`, projectID, tenantID, identityID, humanID); err != nil {
		return NonHumanStanding{}, err
	}
	return d.Look(ctx, projectID, tenantID, identityID, humanID)
}

// Look reads what At reads and holds nothing, for an answer that is only good for the moment it is given in, such as
// what a token is worth. It waits for nobody and nobody waits for it, and may run outside a transaction. Whoever opens
// or keeps something by the answer asks At: here a place may end right after it was read.
func (d *NonHumanDoors) Look(ctx context.Context, projectID, tenantID, identityID, humanID string) (NonHumanStanding, error) {
	standing, err := one[NonHumanStanding](ctx, d.db, `
		SELECT t.status IN ('latent', 'claimed') AS tenant_live,
			COALESCE(m.status, '') AS place_status, COALESCE(m.ends_at_ms, 0) AS place_ends_at_ms,
			COALESCE(m.role, '') AS place_role, COALESCE(m.duties, '{}') AS place_duties,
			COALESCE(p.status, '') AS human_status, COALESCE(p.ends_at_ms, 0) AS human_ends_at_ms,
			COALESCE(p.role, '') AS human_role, COALESCE(p.duties, '{}') AS human_duties,
			COALESCE((SELECT max(v.last_used_at_ms) FROM tenant_visits v
				WHERE v.project_id = $1 AND v.membership_id = p.id), 0) AS human_entered_at_ms,
			COALESCE((SELECT lower(u.status) NOT IN ('', 'active') FROM users u
				WHERE u.project_id = $1 AND u.id = $4), $4 <> '') AS human_off
		FROM tenants t
		LEFT JOIN tenant_memberships m ON m.project_id = $1 AND m.tenant_id = t.id AND m.user_id = $3
		LEFT JOIN tenant_memberships p ON p.project_id = $1 AND p.tenant_id = t.id AND p.user_id = $4
		WHERE t.project_id = $1 AND t.id = $2`, projectID, tenantID, identityID, humanID)
	if err != nil || standing == nil {
		return NonHumanStanding{}, err
	}
	return *standing, nil
}

// LockCompanies returns the companies an identity has a place in, whatever became of the place or of the company, each
// locked until the transaction ends. They are locked in the order of their ids, as everybody who locks several does, so
// two calls never wait for each other. Outside a transaction it is an error, as nothing would be held. By
// tenant_memberships_project_user_idx and the primary key of tenants.
func (d *NonHumanDoors) LockCompanies(ctx context.Context, projectID, identityID string) ([]string, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return all[string](ctx, d.db, `
		SELECT t.id FROM tenants t
		WHERE t.project_id = $1 AND t.id IN (
			SELECT m.tenant_id FROM tenant_memberships m WHERE m.project_id = $1 AND m.user_id = $2)
		ORDER BY t.id FOR UPDATE`, projectID, identityID)
}

// Working returns the non-human identities with an active place in a company, in the order of their ids: those one
// person owns, or every one where ownerUserID is empty. By tenant_memberships_project_tenant_user_uidx.
func (d *NonHumanDoors) Working(ctx context.Context, projectID, tenantID, ownerUserID string) ([]string, error) {
	return all[string](ctx, d.db, `
		SELECT m.user_id FROM tenant_memberships m
		JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.status = 'active'
			AND u.identity_kind = 'non_human' AND ($3 = '' OR u.owner_user_id = $3)
		ORDER BY m.user_id`, projectID, tenantID, ownerUserID)
}
