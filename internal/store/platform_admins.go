package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// PlatformAdmins reads and writes who of the host's staff project may make the host's calls. The project is always the
// context's, and the caller puts the staff project there.
//
// Table: platform_admin_grants
type PlatformAdmins struct{ db *DB }

// NewPlatformAdmins returns the store.
func NewPlatformAdmins(db *DB) *PlatformAdmins { return &PlatformAdmins{db: db} }

// PlatformAdmin is one grant, with the main address of its account.
type PlatformAdmin struct {
	UserID      string `db:"user_id"`
	Address     string `db:"address"`
	GrantedBy   string `db:"granted_by"`
	CreatedAtMs int64  `db:"created_at_ms"`
}

// AdminCandidate is what decides whether an account may be a platform admin.
type AdminCandidate struct {
	UserID    string `db:"user_id"`
	Kind      string `db:"identity_kind"`
	Status    string `db:"status"`
	Anonymous bool   `db:"is_anonymous"`
	// ManagedBy is the tenant that made the account, or empty. Child says a parent did.
	ManagedBy string `db:"managed_by_tenant_id"`
	Child     bool   `db:"child"`
	// OwnerUserID and OwnerTenantID say whose a non-human identity is: a person's, or a tenant's own. The table lets
	// one have exactly one of the two, and both are empty for a person.
	OwnerUserID   string `db:"owner_user_id"`
	OwnerTenantID string `db:"owner_tenant_id"`
	// Proved says it has a live address that was proved and that signs in.
	Proved bool `db:"proved"`
}

// Hold makes this transaction the only one of the project that gives the first grant or takes one away, until it ends.
func (p *PlatformAdmins) Hold(ctx context.Context) error {
	return hold(ctx, p.db, "platform_admins|"+identity.ProjectOf(ctx).ID)
}

// Has says whether an account has the role.
func (p *PlatformAdmins) Has(ctx context.Context, userID string) (bool, error) {
	var found bool
	err := p.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM platform_admin_grants WHERE project_id = $1 AND user_id = $2)`,
		identity.ProjectOf(ctx).ID, userID).Scan(&found)
	return found, err
}

// Candidate returns an account of the project with its row locked until the transaction ends, or nil.
func (p *PlatformAdmins) Candidate(ctx context.Context, userID string) (*AdminCandidate, error) {
	projectID := identity.ProjectOf(ctx).ID
	// The lock comes first and alone. A statement that waits for a row sees that row as it is now, and every other table
	// as it was before the wait.
	locked, err := one[string](ctx, p.db, `SELECT id FROM users WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, userID)
	if err != nil || locked == nil {
		return nil, err
	}
	return one[AdminCandidate](ctx, p.db, `
		SELECT u.id AS user_id, u.identity_kind, u.status, u.is_anonymous, u.managed_by_tenant_id, u.owner_user_id,
			COALESCE(t.owner_tenant_id, '') AS owner_tenant_id,
			EXISTS (SELECT 1 FROM guardian_edges g WHERE g.project_id = u.project_id AND g.child_user_id = u.id) AS child,
			EXISTS (SELECT 1 FROM identifiers i WHERE i.project_id = u.project_id AND i.user_id = u.id
				AND i.kind = 'email' AND i.use = 'sign_in' AND i.state = 'active' AND i.proved_at_ms > 0) AS proved
		FROM users u
		LEFT JOIN non_human_identity_states t ON t.project_id = u.project_id AND t.identity_id = u.id
		WHERE u.project_id = $1 AND u.id = $2`, projectID, userID)
}

// GrantFirst gives the role to an account where nobody has it, and says whether it did.
func (p *PlatformAdmins) GrantFirst(ctx context.Context, userID string, atMs int64) (bool, error) {
	// Two statements that each see no row would both write, so the lock is what holds the rule.
	if err := p.Hold(ctx); err != nil {
		return false, err
	}
	tag, err := p.db.Exec(ctx, `
		INSERT INTO platform_admin_grants (project_id, user_id, granted_by, created_at_ms)
		SELECT $1::text, $2::text, '', $3::bigint
		WHERE NOT EXISTS (SELECT 1 FROM platform_admin_grants WHERE project_id = $1)`,
		identity.ProjectOf(ctx).ID, userID, atMs)
	return tag.RowsAffected() > 0, err
}

// Grant gives the role to an account, and says whether it was new.
func (p *PlatformAdmins) Grant(ctx context.Context, userID, grantedBy string, atMs int64) (bool, error) {
	tag, err := p.db.Exec(ctx, `
		INSERT INTO platform_admin_grants (project_id, user_id, granted_by, created_at_ms)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (project_id, user_id) DO NOTHING`,
		identity.ProjectOf(ctx).ID, userID, grantedBy, atMs)
	return tag.RowsAffected() > 0, err
}

// anotherAdmin holds where a person of the project $1 other than the account $2 has the role and can sign in.
const anotherAdmin = `EXISTS (SELECT 1 FROM platform_admin_grants o
	JOIN users u ON u.project_id = o.project_id AND u.id = o.user_id
	WHERE o.project_id = $1 AND o.user_id <> $2 AND u.identity_kind = 'human' AND u.status = 'active')`

// IsLast says whether an account is the last person with the role, counted as Revoke counts. Whoever is to take the
// account out of use asks with the account locked. Until the transaction ends nobody else with the role can be taken
// out of use either, so of two who do it to each other at once the second is told.
func (p *PlatformAdmins) IsLast(ctx context.Context, userID string) (bool, error) {
	has, err := p.Has(ctx, userID)
	if !has || err != nil {
		return false, err // So for almost every account nobody waits here.
	}
	if err := p.Hold(ctx); err != nil {
		return false, err
	}
	last := false
	err = p.db.QueryRow(ctx, `
		SELECT NOT `+anotherAdmin+` AND EXISTS (SELECT 1 FROM users u
			WHERE u.project_id = $1 AND u.id = $2 AND u.identity_kind = 'human')`,
		identity.ProjectOf(ctx).ID, userID).Scan(&last)
	return last, err
}

// Revoke takes the role from an account. had says whether it had it, and last that it is the last person with it, in
// which case nothing was written. Only a person who is active counts as another one: nobody can sign in as a non-human
// identity, or as somebody who is switched off, to give the role again.
func (p *PlatformAdmins) Revoke(ctx context.Context, userID string) (had, last bool, err error) {
	// Two people who take it from each other at once are counted one after the other.
	if err := p.Hold(ctx); err != nil {
		return false, false, err
	}
	tag, err := p.db.Exec(ctx, `
		DELETE FROM platform_admin_grants g
		WHERE g.project_id = $1 AND g.user_id = $2 AND (
			EXISTS (SELECT 1 FROM users u
				WHERE u.project_id = g.project_id AND u.id = g.user_id AND u.identity_kind <> 'human')
			OR `+anotherAdmin+`)`,
		identity.ProjectOf(ctx).ID, userID)
	if err != nil {
		return false, false, err
	}
	if tag.RowsAffected() > 0 {
		return true, false, nil
	}
	kept, err := p.Has(ctx, userID)
	return kept, kept, err
}

// List returns every grant, the first given first. Its account has no address where it has no main one, or where the
// project keeps only a digest of it.
func (p *PlatformAdmins) List(ctx context.Context) ([]PlatformAdmin, error) {
	return all[PlatformAdmin](ctx, p.db, `
		SELECT g.user_id, COALESCE(i.address, '') AS address, g.granted_by, g.created_at_ms
		FROM platform_admin_grants g
		LEFT JOIN identifiers i ON i.project_id = g.project_id AND i.user_id = g.user_id AND i.is_main AND i.state = 'active'
		WHERE g.project_id = $1
		ORDER BY g.created_at_ms, g.user_id`,
		identity.ProjectOf(ctx).ID)
}
