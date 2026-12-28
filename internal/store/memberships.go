package store

import (
	"context"
	"errors"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// Memberships reads and writes tenant_memberships: one account in one company.
type Memberships struct{ db *DB }

// NewMemberships returns the store.
func NewMemberships(db *DB) *Memberships { return &Memberships{db: db} }

// Member is a place with what a company's list shows of whoever has it. Through and AskedThrough are addresses, or a
// name where the account has none.
type Member struct {
	identity.TenantMembership
	Through         string `db:"through"`
	AskedThrough    string `db:"asked_through"`
	AccountKind     string `db:"account_kind"`
	ManagedByTenant string `db:"managed_by_tenant_id"`
}

// errNoPlaceNamed is what a caller hears who names no company, no account and no identifier. It would else have every
// place of the project.
var errNoPlaceNamed = errors.New("store: which places is not said")

// placesNamed finds the places that match every field set of an identity.Places. Its values are what placesValues returns.
const placesNamed = `project_id = $1
	AND ($2 = '' OR tenant_id = $2)
	AND ($3 = '' OR user_id = $3)
	AND ($4 = '' OR identifier_id = $4)
	AND ($5 = '' OR tenant_id <> $5)`

// placesValues returns the values of placesNamed. The company to leave out names nothing by itself.
func placesValues(projectID string, which identity.Places) ([]any, error) {
	if which.TenantID == "" && which.UserID == "" && which.IdentifierID == "" {
		return nil, errNoPlaceNamed
	}
	return []any{projectID, which.TenantID, which.UserID, which.IdentifierID, which.NotTenantID}, nil
}

// Get returns somebody's place in a company, or nil. By the unique index on the project, the company and the account.
func (m *Memberships) Get(ctx context.Context, projectID, tenantID, userID string) (*identity.TenantMembership, error) {
	return one[identity.TenantMembership](ctx, m.db, `SELECT `+columns[identity.TenantMembership]()+`
		FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`, projectID, tenantID, userID)
}

// Lock returns the places that match every field of which that is set, each locked until the transaction ends. They are
// locked in the order of the company and the account, so two calls over the same places never wait for each other.
// Outside a transaction it is an error, as nothing would be held. By tenant_memberships_by_identifier where which names
// an identifier.
func (m *Memberships) Lock(ctx context.Context, projectID string, which identity.Places) ([]identity.TenantMembership, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	values, err := placesValues(projectID, which)
	if err != nil {
		return nil, err
	}
	return all[identity.TenantMembership](ctx, m.db, `SELECT `+columns[identity.TenantMembership]()+`
		FROM tenant_memberships WHERE `+placesNamed+`
		ORDER BY tenant_id, user_id FOR UPDATE`, values...)
}

// TenantIDs returns the companies of the places that match which, in the order of their ids, so that a caller can lock
// them before it locks the places.
func (m *Memberships) TenantIDs(ctx context.Context, projectID string, which identity.Places) ([]string, error) {
	values, err := placesValues(projectID, which)
	if err != nil {
		return nil, err
	}
	return all[string](ctx, m.db, `
		SELECT DISTINCT tenant_id FROM tenant_memberships WHERE `+placesNamed+` ORDER BY tenant_id`, values...)
}

// Owners returns the accounts a company stands on now: an active place with the role owner, of a person whose account is
// active. An owner whose account waits to be deleted is none of them, or the company would have nobody once that time is
// over. The caller has locked the company's row, so the answer holds until its transaction ends.
func (m *Memberships) Owners(ctx context.Context, projectID, tenantID string, nowMs int64) ([]string, error) {
	return m.answering(ctx, projectID, tenantID, nowMs, []string{identity.StatusActive}, identity.RoleOwner)
}

// Governors returns the people who can govern a company now: owners and admins with an active place and an account
// that can sign in, which is what identity.StatusCanSignIn takes. Signing in calls off the deletion one waits for.
func (m *Memberships) Governors(ctx context.Context, projectID, tenantID string, nowMs int64) ([]string, error) {
	return m.answering(ctx, projectID, tenantID, nowMs,
		[]string{identity.StatusActive, identity.StatusPendingDeletion}, identity.RoleOwner, identity.RoleAdmin)
}

// answering returns the people with one of these roles and an account in one of these statuses who can use the role now,
// in the order of their ids.
func (m *Memberships) answering(
	ctx context.Context, projectID, tenantID string, nowMs int64, statuses []string, roles ...string,
) ([]string, error) {
	return all[string](ctx, m.db, `
		SELECT m.user_id FROM tenant_memberships m
		JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.role = ANY($3) AND m.status = 'active'
			AND (m.ends_at_ms = 0 OR m.ends_at_ms > $4)
			AND u.identity_kind = 'human' AND u.status = ANY($5)
		ORDER BY m.user_id`,
		projectID, tenantID, roles, nowMs, statuses)
}

// Insert adds a place, and says false where the person has one in that company already. The unique index on the
// project, the company and the account decides, so of two at the same moment one is added.
func (m *Memberships) Insert(ctx context.Context, row identity.TenantMembership) (bool, error) {
	n, err := insertNew(ctx, m.db, "tenant_memberships", "(project_id, tenant_id, user_id)", row)
	return n == 1, err
}

// Update writes everything about a place that can change, where it still has the status it was read with. It says
// false where it has not, or is gone. Whose place it is, in which company and since when never change.
func (m *Memberships) Update(ctx context.Context, row identity.TenantMembership, was string) (bool, error) {
	duties := row.Duties
	if duties == nil {
		duties = []string{} // The column holds no NULL.
	}
	tag, err := m.db.Exec(ctx, `
		UPDATE tenant_memberships SET identifier_id = $4, asked_identifier_id = $5, source = $6, role = $7, status = $8,
			role_granted_by = $9, duties = $10, paused_reason = $11, ends_at_ms = $12, end_counts_from_ms = $13,
			ends_told_at_ms = $14, suspended_by = $15, updated_at_ms = $16
		WHERE project_id = $1 AND id = $2 AND status = $3`,
		row.ProjectID, row.ID, was, row.IdentifierID, row.AskedIdentifierID, row.Source, row.Role, row.Status,
		row.RoleGrantedBy, duties, row.PausedReason, row.EndsAtMs, row.EndCountsFromMs, row.EndsToldAtMs, row.SuspendedBy,
		row.UpdatedAtMs)
	return tag.RowsAffected() == 1, err
}

// SetGuestEnds gives every guest of a company whose end comes from the rule the end that many days make, and says how
// many of the active ones are over with it. With 0 days none ends. One whose place ended already keeps that day: a
// longer rule lets nobody in again, an admin does. Whoever was told that their place ends is told again where that moved.
func (m *Memberships) SetGuestEnds(ctx context.Context, projectID, tenantID string, days int32, nowMs int64) (int, error) {
	const end = `CASE WHEN $3::bigint = 0 THEN 0 ELSE GREATEST(end_counts_from_ms + $3::bigint * 86400000, $4::bigint) END`
	over, err := one[int](ctx, m.db, `
		WITH guests AS (
			UPDATE tenant_memberships SET updated_at_ms = $4, ends_at_ms = `+end+`,
				ends_told_at_ms = CASE WHEN ends_at_ms = `+end+` THEN ends_told_at_ms ELSE 0 END
			WHERE project_id = $1 AND tenant_id = $2 AND role = 'guest' AND end_counts_from_ms > 0 AND paused_reason <> 'ended'
			RETURNING status, ends_at_ms
		)
		SELECT count(*) FROM guests WHERE status = 'active' AND ends_at_ms > 0 AND ends_at_ms <= $4::bigint`,
		projectID, tenantID, int64(days), nowMs)
	if err != nil {
		return 0, err
	}
	return *over, nil
}

// Delete deletes one place, and says whether it was there.
func (m *Memberships) Delete(ctx context.Context, projectID, id string) (bool, error) {
	tag, err := m.db.Exec(ctx, `DELETE FROM tenant_memberships WHERE project_id = $1 AND id = $2`, projectID, id)
	return tag.RowsAffected() == 1, err
}

// List returns everybody in a company, or the one account userID names, with the one address each belongs by, those
// who came first before the others. It reads no other address of theirs.
//
// Where an identifier has no address its name is shown, and nothing where that says nothing to anybody: the id somebody
// has at a provider, or the digest that is all a project keeps of a work address. One that was taken back still gives
// its address, as it is the one the company knows the person by.
func (m *Memberships) List(ctx context.Context, projectID, tenantID, userID string) ([]Member, error) {
	return all[Member](ctx, m.db, `
		SELECT `+columns[identity.TenantMembership]("m")+`,
			COALESCE(`+shownOf("i")+`, '') AS through, COALESCE(`+shownOf("a")+`, '') AS asked_through,
			u.identity_kind AS account_kind, u.managed_by_tenant_id
		FROM tenant_memberships m
		JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id
		LEFT JOIN identifiers i ON i.project_id = m.project_id AND i.id = m.identifier_id AND i.user_id = m.user_id
		LEFT JOIN identifiers a ON a.project_id = m.project_id AND a.id = m.asked_identifier_id AND a.user_id = m.user_id
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND ($3 = '' OR m.user_id = $3)
		ORDER BY m.created_at_ms, m.id`, projectID, tenantID, userID)
}

// shownOf is what a company is shown of the identifier in table, as identity.Identifier.OnMainDomain says it, or NULL
// where that is nothing.
func shownOf(table string) string {
	return strings.ReplaceAll(`CASE WHEN i.value_key_version > 0 THEN NULL
			WHEN i.kind NOT IN ('email', 'username') THEN NULLIF(i.address, '')
			WHEN i.address = '' THEN i.value
			WHEN strpos(i.value, '@') = 0 THEN i.address
			ELSE split_part(i.address, '@', 1) || '@' || split_part(i.value, '@', 2) END`, "i.", table+".")
}

// MatchPhones returns the active members of a company whose phone number has one of the digests. Only a number that
// its holder proved and lets others find them by is looked at. The digest is worked out for this company's members
// only, never for a whole project.
func (m *Memberships) MatchPhones(ctx context.Context, projectID, tenantID string, digests [][]byte) ([]string, error) {
	return all[string](ctx, m.db, `
		SELECT DISTINCT m.user_id FROM tenant_memberships m
		JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id
		JOIN identifiers i ON i.project_id = m.project_id AND i.user_id = m.user_id
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.status = 'active'
			AND u.status = 'active' AND u.identity_kind = 'human'
			AND i.kind = 'phone' AND i.state = 'active' AND i.proved_at_ms > 0 AND i.findable
			AND sha256(convert_to(i.value, 'UTF8')) = ANY($3)
		ORDER BY m.user_id`, projectID, tenantID, digests)
}

// DueTenantIDs returns companies with places that reached their end, those that wait longest first. Nothing is locked:
// the caller locks the company, then the places. By tenant_memberships_ending.
func (m *Memberships) DueTenantIDs(ctx context.Context, projectID string, nowMs int64, limit int) ([]string, error) {
	return all[string](ctx, m.db, `
		SELECT tenant_id FROM tenant_memberships
		WHERE project_id = $1 AND status = 'active' AND ends_at_ms > 0 AND ends_at_ms <= $2
		GROUP BY tenant_id ORDER BY min(ends_at_ms), tenant_id LIMIT $3`, projectID, nowMs, limit)
}

// LockDue returns a company's places that reached their end, each locked until the transaction ends. A place that a
// transaction before this one gave a later end is read again, and is not among them. Outside a transaction it is an
// error, as nothing would be held.
func (m *Memberships) LockDue(ctx context.Context, projectID, tenantID string, nowMs int64) ([]identity.TenantMembership, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return all[identity.TenantMembership](ctx, m.db, `SELECT `+columns[identity.TenantMembership]()+`
		FROM tenant_memberships
		WHERE project_id = $1 AND tenant_id = $2 AND status = 'active' AND ends_at_ms > 0 AND ends_at_ms <= $3
		ORDER BY user_id FOR UPDATE`, projectID, tenantID, nowMs)
}
