package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// EndsSoon says which ends of places are near: those after AfterMs and no later than UntilMs, of a place that is given
// for LastsMs or longer.
type EndsSoon struct {
	AfterMs int64
	UntilMs int64
	LastsMs int64
}

// EndingPlace is a place whose end is near. Address is the one its holder is in the company by. It is empty where they
// are in it by something else, such as a phone number, and where the project keeps no more of it than a digest.
type EndingPlace struct {
	identity.TenantMembership
	Address string `db:"address"`
}

// endingPlaces finds the places of a project whose guest is to be told that they end. $2, $3 and $4 are an EndsSoon.
//
// How long a place is given for counts from when it was renewed by the rule, and otherwise from when it is there. Left
// out is whoever could not come in anyway: their account or their company is switched off, or their place is not
// active. Both functions below ask this same question. A company that one of them found and the other had nothing in
// would else be found again and again, and keep the ones after it from their turn.
const endingPlaces = `
	FROM tenant_memberships m
	JOIN tenants t ON t.project_id = m.project_id AND t.id = m.tenant_id AND t.status <> 'suspended'
	JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id AND u.identity_kind = 'human' AND u.status = 'active'
	LEFT JOIN identifiers i ON i.project_id = m.project_id AND i.id = m.identifier_id AND i.user_id = m.user_id
	WHERE m.project_id = $1 AND m.role = 'guest' AND m.status = 'active' AND m.ends_told_at_ms = 0
		AND m.ends_at_ms > 0 AND m.ends_at_ms > $2 AND m.ends_at_ms <= $3
		AND m.ends_at_ms - GREATEST(m.end_counts_from_ms, m.created_at_ms) >= $4`

// EndingTenantIDs returns companies with guests who are to be told that their place ends, those whose end is nearest
// first. Nothing is locked: the caller locks the company, then the places. By tenant_memberships_ending.
func (m *Memberships) EndingTenantIDs(ctx context.Context, projectID string, soon EndsSoon, limit int) ([]string, error) {
	return all[string](ctx, m.db, `SELECT m.tenant_id `+endingPlaces+`
		GROUP BY m.tenant_id ORDER BY min(m.ends_at_ms), m.tenant_id LIMIT $5`,
		projectID, soon.AfterMs, soon.UntilMs, soon.LastsMs, limit)
}

// LockEnding returns places of a company whose guest is to be told that they end, those that end first before the
// others, each locked until the transaction ends. The company is locked before. Outside a transaction it is an error,
// as nothing would be held.
func (m *Memberships) LockEnding(ctx context.Context, projectID, tenantID string, soon EndsSoon, limit int) ([]EndingPlace, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return all[EndingPlace](ctx, m.db, `SELECT `+columns[identity.TenantMembership]("m")+`,
			CASE WHEN i.value_key_version > 0 THEN '' WHEN i.address <> '' THEN i.address
				WHEN i.kind = 'email' THEN i.value ELSE '' END AS address `+endingPlaces+`
			AND m.tenant_id = $5
		ORDER BY m.ends_at_ms, m.user_id LIMIT $6 FOR UPDATE OF m`,
		projectID, soon.AfterMs, soon.UntilMs, soon.LastsMs, tenantID, limit)
}
