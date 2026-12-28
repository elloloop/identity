package store

import (
	"context"
	"strconv"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// NonHumanLimits is what a company's rule asks of its non-human identities, said by what fails it. Each field stands
// for itself, and one that is zero or empty asks nothing.
//
// NotFrom are addresses the rule does not take. KeysFromMs is the first moment from which a key may be, for the
// identity of a person, and OwnKeysFromMs for the company's own. OwnersFromMs is the first moment from which the owner
// of a person's identity must have been in the company.
type NonHumanLimits struct {
	NotFrom       []string
	KeysFromMs    int64
	OwnKeysFromMs int64
	OwnersFromMs  int64
}

// nonHumansThere are the identities a rule decides about: those that are on, with a place in the company that is
// active and has not ended, and with a key that works. No rule lets in one without any of these, so none shuts it out.
// Its arguments are the project, the company and the time.
//
// By tenant_memberships_project_tenant_user_uidx and non_human_identity_keys_identity_idx.
const nonHumansThere = `
		SELECT u.id, u.owner_user_id, COALESCE(o.owner_tenant_id, '') <> '' AS companys_own
		FROM tenant_memberships m
		JOIN users u ON u.project_id = m.project_id AND u.id = m.user_id
		LEFT JOIN non_human_identity_states o ON o.project_id = u.project_id AND o.identity_id = u.id
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.status = 'active' AND (m.ends_at_ms = 0 OR $3 < m.ends_at_ms)
			AND u.identity_kind = 'non_human' AND lower(u.status) IN ('', 'active')
			AND EXISTS (SELECT 1 FROM non_human_identity_keys k
				WHERE k.project_id = $1 AND k.identity_id = u.id AND $3 < ` + nonHumanKeyStops + `)`

// lastSession is the session an identity i opened last in the company, for a LATERAL. One that ended is known until it
// is swept away. By non_human_identity_sessions_identity_idx.
const lastSession = `(
			SELECT n.ip_address FROM non_human_identity_sessions n
			WHERE n.project_id = $1 AND n.identity_id = i.id AND n.tenant_id = $2
			ORDER BY n.created_at_ms DESC, n.sid DESC LIMIT 1)`

// NonHumanAddresses returns the network addresses the non-human identities of a company came in from last, each once.
// Which of them a rule takes is for the caller to say. An identity that was never there, or whose last session is
// swept away, has none.
func (r *TenantRules) NonHumanAddresses(ctx context.Context, tenantID string, atMs int64) ([]string, error) {
	return all[string](ctx, r.db, `
		SELECT DISTINCT last.ip_address
		FROM (`+nonHumansThere+`) i
		CROSS JOIN LATERAL `+lastSession+` last
		ORDER BY last.ip_address`, identity.ProjectOf(ctx).ID, tenantID, atMs)
}

// NonHumansOut counts the non-human identities of a company that could not come in at atMs under these limits, with
// what they have then: each is counted once, however many of the limits it fails. An owner who has no place in the
// company was never there.
//
// Each limit is a query of its own, and only those that ask something are sent. By the indexes of nonHumansThere and
// lastSession, and by tenant_visits_by_place.
func (r *TenantRules) NonHumansOut(ctx context.Context, tenantID string, atMs int64, limits NonHumanLimits) (int, error) {
	args := []any{identity.ProjectOf(ctx).ID, tenantID, atMs}
	var queries []string
	fails := func(value any, query string) {
		args = append(args, value)
		queries = append(queries, strings.ReplaceAll(query, "$limit", "$"+strconv.Itoa(len(args))))
	}
	const allKeysOlder = `NOT EXISTS (SELECT 1 FROM non_human_identity_keys k
			WHERE k.project_id = $1 AND k.identity_id = i.id AND $3 < ` + nonHumanKeyStops + ` AND k.first_added_at_ms >= $limit)`
	if len(limits.NotFrom) > 0 {
		fails(limits.NotFrom, `SELECT i.id FROM there i CROSS JOIN LATERAL `+lastSession+` last WHERE last.ip_address = ANY ($limit)`)
	}
	if limits.KeysFromMs > 0 {
		fails(limits.KeysFromMs, `SELECT i.id FROM there i WHERE NOT i.companys_own AND `+allKeysOlder)
	}
	if limits.OwnKeysFromMs > 0 {
		fails(limits.OwnKeysFromMs, `SELECT i.id FROM there i WHERE i.companys_own AND `+allKeysOlder)
	}
	if limits.OwnersFromMs > 0 {
		fails(limits.OwnersFromMs, `SELECT i.id FROM there i WHERE NOT i.companys_own AND NOT EXISTS (
			SELECT 1 FROM tenant_memberships p
			JOIN tenant_visits v ON v.project_id = p.project_id AND v.membership_id = p.id
			WHERE p.project_id = $1 AND p.tenant_id = $2 AND p.user_id = i.owner_user_id AND v.last_used_at_ms >= $limit)`)
	}
	if len(queries) == 0 {
		return 0, nil
	}
	n, err := one[int](ctx, r.db, `
		WITH there AS (`+nonHumansThere+`)
		SELECT count(*) FROM (`+strings.Join(queries, `
		UNION `)+`) AS shut_out`, args...)
	if err != nil {
		return 0, err
	}
	return *n, nil
}
