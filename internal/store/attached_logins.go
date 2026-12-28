package store

import (
	"context"
	"strconv"

	"github.com/elloloop/identity/internal/identity"
)

// AttachedLogins reads and writes attached_logins: phones and addresses of people's own that sign in to an account a
// company made.
type AttachedLogins struct{ db *DB }

// NewAttachedLogins returns the store.
func NewAttachedLogins(db *DB) *AttachedLogins { return &AttachedLogins{db: db} }

// AttachedAccount is what attaching needs of an account: which company made it, empty for one a person made, and
// whether it may be used.
type AttachedAccount struct {
	ID       string `db:"id"`
	TenantID string `db:"managed_by_tenant_id"`
	Status   string `db:"status"`
}

// AttachedOpening is an attached login with everything but the company's rule that decides whether it opens its
// account now.
type AttachedOpening struct {
	identity.AttachedLogin
	UserStatus      string `db:"user_status"`
	PlaceActive     bool   `db:"place_active"`
	TenantSuspended bool   `db:"tenant_suspended"`
	OnCompanyDomain bool   `db:"on_company_domain"`
}

// LockAccount returns an account with its row locked until the transaction ends, or nil when there is none. A reset,
// a suspension and a deletion of the account lock it too, so none of them crosses with a change to what is attached.
func (a *AttachedLogins) LockAccount(ctx context.Context, projectID, userID string) (*AttachedAccount, error) {
	return one[AttachedAccount](ctx, a.db, `
		SELECT `+columns[AttachedAccount]()+` FROM users WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, userID)
}

// ByValue returns what a company has under a phone or an address, on whichever of its accounts, with the row locked
// until the transaction ends. Nil when it has none. One that went unused for long is returned too.
//
// The unique index attached_logins_one_account serves it, and makes it one row at most.
func (a *AttachedLogins) ByValue(ctx context.Context, projectID, tenantID, kind, value string) (*identity.AttachedLogin, error) {
	return one[identity.AttachedLogin](ctx, a.db, `
		SELECT `+columns[identity.AttachedLogin]()+` FROM attached_logins
		WHERE project_id = $1 AND tenant_id = $2 AND kind = $3 AND value = $4
		FOR UPDATE`, projectID, tenantID, kind, value)
}

// Insert adds one, and says false where the company already has that phone or address on an account. The unique index
// attached_logins_one_account decides, so of two at the same moment one is added.
func (a *AttachedLogins) Insert(ctx context.Context, login identity.AttachedLogin) (bool, error) {
	added, err := insertNew(ctx, a.db, "attached_logins", "(project_id, tenant_id, kind, value)", login)
	return added > 0, err
}

// Openings returns the logins of one phone or address that were used after liveAfterMs, with what decides whether
// each opens its account now, in the order they were attached. The verified domains are read each time and never
// copied, so an address stops at once when a company verifies its domain.
//
// The indexes attached_logins_by_value and domains_one_verified serve it.
func (a *AttachedLogins) Openings(ctx context.Context, projectID, kind, value string, liveAfterMs, nowMs int64) ([]AttachedOpening, error) {
	return all[AttachedOpening](ctx, a.db, `
		SELECT `+columns[identity.AttachedLogin]("a")+`,
			u.status AS user_status,
			COALESCE(m.status = 'active' AND (m.ends_at_ms = 0 OR m.ends_at_ms > $5), false) AS place_active,
			COALESCE(t.status = 'suspended', true) AS tenant_suspended,
			a.kind = 'email' AND EXISTS (
				SELECT 1 FROM domains AS d
				WHERE d.project_id = a.project_id AND d.status = 'verified'
					AND lower(d.domain) = substring(a.value from '@([^@]*)$')) AS on_company_domain
		FROM attached_logins AS a
		JOIN users AS u ON u.project_id = a.project_id AND u.id = a.user_id AND u.managed_by_tenant_id = a.tenant_id
		LEFT JOIN tenant_memberships AS m
			ON m.project_id = a.project_id AND m.tenant_id = a.tenant_id AND m.user_id = a.user_id
		LEFT JOIN tenants AS t ON t.project_id = a.project_id AND t.id = a.tenant_id
		WHERE a.project_id = $1 AND a.kind = $2 AND a.value = $3 AND a.last_used_at_ms > $4
		ORDER BY a.added_at_ms, a.id`, projectID, kind, value, liveAfterMs, nowMs)
}

// Stamp says that one of an account's logins was used at nowMs, and returns it with its row locked until the
// transaction ends. Nil when the account has no such login, or when it was not used after liveAfterMs. A delete at the
// same moment comes before this, which then finds nothing, or waits for it.
func (a *AttachedLogins) Stamp(ctx context.Context, projectID, id, userID string, liveAfterMs, nowMs int64) (*identity.AttachedLogin, error) {
	return one[identity.AttachedLogin](ctx, a.db, `
		UPDATE attached_logins SET last_used_at_ms = GREATEST(last_used_at_ms, $5)
		WHERE project_id = $1 AND id = $2 AND user_id = $3 AND last_used_at_ms > $4
		RETURNING `+columns[identity.AttachedLogin](), projectID, id, userID, liveAfterMs, nowMs)
}

// OfAccounts returns the logins of some accounts that were used after liveAfterMs, account by account, in the order
// they were attached. The index attached_logins_by_user serves it.
func (a *AttachedLogins) OfAccounts(ctx context.Context, projectID string, userIDs []string, liveAfterMs int64) ([]identity.AttachedLogin, error) {
	return all[identity.AttachedLogin](ctx, a.db, `
		SELECT `+columns[identity.AttachedLogin]()+` FROM attached_logins
		WHERE project_id = $1 AND user_id = ANY($2) AND last_used_at_ms > $3
		ORDER BY user_id, added_at_ms, id`, projectID, userIDs, liveAfterMs)
}

// DeleteOne deletes one login of one account a company made and returns it, or nil when there was none. The company
// and the account are part of the question, so an id of another one deletes nothing.
func (a *AttachedLogins) DeleteOne(ctx context.Context, projectID, tenantID, userID, id string) (*identity.AttachedLogin, error) {
	return one[identity.AttachedLogin](ctx, a.db, `
		DELETE FROM attached_logins WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3 AND id = $4
		RETURNING `+columns[identity.AttachedLogin](), projectID, tenantID, userID, id)
}

// Delete deletes every login that matches all the fields of which that are set, and returns them in the order of
// their ids. usedAtOrBeforeMs is read only where which.UnusedMs is set.
//
// The rows are locked in that order, so two deletes never wait for each other. A login used at the same moment is read
// again once its row is free, so one that is no longer quiet stays.
func (a *AttachedLogins) Delete(ctx context.Context, which identity.Dropped, usedAtOrBeforeMs int64) ([]identity.AttachedLogin, error) {
	where, args := attachedMatch(which, usedAtOrBeforeMs)
	return all[identity.AttachedLogin](ctx, a.db, `
		WITH held AS (
			SELECT id FROM attached_logins WHERE `+where+` ORDER BY id FOR UPDATE
		), gone AS (
			DELETE FROM attached_logins AS a USING held WHERE a.project_id = $1 AND a.id = held.id
			RETURNING `+columns[identity.AttachedLogin]("a")+`
		)
		SELECT `+columns[identity.AttachedLogin]()+` FROM gone ORDER BY id`, args...)
}

// Count says how many logins Delete would delete.
func (a *AttachedLogins) Count(ctx context.Context, which identity.Dropped, usedAtOrBeforeMs int64) (int, error) {
	where, args := attachedMatch(which, usedAtOrBeforeMs)
	found, err := one[int](ctx, a.db, `SELECT count(*) FROM attached_logins WHERE `+where, args...)
	if err != nil {
		return 0, err
	}
	return *found, nil
}

// attachedMatch is the condition for the logins that which names, and its arguments. The project is always part of it,
// as $1. Whether which names enough is for the caller to have checked.
func attachedMatch(which identity.Dropped, usedAtOrBeforeMs int64) (where string, args []any) {
	where, args = "project_id = $1", []any{which.ProjectID}
	and := func(condition string, value any) {
		args = append(args, value)
		where += " AND " + condition + " $" + strconv.Itoa(len(args))
	}
	if which.TenantID != "" {
		and("tenant_id =", which.TenantID)
	}
	if which.UserID != "" {
		and("user_id =", which.UserID)
	}
	if which.Kind != "" {
		and("kind =", which.Kind)
	}
	if which.Domain != "" {
		and("kind = 'email' AND substring(value from '@([^@]*)$') =", which.Domain)
	}
	if which.UnusedMs != 0 {
		and("last_used_at_ms <=", usedAtOrBeforeMs)
	}
	return where, args
}
