package store

import (
	"context"
	"encoding/json"
	"errors"
)

// NonHumanAccounts reads and writes the accounts of non-human identities, each with what is kept beside it in
// non_human_identity_states. It reads people only as those who own identities, and writes nothing of theirs.
type NonHumanAccounts struct{ db *DB }

// NewNonHumanAccounts returns the store.
func NewNonHumanAccounts(db *DB) *NonHumanAccounts { return &NonHumanAccounts{db: db} }

// NonHumanAccount is one account as this part of the service needs it: a non-human identity, or a person who owns
// one. Kind says which. The fields from OwnerUserID on are empty for a person, and AtHome is about people only: false
// for an account a company made whose place in that company is not active, true for every other.
//
// An identity has one owner: a person in OwnerUserID, or a company in OwnerTenantID.
//
// Tables: users, non_human_identity_states
type NonHumanAccount struct {
	ID            string `db:"id"`
	Kind          string `db:"identity_kind"`
	Name          string `db:"name"`
	AvatarURL     string `db:"avatar_url"`
	Role          string `db:"role"`
	Status        string `db:"status"`
	IsAnonymous   bool   `db:"is_anonymous"`
	MergedInto    string `db:"merged_into_user_id"`
	AtHome        bool   `db:"at_home"`
	CreatedAtMs   int64  `db:"created_at_ms"`
	UpdatedAtMs   int64  `db:"updated_at_ms"`
	DeactivatedMs int64  `db:"deactivated_at_ms"`

	OwnerUserID        string          `db:"owner_user_id"`
	OwnerTenantID      string          `db:"owner_tenant_id"`
	PendingOwnerUserID string          `db:"pending_owner_user_id"`
	AllowedNetworks    json.RawMessage `db:"allowed_networks"`
	UnownedSinceMs     int64           `db:"unowned_since_ms"`
	LastActiveAtMs     int64           `db:"last_active_at_ms"`
	LastRotatedAtMs    int64           `db:"last_rotated_at_ms"`
	SuspendedAuthority int16           `db:"suspended_authority"`
}

// NonHumanPage is which identities of a project to read: those whose name contains Search, after the one with the id
// After, at most Limit.
type NonHumanPage struct {
	Search string
	After  string
	Limit  int
}

// NonHumanSuspension is which active identities to suspend. Exactly one of ID, OwnerUserID and Everyone is set.
type NonHumanSuspension struct {
	ID          string
	OwnerUserID string
	Everyone    bool
	Authority   int16
	AtMs        int64
}

// NonHumanIdle is which identities the clock suspends: those with no owner since before OrphanedBeforeMs, and those
// that did nothing since DormantBeforeMs. 0 turns either off.
type NonHumanIdle struct {
	OrphanedBeforeMs int64
	DormantBeforeMs  int64
	Authority        int16
	Limit            int
	AtMs             int64
}

// NonHumanSuspended is one identity a suspension changed. Orphaned says it had no owner any more. Raised says it was
// suspended before, so that nothing about it changed but who holds it.
type NonHumanSuspended struct {
	ID            string `db:"id"`
	OwnerUserID   string `db:"owner_user_id"`
	OwnerTenantID string `db:"owner_tenant_id"`
	Orphaned      bool   `db:"orphaned"`
	Raised        bool   `db:"raised"`
}

// errSuspendsWhom is a suspension that does not say whom it is for, or says it twice.
var errSuspendsWhom = errors.New("store: a suspension names one of an identity, an owner and everyone")

// nonHumanState joins what is kept beside an account, as t, to the account, as u. An identity with no row there reads
// as one with nothing kept.
const nonHumanState = ` LEFT JOIN non_human_identity_states AS t ON t.project_id = u.project_id AND t.identity_id = u.id `

// nonHumanAccounts reads NonHumanAccounts of the project $1. What follows it goes on with the condition.
const nonHumanAccounts = `
	SELECT u.id, u.identity_kind, u.name, u.avatar_url, u.role, u.status, u.is_anonymous, u.merged_into_user_id,
		u.managed_by_tenant_id = '' OR EXISTS (
			SELECT 1 FROM tenant_memberships AS place
			WHERE place.project_id = u.project_id AND place.tenant_id = u.managed_by_tenant_id AND place.user_id = u.id
				AND place.status = 'active') AS at_home,
		u.created_at_ms, u.updated_at_ms, u.deactivated_at_ms, u.owner_user_id,
		COALESCE(t.owner_tenant_id, '') AS owner_tenant_id, u.pending_owner_user_id,
		COALESCE(t.allowed_networks, '[]') AS allowed_networks, COALESCE(t.unowned_since_ms, 0) AS unowned_since_ms,
		COALESCE(t.last_active_at_ms, 0) AS last_active_at_ms, COALESCE(t.last_rotated_at_ms, 0) AS last_rotated_at_ms,
		COALESCE(t.suspended_authority, 0) AS suspended_authority
	FROM users AS u` + nonHumanState + `
	WHERE u.project_id = $1 AND `

// Get returns one account, a person's or an identity's, or nil when the project has none with that id.
func (a *NonHumanAccounts) Get(ctx context.Context, projectID, id string) (*NonHumanAccount, error) {
	return one[NonHumanAccount](ctx, a.db, nonHumanAccounts+`u.id = $2`, projectID, id)
}

// Lock returns the accounts with these ids, keyed by id, with their rows locked until the transaction ends. An id that
// names nothing is left out. Every change to an identity, its keys, its owner or its networks locks its row first, and
// so do the changes to its owner's account, so two of them never cross.
//
// The lock is not the strongest there is: a session or a key that only refers to the account need not wait for it.
func (a *NonHumanAccounts) Lock(ctx context.Context, projectID string, ids []string) (map[string]NonHumanAccount, error) {
	return a.lock(ctx, projectID, ids, "")
}

// LockPeople is Lock for people alone: an id that names an identity is left out. People are locked before identities,
// as whoever merges or deletes a person's account does it. An id a caller gave for a person's may name an identity,
// which would be locked too early then.
func (a *NonHumanAccounts) LockPeople(ctx context.Context, projectID string, ids []string) (map[string]NonHumanAccount, error) {
	return a.lock(ctx, projectID, ids, " AND identity_kind <> 'non_human'")
}

func (a *NonHumanAccounts) lock(ctx context.Context, projectID string, ids []string, only string) (map[string]NonHumanAccount, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	held, err := all[string](ctx, a.db, `
		SELECT id FROM users WHERE project_id = $1 AND id <> '' AND id = ANY($2)`+only+` ORDER BY id FOR NO KEY UPDATE`, projectID, ids)
	if err != nil {
		return nil, err
	}
	// A statement of its own: the one that waited for the lock saw what is beside the account as it was before the wait.
	found, err := all[NonHumanAccount](ctx, a.db, nonHumanAccounts+`u.id = ANY($2)`, projectID, held)
	if err != nil {
		return nil, err
	}
	accounts := make(map[string]NonHumanAccount, len(found))
	for _, account := range found {
		accounts[account.ID] = account
	}
	return accounts, nil
}

// LockShared returns one identity with its row locked against change until the transaction ends, or nil. Signing in and
// renewing take it: many may at once, and none while the identity is suspended, given away or deleted.
func (a *NonHumanAccounts) LockShared(ctx context.Context, projectID, id string) (*NonHumanAccount, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	held, err := one[string](ctx, a.db, `
		SELECT id FROM users WHERE project_id = $1 AND id = $2 AND identity_kind = 'non_human' FOR SHARE`, projectID, id)
	if err != nil || held == nil {
		return nil, err
	}
	return a.Get(ctx, projectID, id)
}

// ByOwner returns the identities a person owns, oldest first.
func (a *NonHumanAccounts) ByOwner(ctx context.Context, projectID, ownerUserID string) ([]NonHumanAccount, error) {
	return all[NonHumanAccount](ctx, a.db, nonHumanAccounts+`u.identity_kind = 'non_human' AND u.owner_user_id <> '' AND u.owner_user_id = $2
		ORDER BY u.created_at_ms, u.id`, projectID, ownerUserID)
}

// ByTenant returns the identities that are a company's own, oldest first.
func (a *NonHumanAccounts) ByTenant(ctx context.Context, projectID, tenantID string) ([]NonHumanAccount, error) {
	return all[NonHumanAccount](ctx, a.db, nonHumanAccounts+`t.project_id = $1 AND t.owner_tenant_id <> '' AND t.owner_tenant_id = $2
		ORDER BY u.created_at_ms, u.id`, projectID, tenantID)
}

// Offered returns the identities offered to a person and not answered yet, oldest first.
func (a *NonHumanAccounts) Offered(ctx context.Context, projectID, userID string) ([]NonHumanAccount, error) {
	return all[NonHumanAccount](ctx, a.db, nonHumanAccounts+`u.pending_owner_user_id <> '' AND u.pending_owner_user_id = $2
		ORDER BY u.created_at_ms, u.id`, projectID, userID)
}

// Page returns some of a project's identities in the order of their ids, and how many match in all.
func (a *NonHumanAccounts) Page(ctx context.Context, projectID string, page NonHumanPage) (found []NonHumanAccount, total int, err error) {
	// Not LIKE, to which a percent sign in a name would be more than a character.
	const matches = `u.identity_kind = 'non_human' AND ($2::text = '' OR strpos(lower(u.name), lower($2::text)) > 0)`
	found, err = all[NonHumanAccount](ctx, a.db, nonHumanAccounts+matches+` AND u.id > $3 ORDER BY u.id LIMIT $4`,
		projectID, page.Search, page.After, page.Limit)
	if err != nil {
		return nil, 0, err
	}
	err = a.db.QueryRow(ctx, `SELECT count(*) FROM users AS u WHERE u.project_id = $1 AND `+matches, projectID, page.Search).Scan(&total)
	if err != nil {
		return nil, 0, err
	}
	return found, total, nil
}

// CountByOwner says how many identities a person owns, whatever their status. The caller holds the owner's row, so two
// that are made at once are counted one after the other.
func (a *NonHumanAccounts) CountByOwner(ctx context.Context, projectID, ownerUserID string) (int, error) {
	var owned int
	err := a.db.QueryRow(ctx, `
		SELECT count(*) FROM users
		WHERE project_id = $1 AND identity_kind = 'non_human' AND owner_user_id <> '' AND owner_user_id = $2`,
		projectID, ownerUserID).Scan(&owned)
	return owned, err
}

// CountByTenant says how many identities a company owns, whatever their status. The caller holds the company's rule.
func (a *NonHumanAccounts) CountByTenant(ctx context.Context, projectID, tenantID string) (int, error) {
	var owned int
	err := a.db.QueryRow(ctx, `
		SELECT count(*) FROM non_human_identity_states
		WHERE project_id = $1 AND owner_tenant_id <> '' AND owner_tenant_id = $2`, projectID, tenantID).Scan(&owned)
	return owned, err
}

// Insert adds an identity: its account and the row beside it, which begins with no networks and nothing done. The table
// refuses one that has no owner, or both a person and a company, when the transaction ends.
func (a *NonHumanAccounts) Insert(ctx context.Context, projectID string, who NonHumanAccount) error {
	_, err := a.db.Exec(ctx, `
		WITH made AS (
			INSERT INTO users (id, project_id, name, avatar_url, role, status, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
			VALUES ($2, $1, $3, $4, $5, $6, 'non_human', $7, $8, $9)
			RETURNING project_id, id
		)
		INSERT INTO non_human_identity_states (project_id, identity_id, owner_tenant_id)
		SELECT project_id, id, $10::text FROM made`,
		projectID, who.ID, who.Name, who.AvatarURL, who.Role, who.Status, who.OwnerUserID, who.CreatedAtMs, who.UpdatedAtMs, who.OwnerTenantID)
	return err
}

// SetProfile changes an identity's name and avatar.
func (a *NonHumanAccounts) SetProfile(ctx context.Context, projectID, id, name, avatarURL string, atMs int64) error {
	return a.set(ctx, `
		UPDATE users SET name = $3, avatar_url = $4, updated_at_ms = $5
		WHERE project_id = $1 AND id = $2 AND identity_kind = 'non_human'`, projectID, id, name, avatarURL, atMs)
}

// SetRole changes an identity's role in the project. Taking an admin's ends its creation receipt, which a trigger does.
func (a *NonHumanAccounts) SetRole(ctx context.Context, projectID, id, role string, atMs int64) error {
	return a.set(ctx, `
		UPDATE users SET role = $3, updated_at_ms = $4
		WHERE project_id = $1 AND id = $2 AND identity_kind = 'non_human'`, projectID, id, role, atMs)
}

// SetNetworks changes the networks an identity may sign in from. None means any. What a sign-in keeps in the same row at
// the same moment stays.
func (a *NonHumanAccounts) SetNetworks(ctx context.Context, projectID, id string, networks []string) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO non_human_identity_states (project_id, identity_id, allowed_networks)
		VALUES ($1, $2, COALESCE(to_jsonb($3::text[]), '[]'))
		ON CONFLICT (project_id, identity_id) DO UPDATE SET allowed_networks = excluded.allowed_networks`,
		projectID, id, networks)
	return err
}

// SetOffer keeps to whom an identity is offered, or that it is offered to nobody. A company's own is never offered.
func (a *NonHumanAccounts) SetOffer(ctx context.Context, projectID, id, userID string, atMs int64) error {
	return a.set(ctx, `
		UPDATE users SET pending_owner_user_id = $3, updated_at_ms = $4
		WHERE project_id = $1 AND id = $2 AND identity_kind = 'non_human' AND owner_user_id <> ''`, projectID, id, userID, atMs)
}

// SetOwner gives an identity to another person and drops what was offered. The caller revokes its keys and ends its
// sessions in the same transaction: whoever held them before must not keep running it. Triggers clear since when it had
// no owner, and end its creation receipt.
func (a *NonHumanAccounts) SetOwner(ctx context.Context, projectID, id, ownerUserID string, atMs int64) error {
	return a.set(ctx, `
		UPDATE users SET owner_user_id = $3, pending_owner_user_id = '', updated_at_ms = $4
		WHERE project_id = $1 AND id = $2 AND identity_kind = 'non_human' AND owner_user_id <> ''`, projectID, id, ownerUserID, atMs)
}

// set runs a change of one account by a caller that holds its row, so no row changed is a fault.
func (a *NonHumanAccounts) set(ctx context.Context, sql string, args ...any) error {
	tag, err := a.db.Exec(ctx, sql, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errUserGone
	}
	return nil
}

// MoveOwner gives every identity of one person to another, and what was offered to the one to the other, because the
// two accounts became one. It returns the ids of the identities that changed owner.
func (a *NonHumanAccounts) MoveOwner(ctx context.Context, projectID, fromUserID, toUserID string, atMs int64) ([]string, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	_, err := a.db.Exec(ctx, `
		SELECT 1 FROM users
		WHERE project_id = $1 AND identity_kind = 'non_human'
			AND (owner_user_id <> '' AND owner_user_id = $2 OR pending_owner_user_id <> '' AND pending_owner_user_id = $2)
		ORDER BY id FOR NO KEY UPDATE`, projectID, fromUserID)
	if err != nil {
		return nil, err
	}
	moved, err := all[string](ctx, a.db, `
		WITH moved AS (
			UPDATE users SET owner_user_id = $3, updated_at_ms = $4,
				pending_owner_user_id = CASE WHEN pending_owner_user_id = $3 THEN '' ELSE pending_owner_user_id END
			WHERE project_id = $1 AND identity_kind = 'non_human' AND owner_user_id <> '' AND owner_user_id = $2
			RETURNING id
		)
		SELECT id FROM moved ORDER BY id`, projectID, fromUserID, toUserID, atMs)
	if err != nil {
		return nil, err
	}
	// After the owners, so that what one of the two offered to the other is dropped and never waits on its own owner.
	_, err = a.db.Exec(ctx, `
		UPDATE users SET pending_owner_user_id = CASE WHEN owner_user_id = $3 THEN '' ELSE $3 END, updated_at_ms = $4
		WHERE project_id = $1 AND identity_kind = 'non_human' AND pending_owner_user_id <> '' AND pending_owner_user_id = $2`,
		projectID, fromUserID, toUserID, atMs)
	if err != nil {
		return nil, err
	}
	return moved, nil
}

// Unowned keeps since when the identities of a person have no owner. The caller deleted that person's account before, in
// the same transaction, and an identity whose owner is still there is left as it is.
//
// A trigger dates the same rows with the deletion, by the clock of the database, for an account that somebody deletes
// without the service. What is written here comes after it and stays.
func (a *NonHumanAccounts) Unowned(ctx context.Context, projectID, ownerUserID string, atMs int64) error {
	if !Inside(ctx) {
		return errNoTransaction
	}
	_, err := a.db.Exec(ctx, `
		INSERT INTO non_human_identity_states (project_id, identity_id, unowned_since_ms)
		SELECT u.project_id, u.id, $3::bigint FROM users AS u
		WHERE u.project_id = $1 AND u.identity_kind = 'non_human' AND u.owner_user_id <> '' AND u.owner_user_id = $2
			AND NOT EXISTS (SELECT 1 FROM users AS owner WHERE owner.project_id = $1 AND owner.id = $2)
		ON CONFLICT (project_id, identity_id) DO UPDATE SET unowned_since_ms = excluded.unowned_since_ms`,
		projectID, ownerUserID, atMs)
	return err
}

// Suspend suspends the identities a suspension names, and returns those it changed, in the order of their ids. One that
// is suspended already is changed only where this authority is higher than the one it was suspended with: then only
// somebody as high brings it back.
func (a *NonHumanAccounts) Suspend(ctx context.Context, projectID string, which NonHumanSuspension) ([]NonHumanSuspended, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	named, args, err := which.named()
	if err != nil {
		return nil, err
	}
	held, err := all[string](ctx, a.db, `
		SELECT u.id FROM users AS u
		WHERE u.project_id = $1 AND u.identity_kind = 'non_human' AND u.status IN ('', 'active', 'deactivated')`+named+`
		ORDER BY u.id FOR NO KEY UPDATE`, append([]any{projectID}, args...)...)
	if err != nil {
		return nil, err
	}
	const may = `(u.status IN ('', 'active') OR u.status = 'deactivated' AND COALESCE(t.suspended_authority, 0) < $3::smallint)`
	return all[NonHumanSuspended](ctx, a.db, nonHumanSuspends(may, `false`), projectID, held, which.Authority, which.AtMs)
}

// named is what a suspension adds to a condition on users AS u, with its argument, which is $2.
func (which NonHumanSuspension) named() (condition string, args []any, err error) {
	switch {
	case which.ID != "" && which.OwnerUserID == "" && !which.Everyone:
		return ` AND u.id = $2`, []any{which.ID}, nil
	case which.ID == "" && which.OwnerUserID != "" && !which.Everyone:
		return ` AND u.owner_user_id <> '' AND u.owner_user_id = $2`, []any{which.OwnerUserID}, nil
	case which.ID == "" && which.OwnerUserID == "" && which.Everyone:
		return "", nil, nil
	default:
		return "", nil, errSuspendsWhom
	}
}

// SuspendIdle suspends identities the clock ran out for, and returns them. It skips any that somebody is changing now:
// the next run takes them.
func (a *NonHumanAccounts) SuspendIdle(ctx context.Context, projectID string, which NonHumanIdle) ([]NonHumanSuspended, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	held, err := all[string](ctx, a.db, `
		SELECT u.id FROM users AS u`+nonHumanState+`
		WHERE u.project_id = $1 AND u.identity_kind = 'non_human' AND u.status IN ('', 'active')
			AND (`+nonHumanOrphaned(`$2::bigint`)+` OR `+nonHumanDormant(`$3::bigint`)+`)
		ORDER BY u.id LIMIT $4 FOR NO KEY UPDATE OF u SKIP LOCKED`,
		projectID, which.OrphanedBeforeMs, which.DormantBeforeMs, which.Limit)
	if err != nil {
		return nil, err
	}
	orphaned := nonHumanOrphaned(`$5::bigint`)
	may := `u.status IN ('', 'active') AND (` + orphaned + ` OR ` + nonHumanDormant(`$6::bigint`) + `)`
	return all[NonHumanSuspended](ctx, a.db, nonHumanSuspends(may, orphaned),
		projectID, held, which.Authority, which.AtMs, which.OrphanedBeforeMs, which.DormantBeforeMs)
}

// nonHumanOrphaned says that nobody owns an identity any more: the person has been gone since before, or the company is.
// 0 is never.
func nonHumanOrphaned(before string) string {
	return `(` + before + ` > 0 AND (COALESCE(t.unowned_since_ms, 0) BETWEEN 1 AND ` + before + `
		OR COALESCE(t.owner_tenant_id, '') <> '' AND NOT EXISTS (
			SELECT 1 FROM tenants WHERE tenants.project_id = u.project_id AND tenants.id = t.owner_tenant_id)))`
}

// nonHumanDormant says that an identity did nothing since before, nor was made since. 0 is never.
func nonHumanDormant(before string) string {
	return `(` + before + ` > 0 AND GREATEST(COALESCE(t.last_active_at_ms, 0), u.created_at_ms) <= ` + before + `)`
}

// nonHumanSuspends is the statement that suspends, among the identities $2 of the project $1, those that may still
// holds for, with the authority $3, at $4. The caller locked their accounts in a statement before it, which saw what is
// beside them as it was before the wait. So everything is asked again here.
func nonHumanSuspends(may, orphaned string) string {
	return `
		WITH chosen AS (
			SELECT u.id, u.owner_user_id, COALESCE(t.owner_tenant_id, '') AS owner_tenant_id, ` + orphaned + ` AS orphaned,
				u.status = 'deactivated' AS raised
			FROM users AS u` + nonHumanState + `
			WHERE u.project_id = $1 AND u.id = ANY($2) AND ` + may + `
		), changed AS (
			UPDATE users AS u SET status = 'deactivated', updated_at_ms = $4::bigint,
				deactivated_at_ms = CASE WHEN u.status = 'deactivated' THEN u.deactivated_at_ms ELSE $4::bigint END
			FROM chosen WHERE u.project_id = $1 AND u.id = chosen.id
		), kept AS (
			INSERT INTO non_human_identity_states (project_id, identity_id, suspended_authority)
			SELECT $1, id, $3::smallint FROM chosen
			ON CONFLICT (project_id, identity_id) DO UPDATE SET suspended_authority = excluded.suspended_authority
		)
		SELECT ` + columns[NonHumanSuspended]() + ` FROM chosen ORDER BY id`
}

// Wake makes a suspended identity active again, and says whether it was suspended. Its idle time counts from atMs.
//
// A trigger forgets who suspended it, and dates the same row by the clock of the database, for an account that somebody
// brings back without the service. The time written here comes after it and stays.
func (a *NonHumanAccounts) Wake(ctx context.Context, projectID, id string, atMs int64) (bool, error) {
	if !Inside(ctx) {
		return false, errNoTransaction
	}
	tag, err := a.db.Exec(ctx, `
		UPDATE users SET status = 'active', deactivated_at_ms = 0, updated_at_ms = $3
		WHERE project_id = $1 AND id = $2 AND identity_kind = 'non_human' AND status = 'deactivated'`, projectID, id, atMs)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	_, err = a.db.Exec(ctx, `
		UPDATE non_human_identity_states SET last_active_at_ms = $3 WHERE project_id = $1 AND identity_id = $2`, projectID, id, atMs)
	return err == nil, err
}

// Active says that an identity did something at atMs. rotated says it was a new key of its own. Two at once never move
// either time back.
func (a *NonHumanAccounts) Active(ctx context.Context, projectID, id string, atMs int64, rotated bool) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO non_human_identity_states AS t (project_id, identity_id, last_active_at_ms, last_rotated_at_ms)
		VALUES ($1, $2, $3::bigint, CASE WHEN $4 THEN $3::bigint ELSE 0 END)
		ON CONFLICT (project_id, identity_id) DO UPDATE SET
			last_active_at_ms = GREATEST(t.last_active_at_ms, excluded.last_active_at_ms),
			last_rotated_at_ms = GREATEST(t.last_rotated_at_ms, excluded.last_rotated_at_ms)`, projectID, id, atMs, rotated)
	return err
}

// Delete deletes an identity with everything that is only its own: its state, keys, sessions, assertions and places. Its
// public keys stay retired, as one is never taken twice, and its creation receipt ends, so a creation sent again never
// makes it anew.
func (a *NonHumanAccounts) Delete(ctx context.Context, projectID, id string) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		DELETE FROM users WHERE project_id = $1 AND id = $2 AND identity_kind = 'non_human'`, projectID, id)
	return tag.RowsAffected() == 1, err
}
