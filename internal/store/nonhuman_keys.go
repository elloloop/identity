package store

import (
	"context"
	"errors"
	"strconv"

	"github.com/elloloop/identity/internal/identity"
)

// NonHumanKeys reads and writes the public keys non-human identities sign in with, and the public keys a project
// never takes again.
//
// A key works from when it was added until it is revoked or runs out. Each method that asks whether one works is given
// the time to ask it for, so one transaction sees one answer.
//
// Tables: non_human_identity_keys, non_human_identity_retired_keys
type NonHumanKeys struct{ db *DB }

// NewNonHumanKeys returns the store.
func NewNonHumanKeys(db *DB) *NonHumanKeys { return &NonHumanKeys{db: db} }

// NonHumanKeysOf is which keys to revoke: every one of the identities in IdentityIDs, or those of TenantID's own
// identities that AdderID first added. Exactly one of the two is given.
type NonHumanKeysOf struct {
	IdentityIDs []string
	TenantID    string
	AdderID     string
}

// errNoNonHumanKeysNamed is what a caller hears who names neither identities nor a company and whoever added them, or
// both: nothing says then which keys were meant.
var errNoNonHumanKeysNamed = errors.New("store: which keys is not said: name identities, or a company and who added them")

// nonHumanKeyStops is when a key stopped, or will, as the index non_human_identity_keys_stops_idx has it.
const nonHumanKeyStops = `(CASE WHEN revoked_at_ms <> 0 THEN revoked_at_ms ELSE expires_at_ms END)`

// condition finds the keys k that which names, for a WHERE. Its values are numbered from first on.
//
// The adder is asked by the index non_human_identity_keys_by_adder. An identity copies the adder to a key it rotates
// to, so that one is found too, and a person's own identities never are, as they are no company's.
func (which NonHumanKeysOf) condition(first int) (string, []any, error) {
	byIdentity, byAdder := len(which.IdentityIDs) > 0, which.TenantID != "" && which.AdderID != ""
	switch {
	case byIdentity && which.TenantID == "" && which.AdderID == "":
		return `k.identity_id = ANY($` + strconv.Itoa(first) + `)`, []any{which.IdentityIDs}, nil
	case byAdder && !byIdentity:
		return `k.first_added_by = $` + strconv.Itoa(first) + ` AND EXISTS (
				SELECT 1 FROM non_human_identity_states s
				WHERE s.project_id = k.project_id AND s.identity_id = k.identity_id
					AND s.owner_tenant_id = $` + strconv.Itoa(first+1) + `)`, []any{which.AdderID, which.TenantID}, nil
	}
	return "", nil, errNoNonHumanKeysNamed
}

// Get returns a key as it is stored, or nil when the project has none with that id. One that ran out does not say so:
// whoever reads it compares its end with the time.
func (k *NonHumanKeys) Get(ctx context.Context, projectID, keyID string) (*identity.NonHumanKey, error) {
	return k.byID(ctx, projectID, keyID, "")
}

// Lock returns a key with its row locked until the transaction ends, or nil. shared lets others hold it so too. A
// revocation waits for them, or is seen by them. Outside a transaction it is an error, as nothing would be held.
//
// The caller holds the identity's row already: rows of accounts are locked before rows of keys. Whoever goes on to
// write the key, by Used too, does not hold it shared: two that did would wait for each other.
func (k *NonHumanKeys) Lock(ctx context.Context, projectID, keyID string, shared bool) (*identity.NonHumanKey, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	if shared {
		return k.byID(ctx, projectID, keyID, " FOR SHARE")
	}
	return k.byID(ctx, projectID, keyID, " FOR NO KEY UPDATE")
}

func (k *NonHumanKeys) byID(ctx context.Context, projectID, keyID, lock string) (*identity.NonHumanKey, error) {
	return one[identity.NonHumanKey](ctx, k.db, `
		SELECT `+columns[identity.NonHumanKey]()+` FROM non_human_identity_keys
		WHERE project_id = $1 AND id = $2`+lock, projectID, keyID)
}

// Of returns every key of an identity, newest first, those that no longer work too.
func (k *NonHumanKeys) Of(ctx context.Context, projectID, identityID string) ([]identity.NonHumanKey, error) {
	return all[identity.NonHumanKey](ctx, k.db, `
		SELECT `+columns[identity.NonHumanKey]()+` FROM non_human_identity_keys
		WHERE project_id = $1 AND identity_id = $2 ORDER BY created_at_ms DESC, id`, projectID, identityID)
}

// CountWorking says how many keys of an identity work at atMs. The caller holds the identity's row, so two keys added
// at once are counted one after the other.
func (k *NonHumanKeys) CountWorking(ctx context.Context, projectID, identityID string, atMs int64) (int, error) {
	working, err := one[int](ctx, k.db, `
		SELECT count(*) FROM non_human_identity_keys
		WHERE project_id = $1 AND identity_id = $2 AND $3 < `+nonHumanKeyStops, projectID, identityID, atMs)
	if err != nil {
		return 0, err
	}
	return *working, nil
}

// ByPublicKey returns the key that has a public key in the project, or nil, and whether the project has retired it. A
// retired one is never taken again, by any identity: whoever had it may still have the private half. It stays retired
// when its key is gone from the list.
func (k *NonHumanKeys) ByPublicKey(ctx context.Context, projectID string, publicKey []byte) (key *identity.NonHumanKey, retired bool, err error) {
	const isRetired = `EXISTS (SELECT 1 FROM non_human_identity_retired_keys WHERE project_id = $1 AND public_key = $2) AS retired`
	type holding struct {
		identity.NonHumanKey
		Retired bool `db:"retired"`
	}
	held, err := one[holding](ctx, k.db, `
		SELECT `+columns[identity.NonHumanKey]()+`, `+isRetired+` FROM non_human_identity_keys
		WHERE project_id = $1 AND public_key = $2`, projectID, publicKey)
	if err != nil {
		return nil, false, err
	}
	if held != nil {
		return &held.NonHumanKey, held.Retired, nil
	}
	// Whoever deletes a key retires its public key in the same statement, so one that went a moment ago is found here.
	kept, err := one[bool](ctx, k.db, `SELECT `+isRetired, projectID, publicKey)
	if err != nil {
		return nil, false, err
	}
	return nil, *kept, nil
}

// Insert adds a key, and says false where the project already has its public key. The unique constraint on the project
// and the public key decides, so of two at the same moment one is added. Who first added it, and when, are written as
// given: a key without them would belong to nobody.
func (k *NonHumanKeys) Insert(ctx context.Context, key identity.NonHumanKey) (bool, error) {
	added, err := insertNew(ctx, k.db, "non_human_identity_keys", "(project_id, public_key)", key)
	return added == 1, err
}

// retireStopped retires the public keys of the keys a statement has just stopped, which its WITH calls stopped. A
// public key that is retired already keeps its first reason.
const retireStopped = `
	INSERT INTO non_human_identity_retired_keys (project_id, public_key, retired_at_ms, revocation_reason)
	SELECT project_id, public_key, revoked_at_ms, revocation_reason FROM stopped
	ON CONFLICT DO NOTHING`

// Revoke stops one key and retires its public key, and says whether it was this that stopped it. A key that had
// stopped before keeps its time and its reason.
func (k *NonHumanKeys) Revoke(ctx context.Context, projectID, identityID, keyID, reason string, atMs int64) (bool, error) {
	stopped, err := one[int](ctx, k.db, `
		WITH stopped AS (
			UPDATE non_human_identity_keys SET revoked_at_ms = $4, revocation_reason = $5
			WHERE project_id = $1 AND identity_id = $2 AND id = $3 AND revoked_at_ms = 0 AND $4 < expires_at_ms
			RETURNING project_id, public_key, revoked_at_ms, revocation_reason
		), retired AS (`+retireStopped+`)
		SELECT count(*) FROM stopped`, projectID, identityID, keyID, atMs, reason)
	if err != nil {
		return false, err
	}
	return *stopped == 1, nil
}

// RevokeAll stops every working key that which names and retires their public keys, for one reason. It returns the
// keys it stopped, in the order of identity and key. Their rows are locked until the transaction ends, so a rotation
// that waited for one finds it stopped.
func (k *NonHumanKeys) RevokeAll(ctx context.Context, projectID string, which NonHumanKeysOf, reason string, atMs int64) ([]identity.NonHumanKey, error) {
	named, values, err := which.condition(4)
	if err != nil {
		return nil, err
	}
	return all[identity.NonHumanKey](ctx, k.db, `
		WITH stopped AS (
			UPDATE non_human_identity_keys k SET revoked_at_ms = $2, revocation_reason = $3
			WHERE k.project_id = $1 AND k.revoked_at_ms = 0 AND $2 < k.expires_at_ms AND `+named+`
			RETURNING `+columns[identity.NonHumanKey]("k")+`
		), retired AS (`+retireStopped+`)
		SELECT `+columns[identity.NonHumanKey]()+` FROM stopped ORDER BY identity_id, id`,
		append([]any{projectID, atMs, reason}, values...)...)
}

// AddedBy returns the keys on a company's own identities that a person first added and that work at atMs, in the order
// of identity and key.
func (k *NonHumanKeys) AddedBy(ctx context.Context, projectID, tenantID, adderID string, atMs int64) ([]identity.NonHumanKey, error) {
	named, values, err := NonHumanKeysOf{TenantID: tenantID, AdderID: adderID}.condition(3)
	if err != nil {
		return nil, err
	}
	return all[identity.NonHumanKey](ctx, k.db, `
		SELECT `+columns[identity.NonHumanKey]("k")+` FROM non_human_identity_keys k
		WHERE k.project_id = $1 AND k.revoked_at_ms = 0 AND $2 < k.expires_at_ms AND `+named+`
		ORDER BY k.identity_id, k.id`, append([]any{projectID, atMs}, values...)...)
}

// Shorten brings forward when a key stops, never puts it off, and returns when it stops now. The caller holds the key
// and saw it work, so one that is not there or was revoked is an error.
func (k *NonHumanKeys) Shorten(ctx context.Context, projectID, identityID, keyID string, toMs int64) (int64, error) {
	stops, err := one[int64](ctx, k.db, `
		UPDATE non_human_identity_keys SET expires_at_ms = LEAST(expires_at_ms, $4)
		WHERE project_id = $1 AND identity_id = $2 AND id = $3 AND revoked_at_ms = 0
		RETURNING expires_at_ms`, projectID, identityID, keyID, toMs)
	if err != nil {
		return 0, err
	}
	if stops == nil {
		return 0, errors.New("store: the key to shorten is not there, or was revoked")
	}
	return *stops, nil
}

// Used says that a key signed something that was accepted at atMs. The caller does not hold it shared with others.
func (k *NonHumanKeys) Used(ctx context.Context, projectID, keyID string, atMs int64) error {
	_, err := k.db.Exec(ctx, `
		UPDATE non_human_identity_keys SET last_used_at_ms = GREATEST(last_used_at_ms, $3)
		WHERE project_id = $1 AND id = $2`, projectID, keyID, atMs)
	return err
}

// MoveAdder makes keys one person first added count as another's, because the two accounts became one. Who wrote each
// row stays: it says who did it then.
func (k *NonHumanKeys) MoveAdder(ctx context.Context, projectID, fromUserID, toUserID string) error {
	_, err := k.db.Exec(ctx, `
		UPDATE non_human_identity_keys SET first_added_by = $3
		WHERE project_id = $1 AND first_added_by = $2 AND first_added_by <> ''`, projectID, fromUserID, toUserID)
	return err
}

// DeleteStopped deletes keys that stopped before beforeMs, the longest stopped first and at most limit, and says how
// many. Their public keys stay retired. One that ran out was retired by nothing before, so it is now: a public key is
// never taken twice, also when its key is gone.
func (k *NonHumanKeys) DeleteStopped(ctx context.Context, projectID string, beforeMs int64, limit int) (int, error) {
	tag, err := k.db.Exec(ctx, `
		WITH doomed AS MATERIALIZED (
			SELECT project_id, id, public_key, `+nonHumanKeyStops+` AS stopped_at_ms,
				CASE WHEN revoked_at_ms <> 0 THEN revocation_reason ELSE 'expired' END AS reason
			FROM non_human_identity_keys
			WHERE project_id = $1 AND `+nonHumanKeyStops+` < $2
			ORDER BY `+nonHumanKeyStops+`, id LIMIT $3
			FOR UPDATE SKIP LOCKED
		), retired AS (
			INSERT INTO non_human_identity_retired_keys (project_id, public_key, retired_at_ms, revocation_reason)
			SELECT project_id, public_key, stopped_at_ms, reason FROM doomed
			ON CONFLICT DO NOTHING
		)
		DELETE FROM non_human_identity_keys k USING doomed
		WHERE k.project_id = $1 AND k.id = doomed.id`, projectID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}
