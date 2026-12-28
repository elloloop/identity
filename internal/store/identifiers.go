package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// Identifiers reads and writes identifiers: the addresses, numbers, usernames and accounts at a provider or a company
// that open an account. One name has one live row in a project, held by the unique index identifiers_one_holder.
type Identifiers struct{ db *DB }

// NewIdentifiers returns the store of db.
func NewIdentifiers(db *DB) *Identifiers { return &Identifiers{db: db} }

// ControlledIdentifier is an identifier with the company whose verified domain it is on now. TenantID is empty where no
// company controls it. VerifiedAtMs is when that company verified the very name the address is on, which for
// an alias is not when it verified the main domain.
type ControlledIdentifier struct {
	identity.Identifier
	TenantID     string `db:"controller_tenant_id"`
	TenantName   string `db:"controller_tenant_name"`
	VerifiedAtMs int64  `db:"controller_verified_at_ms"`
}

// IdentifierChange is what Change writes. A field that is nil stays as it is. OfferedByTenantID is the company that gave
// the account its identifier.
type IdentifierChange struct {
	Use               *string
	Findable          *bool
	OfferMovesPlace   *bool
	OfferedByTenantID *string
}

// Hold makes this transaction the only one that gives a name to an account until it ends. The unique index decides
// where the project has one key for digests. Where it has two, one name has two forms, and only this keeps two people
// from holding it under one each: every caller gives the form under the oldest key that lives, so one who knows a newer
// key and one who does not yet meet at the same lock.
func (i *Identifiers) Hold(ctx context.Context, n identity.Name) error {
	return hold(ctx, i.db, strings.Join([]string{"identifier", identity.ProjectOf(ctx).ID, n.Kind, n.Source, n.Value}, "|"))
}

// Holders returns the live identifiers that hold one of some names, with their rows locked where lock is set. Every
// live state is among them, offered and unproved too: what a state means is for the caller.
//
// The index identifiers_one_holder serves it with one probe for each name, so it takes the same time whether somebody
// holds one or not.
func (i *Identifiers) Holders(ctx context.Context, names []identity.Name, lock bool) ([]identity.Identifier, error) {
	kinds, sources, values := make([]string, len(names)), make([]string, len(names)), make([]string, len(names))
	for n, name := range names {
		kinds[n], sources[n], values[n] = name.Kind, name.Source, name.Value
	}
	sql := `
		SELECT ` + columns[identity.Identifier]() + `
		FROM identifiers
		WHERE project_id = $1 AND state <> 'taken_back' AND (kind, source, value) IN (
			SELECT asked.kind, asked.source, asked.value
			FROM unnest($2::text[], $3::text[], $4::text[]) AS asked (kind, source, value))
		ORDER BY id`
	if lock {
		sql += " FOR UPDATE"
	}
	return all[identity.Identifier](ctx, i.db, sql, identity.ProjectOf(ctx).ID, kinds, sources, values)
}

// Naming returns the live identifiers that hold an address or last named it, such as a sign-in at a provider whose
// account has that address. forms are the values the address may be kept under. A username of the form name@domain is an
// address a company gave, so it is among them.
//
// It locks nothing: the rows say which accounts to lock, and accounts are locked before their identifiers. The indexes
// identifiers_one_holder and identifiers_by_address serve it.
func (i *Identifiers) Naming(ctx context.Context, forms []string) ([]identity.Identifier, error) {
	return all[identity.Identifier](ctx, i.db, `
		SELECT `+columns[identity.Identifier]()+`
		FROM identifiers
		WHERE project_id = $1 AND state <> 'taken_back' AND (
			kind IN ('email', 'username') AND source = '' AND value = ANY($2)
			OR kind IN ('provider', 'company') AND address <> '' AND address = ANY($2))
		ORDER BY user_id, id`,
		identity.ProjectOf(ctx).ID, forms)
}

// Whose returns the account that has a live identifier, or an empty id. It locks nothing: whoever goes on to change
// something locks the account it names and reads the identifier again.
func (i *Identifiers) Whose(ctx context.Context, id string) (userID string, err error) {
	found, err := one[string](ctx, i.db, `
		SELECT user_id FROM identifiers WHERE project_id = $1 AND id = $2 AND state <> 'taken_back'`,
		identity.ProjectOf(ctx).ID, id)
	if err != nil || found == nil {
		return "", err
	}
	return *found, nil
}

// ByID returns one live identifier of an account, with its row locked until the transaction ends, or nil. The account
// is part of the question, so an id of somebody else's is as one that does not exist.
func (i *Identifiers) ByID(ctx context.Context, userID, id string) (*identity.Identifier, error) {
	return one[identity.Identifier](ctx, i.db, `
		SELECT `+columns[identity.Identifier]()+`
		FROM identifiers
		WHERE project_id = $1 AND user_id = $2 AND id = $3 AND state <> 'taken_back'
		FOR UPDATE`,
		identity.ProjectOf(ctx).ID, userID, id)
}

// Of returns every live identifier of some accounts, account by account: the main one first, then in the order they
// were added. The index identifiers_by_user serves it.
func (i *Identifiers) Of(ctx context.Context, userIDs ...string) ([]identity.Identifier, error) {
	return all[identity.Identifier](ctx, i.db, `
		SELECT `+columns[identity.Identifier]()+`
		FROM identifiers
		WHERE project_id = $1 AND user_id = ANY($2) AND state <> 'taken_back'
		ORDER BY user_id, is_main DESC, added_at_ms, id`,
		identity.ProjectOf(ctx).ID, userIDs)
}

// Controlled returns every live identifier of an account with the company that controls it now, in the order of Of. It
// is for whoever asks what an account has and signs in with: ControlledOrTaken is the list a person sees.
//
// The company is read from the verified domains each time and kept nowhere, so one that verifies a domain, or loses it,
// counts at once. A phone, and a provider's account that names no address, have no domain and so no controller.
//
// The indexes identifiers_by_user and domains_one_verified serve it.
func (i *Identifiers) Controlled(ctx context.Context, userID string) ([]ControlledIdentifier, error) {
	return i.controlled(ctx, userID, "i.state <> 'taken_back'")
}

// ControlledOrTaken returns what Controlled does, and after it what a company took back from the account, in the order
// it was added. It is the list a person sees of their own account, and nothing that is taken back signs in. The last
// that happened to a name counts: what they took off themselves is not there, also where a company had taken it back
// before, nor a name that the account has again. One that was taken back several times is there as it was the last time.
//
// The indexes identifiers_by_user and domains_one_verified serve it, and identifiers_one_holder and
// identifiers_taken_back for what was taken back.
func (i *Identifiers) ControlledOrTaken(ctx context.Context, userID string) ([]ControlledIdentifier, error) {
	return i.controlled(ctx, userID, `(i.state <> 'taken_back' OR i.taken_back_by_tenant_id <> '' AND NOT EXISTS (
			SELECT 1 FROM identifiers AS since
			WHERE since.project_id = i.project_id AND since.user_id = i.user_id
				AND since.kind = i.kind AND since.source = i.source AND since.value = i.value
				AND (since.state <> 'taken_back' OR (since.taken_back_at_ms, since.id) > (i.taken_back_at_ms, i.id))))`)
}

// controlled returns the identifiers of an account that which lets through, the live ones first, with the company that
// controls each.
func (i *Identifiers) controlled(ctx context.Context, userID, which string) ([]ControlledIdentifier, error) {
	return all[ControlledIdentifier](ctx, i.db, `
		SELECT `+columns[identity.Identifier]("i")+`,
			COALESCE(t.id, '') AS controller_tenant_id,
			COALESCE(t.name, '') AS controller_tenant_name,
			CASE WHEN t.id IS NULL THEN 0 ELSE typed.verified_at_ms END AS controller_verified_at_ms
		FROM identifiers AS i
		LEFT JOIN domains AS typed
			ON typed.project_id = i.project_id AND i.domain <> '' AND lower(typed.domain) = i.domain AND typed.status = 'verified'
		LEFT JOIN domains AS main
			ON main.project_id = typed.project_id AND main.status = 'verified'
			AND main.id = CASE typed.alias_of_domain_id WHEN '' THEN typed.id ELSE typed.alias_of_domain_id END
		LEFT JOIN tenants AS t ON t.project_id = main.project_id AND t.id = main.tenant_id
		WHERE i.project_id = $1 AND i.user_id = $2 AND `+which+`
		ORDER BY i.state = 'taken_back', i.is_main DESC, i.added_at_ms, i.id`,
		identity.ProjectOf(ctx).ID, userID)
}

// Insert adds one, and says false where somebody holds the name already. A second main one of the account is an error:
// MakeMain is what moves it. So is one that has or names an address a company keeps for nobody: ErrAddressKept.
func (i *Identifiers) Insert(ctx context.Context, row identity.Identifier) (bool, error) {
	added := 0
	err := i.unlessKept(ctx, addressIn(row.Kind, row.Value, row.Address), func(ctx context.Context) (err error) {
		added, err = insertNew(ctx, i.db, "identifiers", "(project_id, kind, source, value) WHERE state <> 'taken_back'", row)
		return err
	})
	return added > 0 && err == nil, err
}

// Prove keeps when an identifier was last proved and last used, and says whether it is live. A time that is not later
// than the one it has changes nothing. One that was not proved before is active from then on; one a company only
// offers, or that is out of use, keeps its state.
func (i *Identifiers) Prove(ctx context.Context, id string, provedAtMs, usedAtMs int64) (bool, error) {
	tag, err := i.db.Exec(ctx, `
		UPDATE identifiers SET
			proved_at_ms = GREATEST(proved_at_ms, $3),
			last_used_at_ms = GREATEST(last_used_at_ms, $4),
			state = CASE state WHEN 'unproved' THEN 'active' ELSE state END
		WHERE project_id = $1 AND id = $2 AND state <> 'taken_back'`,
		identity.ProjectOf(ctx).ID, id, provedAtMs, usedAtMs)
	return tag.RowsAffected() > 0, err
}

// Name keeps an address as it is written now: the one a provider or a company says an account of its own has, or an
// address of the person's own that is typed another way and is looked up by the same value. The same address under
// another key is written too, or a key whose time is over could never go.
//
// An address that a company keeps for nobody is not written (ErrAddressKept), and the identifier goes on naming the one
// from before.
func (i *Identifiers) Name(ctx context.Context, id, address, domain string, keyVersion int32) error {
	return i.unlessKept(ctx, address, func(ctx context.Context) error {
		_, err := i.db.Exec(ctx, `
			UPDATE identifiers SET address = $3, domain = $4, value_key_version = $5
			WHERE project_id = $1 AND id = $2 AND kind IN ('email', 'provider', 'company') AND state <> 'taken_back'
				AND (address, domain, value_key_version) IS DISTINCT FROM ($3, $4, $5)`,
			identity.ProjectOf(ctx).ID, id, address, domain, keyVersion)
		return err
	})
}

// MakeMain makes one identifier of an account the main one, or none where id is empty. The caller holds the account's
// row, so nobody sees it between the two statements. They are two because the unique index identifiers_one_main is
// checked row by row.
func (i *Identifiers) MakeMain(ctx context.Context, userID, id string) error {
	project := identity.ProjectOf(ctx).ID
	_, err := i.db.Exec(ctx, `
		UPDATE identifiers SET is_main = false
		WHERE project_id = $1 AND user_id = $2 AND is_main AND id <> $3`,
		project, userID, id)
	if err != nil || id == "" {
		return err
	}
	tag, err := i.db.Exec(ctx, `
		UPDATE identifiers SET is_main = true
		WHERE project_id = $1 AND user_id = $2 AND id = $3 AND state <> 'taken_back'`,
		project, userID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("store: identifier %s is none of account %s", id, userID)
	}
	return nil
}

// Change writes the fields of c that are set on one live identifier. The caller holds it, so one that is not there is
// an error.
func (i *Identifiers) Change(ctx context.Context, id string, c IdentifierChange) error {
	tag, err := i.db.Exec(ctx, `
		UPDATE identifiers SET
			use = COALESCE($3, use),
			findable = COALESCE($4, findable),
			offer_moves_place = COALESCE($5, offer_moves_place),
			offered_by_tenant_id = COALESCE($6, offered_by_tenant_id)
		WHERE project_id = $1 AND id = $2 AND state <> 'taken_back'`,
		identity.ProjectOf(ctx).ID, id, c.Use, c.Findable, c.OfferMovesPlace, c.OfferedByTenantID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("store: no live identifier %s to change", id)
	}
	return nil
}

// End ends live identifiers for a reason and returns them as they are after it. The name is free from then on. The
// rows stay, so that a call sent again finds what it did, and a password can still find the account for a while. The
// reason and tenantID are empty where the holder took it off themselves.
func (i *Identifiers) End(ctx context.Context, ids []string, reason, tenantID string, atMs int64) ([]identity.Identifier, error) {
	return all[identity.Identifier](ctx, i.db, `
		UPDATE identifiers SET state = 'taken_back', is_main = false, findable = false,
			taken_back_at_ms = $5, taken_back_by_tenant_id = $4, taken_back_reason = $3
		WHERE project_id = $1 AND id = ANY($2) AND state <> 'taken_back'
		RETURNING `+columns[identity.Identifier](),
		identity.ProjectOf(ctx).ID, ids, reason, tenantID, atMs)
}

// Ended returns one identifier an account took off itself, or nil. A call to take it off sent again answers by it. A
// company that takes one back is always named, so one with no company is the holder's own doing.
func (i *Identifiers) Ended(ctx context.Context, userID, id string) (*identity.Identifier, error) {
	return one[identity.Identifier](ctx, i.db, `
		SELECT `+columns[identity.Identifier]()+`
		FROM identifiers
		WHERE project_id = $1 AND user_id = $2 AND id = $3 AND state = 'taken_back' AND taken_back_by_tenant_id = ''`,
		identity.ProjectOf(ctx).ID, userID, id)
}

// LastHolder returns the account that last had an address a company took back after sinceMs, or an empty id. values are
// the forms that one address may be kept under. Whoever holds the address now does not matter: a password that does not
// fit their account may still be that of the one who had it before.
//
// The index identifiers_taken_back serves it.
func (i *Identifiers) LastHolder(ctx context.Context, values []string, sinceMs int64) (userID string, err error) {
	found, err := one[string](ctx, i.db, `
		SELECT user_id FROM identifiers
		WHERE project_id = $1 AND kind = 'email' AND source = '' AND value = ANY($2) AND state = 'taken_back'
			AND taken_back_by_tenant_id <> '' AND taken_back_at_ms > $3
		ORDER BY taken_back_at_ms DESC, id
		LIMIT 1`,
		identity.ProjectOf(ctx).ID, values, sinceMs)
	if err != nil || found == nil {
		return "", err
	}
	return *found, nil
}

// StartHold begins the time in which an account that was got back through an identifier changes nothing. endedBeforeMs
// is atMs less the length of that time: one that runs already is not made longer.
func (i *Identifiers) StartHold(ctx context.Context, id string, atMs, endedBeforeMs int64) error {
	_, err := i.db.Exec(ctx, `
		UPDATE identifiers SET hold_started_at_ms = $3
		WHERE project_id = $1 AND id = $2 AND state <> 'taken_back' AND hold_started_at_ms <= $4`,
		identity.ProjectOf(ctx).ID, id, atMs, endedBeforeMs)
	return err
}
