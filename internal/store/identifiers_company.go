package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Take makes an offered address its holder's, and returns it, or nil where it is no longer offered. The offer is a
// company's word for its own domain, so the address is in use from now, but the holder has not proved it. The row goes
// on saying who offered it.
func (i *Identifiers) Take(ctx context.Context, userID, id string) (*identity.Identifier, error) {
	return one[identity.Identifier](ctx, i.db, `
		UPDATE identifiers SET state = 'active', offer_moves_place = false
		WHERE project_id = $1 AND user_id = $2 AND id = $3 AND state = 'offered'
		RETURNING `+columns[identity.Identifier](),
		identity.ProjectOf(ctx).ID, userID, id)
}

// Lost returns the forms of the addresses that a company took back from an account after sinceMs, each once and the
// latest first. A password may find the account by one of them where nobody lost it later: LastHolder says whether.
//
// The index identifiers_by_user serves it.
func (i *Identifiers) Lost(ctx context.Context, userID string, sinceMs int64) ([]string, error) {
	return all[string](ctx, i.db, `
		SELECT value FROM identifiers
		WHERE project_id = $1 AND user_id = $2 AND kind = 'email' AND state = 'taken_back'
			AND taken_back_by_tenant_id <> '' AND taken_back_at_ms > $3
		GROUP BY value
		ORDER BY max(taken_back_at_ms) DESC, value`,
		identity.ProjectOf(ctx).ID, userID, sinceMs)
}

// SwitchOff makes identifiers of an account sign in to nothing, and returns those it changed. Nobody else can have the
// names meanwhile.
func (i *Identifiers) SwitchOff(ctx context.Context, userID string, ids []string, atMs int64) ([]identity.Identifier, error) {
	return all[identity.Identifier](ctx, i.db, `
		UPDATE identifiers SET state = 'suspended', suspended_at_ms = $4
		WHERE project_id = $1 AND user_id = $2 AND id = ANY($3) AND state = 'active'
		RETURNING `+columns[identity.Identifier](),
		identity.ProjectOf(ctx).ID, userID, ids, atMs)
}

// SwitchOn undoes SwitchOff, and returns those it changed. An address that was put in place of one that was off, and that
// nobody proved and no company gave, is back as one that is only typed: else whoever reads its mailbox would be let in.
func (i *Identifiers) SwitchOn(ctx context.Context, userID string, ids []string) ([]identity.Identifier, error) {
	return all[identity.Identifier](ctx, i.db, `
		UPDATE identifiers SET suspended_at_ms = 0,
			state = CASE WHEN kind = 'email' AND proved_at_ms = 0 AND offered_by_tenant_id = '' THEN 'unproved' ELSE 'active' END
		WHERE project_id = $1 AND user_id = $2 AND id = ANY($3) AND state = 'suspended'
		RETURNING `+columns[identity.Identifier](),
		identity.ProjectOf(ctx).ID, userID, ids)
}

// OfSource returns the live identifiers of one source, such as every account at a company's own sign-in, a page at a
// time by id.
func (i *Identifiers) OfSource(ctx context.Context, kind, source, afterID string, limit int) ([]identity.Identifier, error) {
	return all[identity.Identifier](ctx, i.db, `
		SELECT `+columns[identity.Identifier]()+`
		FROM identifiers
		WHERE project_id = $1 AND kind = $2 AND source = $3 AND state <> 'taken_back' AND id > $4
		ORDER BY id LIMIT $5`,
		identity.ProjectOf(ctx).ID, kind, source, afterID, limit)
}

// Move gives every live identifier of one account to another, none of them as the main one, and returns them. Those
// that were taken back stay with the account they were taken from, so no password finds the other account by them.
func (i *Identifiers) Move(ctx context.Context, fromUserID, toUserID string) ([]identity.Identifier, error) {
	return all[identity.Identifier](ctx, i.db, `
		UPDATE identifiers SET user_id = $3, is_main = false
		WHERE project_id = $1 AND user_id = $2 AND state <> 'taken_back'
		RETURNING `+columns[identity.Identifier](),
		identity.ProjectOf(ctx).ID, fromUserID, toUserID)
}

// Rename writes another username, and says whether the name is free. The caller holds the name (Hold), so nobody takes
// it in between. An address that a company keeps for nobody is no username either (ErrAddressKept).
func (i *Identifiers) Rename(ctx context.Context, id string, n identity.Name) (bool, error) {
	renamed := false
	err := i.unlessKept(ctx, addressIn(identity.KindUsername, n.Value, n.Address), func(ctx context.Context) error {
		tag, err := i.db.Exec(ctx, `
			UPDATE identifiers SET value = $3, address = $4, domain = $5
			WHERE project_id = $1 AND id = $2 AND kind = 'username' AND state <> 'taken_back' AND NOT EXISTS (
				SELECT 1 FROM identifiers AS other
				WHERE other.project_id = $1 AND other.kind = 'username' AND other.value = $3
					AND other.state <> 'taken_back' AND other.id <> $2)`,
			identity.ProjectOf(ctx).ID, id, n.Value, n.Address, n.Domain)
		renamed = tag.RowsAffected() > 0
		return err
	})
	return renamed, err
}

// SetValue writes the form one identifier is looked up by, and says false where another live one has that form, or
// where the identifier no longer has the form it was read with. It is for a domain that becomes another name of one, or
// stops being it, and for a new key of the digests. The caller holds the name, so nobody takes it in between. A form
// that a company keeps for nobody is not written (ErrAddressKept).
func (i *Identifiers) SetValue(ctx context.Context, id, from, to string, keyVersion int32) (bool, error) {
	set := false
	err := i.unlessKept(ctx, to, func(ctx context.Context) error {
		tag, err := i.db.Exec(ctx, `
			UPDATE identifiers AS mine SET value = $4, value_key_version = $5
			WHERE mine.project_id = $1 AND mine.id = $2 AND mine.value = $3 AND mine.state <> 'taken_back' AND NOT EXISTS (
				SELECT 1 FROM identifiers AS other
				WHERE other.project_id = $1 AND other.kind = mine.kind AND other.source = mine.source AND other.value = $4
					AND other.state <> 'taken_back' AND other.id <> $2)`,
			identity.ProjectOf(ctx).ID, id, from, to, keyVersion)
		set = tag.RowsAffected() > 0
		return err
	})
	return set, err
}

// OnOldKey returns live identifiers kept under a digest key before version, a page at a time by id. One kept as it is
// has version 0 and is none of them.
//
// No index serves it: it runs once a day, and only in a project that has a key about to end.
func (i *Identifiers) OnOldKey(ctx context.Context, version int32, afterID string, limit int) ([]identity.Identifier, error) {
	return all[identity.Identifier](ctx, i.db, `
		SELECT `+columns[identity.Identifier]()+`
		FROM identifiers
		WHERE project_id = $1 AND value_key_version > 0 AND value_key_version < $2 AND state <> 'taken_back' AND id > $3
		ORDER BY id LIMIT $4`,
		identity.ProjectOf(ctx).ID, version, afterID, limit)
}

// Belonging returns those of some names by which somebody belongs to a company now, and those that the company gave to
// non-human identities, which have no place in one.
func (i *Identifiers) Belonging(ctx context.Context, tenantID string, names []identity.Name) ([]identity.Identifier, error) {
	kinds, values := make([]string, len(names)), make([]string, len(names))
	for n, name := range names {
		kinds[n], values[n] = name.Kind, name.Value
	}
	return all[identity.Identifier](ctx, i.db, `
		SELECT `+columns[identity.Identifier]("i")+`
		FROM identifiers AS i
		WHERE i.project_id = $1 AND i.state <> 'taken_back'
			AND (i.kind, i.value) IN (SELECT asked.kind, asked.value FROM unnest($3::text[], $4::text[]) AS asked (kind, value))
			AND (i.use = 'name' AND i.offered_by_tenant_id = $2 OR EXISTS (
				SELECT 1 FROM tenant_memberships AS m
				WHERE m.project_id = i.project_id AND m.user_id = i.user_id AND m.identifier_id = i.id
					AND m.tenant_id = $2 AND m.status = 'active'))
		ORDER BY i.id`,
		identity.ProjectOf(ctx).ID, tenantID, kinds, values)
}
