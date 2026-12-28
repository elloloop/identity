package store

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// ErrAddressKept says that nothing was written, as a company keeps the address for nobody.
var ErrAddressKept = errors.New("store: a company keeps the address for nobody")

// KeptAddresses reads and writes the addresses that companies keep for nobody.
//
// No identifier has or names one, and no way of making an identifier can forget to ask: Identifiers looks here itself
// before it writes an address, and Keep looks at the identifiers before it writes here. Both hold the address meanwhile,
// so of two at once the second one sees what the first one wrote.
type KeptAddresses struct{ db *DB }

// NewKeptAddresses returns the store of db.
func NewKeptAddresses(db *DB) *KeptAddresses { return &KeptAddresses{db: db} }

// Keep keeps an address for nobody and returns its row as it is from then on, and whether that wrote anything. It
// returns nil where somebody has the address or an account at a provider names it. One that the company keeps already
// takes the new note, and stays kept since when it was and by whom.
//
// forms are what an identifier may have the address as: under every key of the project's digests, as it is, and on each
// other name of its domain. The caller holds the settings of the project, so no other key comes meanwhile.
func (k *KeptAddresses) Keep(ctx context.Context, row identity.KeptAddress, forms []string) (kept *identity.KeptAddress, changed bool, err error) {
	if err := k.hold(ctx, row.Value, row.Address); err != nil {
		return nil, false, err
	}
	taken, err := one[bool](ctx, k.db, `
		SELECT EXISTS (
			SELECT 1 FROM identifiers
			WHERE project_id = $1 AND state <> 'taken_back' AND (
				kind IN ('email', 'username') AND source = '' AND value = ANY($2)
				OR kind IN ('provider', 'company') AND address <> '' AND address = ANY($2)))`,
		row.ProjectID, append(slices.Clone(forms), row.Value, row.Address))
	if err != nil || *taken {
		return nil, false, err
	}
	before, err := one[identity.KeptAddress](ctx, k.db, `
		SELECT `+columns[identity.KeptAddress]()+` FROM kept_addresses WHERE project_id = $1 AND value = $2`,
		row.ProjectID, row.Value)
	switch {
	case err != nil:
		return nil, false, err
	case before == nil:
		if err := insert(ctx, k.db, "kept_addresses", row); err != nil {
			return nil, false, err
		}
		return &row, true, nil
	case before.TenantID != row.TenantID:
		return nil, false, errors.New("store: an address is kept by a company that has its domain no more")
	case before.Note == row.Note:
		return before, false, nil
	}
	before.Note, before.UpdatedAtMs = row.Note, row.UpdatedAtMs
	_, err = k.db.Exec(ctx, `
		UPDATE kept_addresses SET note = $3, updated_at_ms = $4 WHERE project_id = $1 AND value = $2`,
		row.ProjectID, row.Value, row.Note, row.UpdatedAtMs)
	return before, true, err
}

// Free ends that a company keeps an address, and returns what it kept, or nil where it kept none.
func (k *KeptAddresses) Free(ctx context.Context, tenantID, address string) (*identity.KeptAddress, error) {
	return one[identity.KeptAddress](ctx, k.db, `
		DELETE FROM kept_addresses WHERE project_id = $1 AND tenant_id = $2 AND address = $3
		RETURNING `+columns[identity.KeptAddress](),
		identity.ProjectOf(ctx).ID, tenantID, address)
}

// Find returns the kept address that one of some forms of an address is, or nil. By the primary key and the index
// kept_addresses_one_address, with one probe for each form, so it takes the same time whether the address is kept or not.
func (k *KeptAddresses) Find(ctx context.Context, forms ...string) (*identity.KeptAddress, error) {
	return one[identity.KeptAddress](ctx, k.db, `
		SELECT `+columns[identity.KeptAddress]()+` FROM kept_addresses
		WHERE project_id = $1 AND (value = ANY($2) OR address = ANY($2))`,
		identity.ProjectOf(ctx).ID, forms)
}

// Page returns up to limit addresses that a company keeps, in the order of the address, after one. The index
// kept_addresses_by_tenant finds them.
func (k *KeptAddresses) Page(ctx context.Context, tenantID, after string, limit int) ([]identity.KeptAddress, error) {
	return all[identity.KeptAddress](ctx, k.db, `
		SELECT `+columns[identity.KeptAddress]()+`
		FROM kept_addresses
		WHERE project_id = $1 AND tenant_id = $2 AND address > $3
		ORDER BY address LIMIT $4`,
		identity.ProjectOf(ctx).ID, tenantID, after, limit)
}

// On returns every address that a company keeps on one domain. They are few: somebody decided on each.
func (k *KeptAddresses) On(ctx context.Context, tenantID, domain string) ([]identity.KeptAddress, error) {
	return all[identity.KeptAddress](ctx, k.db, `
		SELECT `+columns[identity.KeptAddress]()+`
		FROM kept_addresses
		WHERE project_id = $1 AND tenant_id = $2 AND domain = $3
		ORDER BY address`,
		identity.ProjectOf(ctx).ID, tenantID, domain)
}

// Drop ends that a company keeps any address on a domain, and says how many it kept.
func (k *KeptAddresses) Drop(ctx context.Context, tenantID, domain string) (int, error) {
	tag, err := k.db.Exec(ctx, `
		DELETE FROM kept_addresses WHERE project_id = $1 AND tenant_id = $2 AND domain = $3`,
		identity.ProjectOf(ctx).ID, tenantID, domain)
	return int(tag.RowsAffected()), err
}

// Add keeps addresses on a domain that begins or stops being another name of one. One that is kept already stays as it
// is. The caller holds the domains, and has seen that nobody has one of the addresses.
func (k *KeptAddresses) Add(ctx context.Context, rows ...identity.KeptAddress) error {
	var names []string
	for _, row := range rows {
		names = append(names, row.Value, row.Address)
	}
	if err := k.hold(ctx, names...); err != nil {
		return err
	}
	_, err := insertNew(ctx, k.db, "kept_addresses", "", rows...)
	return err
}

// Rekey writes every address of the project that is kept under a digest key before version under that one. digest makes
// the form of an address under it. The caller holds the settings of the project, so nobody writes an address meanwhile.
func (k *KeptAddresses) Rekey(ctx context.Context, version int32, digest func(address string) string) error {
	project := identity.ProjectOf(ctx).ID
	addresses, err := all[string](ctx, k.db, `
		SELECT address FROM kept_addresses WHERE project_id = $1 AND value_key_version > 0 AND value_key_version < $2`,
		project, version)
	if err != nil || len(addresses) == 0 {
		return err
	}
	values := make([]string, len(addresses))
	for i, address := range addresses {
		values[i] = digest(address)
	}
	_, err = k.db.Exec(ctx, `
		UPDATE kept_addresses AS k SET value = made.value, value_key_version = $2
		FROM unnest($3::text[], $4::text[]) AS made (address, value)
		WHERE k.project_id = $1 AND k.address = made.address AND k.value_key_version > 0`,
		project, version, addresses, values)
	return err
}

// hold makes this transaction the only one that keeps some addresses for nobody or gives them to somebody, until it
// ends. They are held in one order, so two calls never wait for each other.
func (k *KeptAddresses) hold(ctx context.Context, forms ...string) error {
	forms = slices.Clone(forms)
	slices.Sort(forms)
	for _, form := range slices.Compact(forms) {
		if err := hold(ctx, k.db, addressKey(ctx, form)); err != nil {
			return err
		}
	}
	return nil
}

// addressKey names an address for the lock that Keep and the writers of identifiers meet at.
func addressKey(ctx context.Context, form string) string {
	return strings.Join([]string{"address", identity.ProjectOf(ctx).ID, form}, "|")
}

// addressIn returns the address that an identifier is or names, in the form it is kept in, or nothing: a number, and a
// username that is on no domain, are none.
func addressIn(kind, value, address string) string {
	switch kind {
	case identity.KindEmail:
		return value
	case identity.KindProvider, identity.KindCompany:
		return address
	case identity.KindUsername:
		if strings.Contains(value, "@") {
			return value
		}
	}
	return ""
}

// unlessKept writes an identifier that has or names an address, unless a company keeps that for nobody
// (ErrAddressKept). Until the transaction ends nobody can keep it. Any number of identifiers are written side by side:
// they wait for Keep alone. An empty form is no address.
//
// The look is a statement of its own, as one that waited for the lock would not see what was written meanwhile.
func (i *Identifiers) unlessKept(ctx context.Context, form string, write func(ctx context.Context) error) error {
	if form == "" {
		return write(ctx)
	}
	if !Inside(ctx) {
		return i.db.InTx(ctx, func(ctx context.Context) error { return i.unlessKept(ctx, form, write) })
	}
	_, err := i.db.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))", addressKey(ctx, form))
	if err != nil {
		return err
	}
	kept, err := one[bool](ctx, i.db, `
		SELECT EXISTS (SELECT 1 FROM kept_addresses WHERE project_id = $1 AND (value = $2 OR address = $2))`,
		identity.ProjectOf(ctx).ID, form)
	if err != nil {
		return err
	}
	if *kept {
		return ErrAddressKept
	}
	return write(ctx)
}
