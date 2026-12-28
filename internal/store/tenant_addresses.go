package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// TenantAddresses reads the addresses on a company's domains for its admins, and for a domain that comes or goes. It
// joins what several writers keep, and writes nothing.
//
// What domain an address is on is read from the column of that name, and never from the end of the address: where the
// project keeps only digests, there is no end to read. That the column is not empty stands beside it for the indexes,
// which have no other rows.
type TenantAddresses struct{ db *DB }

// NewTenantAddresses returns the store of db.
func NewTenantAddresses(db *DB) *TenantAddresses { return &TenantAddresses{db: db} }

// TenantAddressRow is one address on a company's domains and what the company may know of whoever has it.
//
// PlaceIdentifierID is what the holder belongs to the company by, empty where they do not. DomainVerifiedAtMs is when
// the company verified the domain the address was typed with, which may be an alias, and MadeByTenant that the company
// made the account.
type TenantAddressRow struct {
	identity.Identifier
	AccountKind        string `db:"identity_kind"`
	MadeByTenant       bool   `db:"made_by_tenant"`
	PlaceStatus        string `db:"place_status"`
	PlaceIdentifierID  string `db:"place_identifier_id"`
	DomainID           string `db:"domain_id"`
	DomainVerifiedAtMs int64  `db:"domain_verified_at_ms"`
}

// AddressFilter says which addresses of a company to read. After is the last value of the page before. IdentifierID
// reads one alone.
type AddressFilter struct {
	After        string
	AfterID      string
	IdentifierID string
	Limit        int
}

// TenantReleaseAsk is one address by which the holder of an account asked the company to let the account go.
type TenantReleaseAsk struct {
	UserID       string `db:"user_id"`
	IdentifierID string `db:"credential_id"`
	Address      string `db:"address"`
	AskedAtMs    int64  `db:"release_asked_at_ms"`
}

// PlaceElsewhere is a place in another company that hangs on an address of this one's.
type PlaceElsewhere struct {
	MembershipID string `db:"id"`
	TenantID     string `db:"tenant_id"`
	UserID       string `db:"user_id"`
	IdentifierID string `db:"identifier_id"`
	Status       string `db:"status"`
	PausedReason string `db:"paused_reason"`
}

// Of returns addresses on the verified domains of a company that somebody holds or was offered, in the order of the
// address. It never returns a holder's other addresses, or any other company. One that only gets an account back is not
// there, as it is no way in. The address of a non-human identity is there, as the company gave it.
//
// An address that was typed on an alias is on that alias and is kept under the main domain, so it comes once.
func (a *TenantAddresses) Of(ctx context.Context, tenantID string, f AddressFilter) ([]TenantAddressRow, error) {
	args := []any{identity.ProjectOf(ctx).ID, tenantID}
	where := `i.id = $3`
	if f.IdentifierID != "" {
		args = append(args, f.IdentifierID)
	} else {
		where = `(i.value, i.id) > ($3, $4) ORDER BY i.value, i.id LIMIT $5`
		args = append(args, f.After, f.AfterID, f.Limit)
	}
	return all[TenantAddressRow](ctx, a.db, `
		SELECT `+columns[identity.Identifier]("i")+`, u.identity_kind, u.managed_by_tenant_id = $2 AS made_by_tenant,
			coalesce(m.status, '') AS place_status, coalesce(m.identifier_id, '') AS place_identifier_id,
			d.id AS domain_id, d.verified_at_ms AS domain_verified_at_ms
		FROM domains AS d
		JOIN identifiers AS i
			ON i.project_id = d.project_id AND i.domain = lower(d.domain) AND i.domain <> '' AND i.kind = 'email'
				AND i.use IN ('sign_in', 'name') AND i.state <> 'taken_back'
		JOIN users AS u ON u.project_id = i.project_id AND u.id = i.user_id
		LEFT JOIN tenant_memberships AS m
			ON m.project_id = i.project_id AND m.tenant_id = d.tenant_id AND m.user_id = i.user_id AND m.status <> 'inactive'
		WHERE d.project_id = $1 AND d.tenant_id = $2 AND d.status = 'verified' AND `+where, args...)
}

// Asks returns who among some accounts asked this company to let their account go, and by which addresses, the first
// asked first.
func (a *TenantAddresses) Asks(ctx context.Context, tenantID string, userIDs []string) ([]TenantReleaseAsk, error) {
	return all[TenantReleaseAsk](ctx, a.db, `
		SELECT c.user_id, c.credential_id, i.address, c.release_asked_at_ms
		FROM credentials_under_tenant AS c
		JOIN identifiers AS i ON i.project_id = c.project_id AND i.id = c.credential_id
		WHERE c.project_id = $1 AND c.tenant_id = $2 AND c.user_id = ANY($3) AND c.kind = 'identifier'
			AND c.release_asked_at_ms > 0
		ORDER BY c.user_id, c.release_asked_at_ms, c.credential_id`,
		identity.ProjectOf(ctx).ID, tenantID, userIDs)
}

// Elsewhere returns the places in other companies that hang on an address on one of this company's verified domains,
// in the order of the accounts and then of the companies: active ones, and those paused because the address was no
// longer let be used there. An address somebody had before the company came counts, as the company controls it all the
// same.
func (a *TenantAddresses) Elsewhere(ctx context.Context, tenantID string) ([]PlaceElsewhere, error) {
	return all[PlaceElsewhere](ctx, a.db, `
		SELECT `+columns[PlaceElsewhere]("m")+`
		FROM domains AS d
		JOIN identifiers AS i ON i.project_id = d.project_id AND i.domain = lower(d.domain) AND i.domain <> ''
		JOIN tenant_memberships AS m
			ON m.project_id = i.project_id AND m.identifier_id = i.id AND m.identifier_id <> ''
		WHERE d.project_id = $1 AND d.tenant_id = $2 AND d.status = 'verified' AND m.tenant_id <> $2
			AND (m.status = 'active' OR (m.status = 'paused' AND m.paused_reason = $3))
		ORDER BY m.user_id, m.tenant_id`,
		identity.ProjectOf(ctx).ID, tenantID, identity.PausedNotTaken)
}

// Outside returns the live addresses on a domain whose holders are not the company's: no active place there, and no
// account it made. They are whom a company that verifies the domain would come to control.
//
// What a provider's or a company's sign-in remembers is not counted: the same person holds the address itself, or
// nobody does. Neither is the name of a non-human identity: it goes with the domain of the company that gave it.
func (a *TenantAddresses) Outside(ctx context.Context, tenantID, domain string) ([]identity.Identifier, error) {
	return all[identity.Identifier](ctx, a.db, `
		SELECT `+columns[identity.Identifier]("i")+`
		FROM identifiers AS i
		JOIN users AS u ON u.project_id = i.project_id AND u.id = i.user_id
		WHERE i.project_id = $1 AND i.domain = lower($3) AND i.domain <> '' AND i.kind = 'email'
			AND i.use <> 'name' AND i.state NOT IN ('taken_back', 'offered') AND u.managed_by_tenant_id <> $2
			AND NOT EXISTS (
				SELECT 1 FROM tenant_memberships AS m
				WHERE m.project_id = i.project_id AND m.tenant_id = $2 AND m.user_id = i.user_id AND m.status = 'active'
			)
		ORDER BY i.user_id, i.id`,
		identity.ProjectOf(ctx).ID, tenantID, domain)
}

// AnyElsewhere says whether an active place of a company hangs on something that is not an address on one of its
// verified domains.
func (a *TenantAddresses) AnyElsewhere(ctx context.Context, tenantID string) (bool, error) {
	there, err := one[bool](ctx, a.db, `
		SELECT EXISTS (
			SELECT 1
			FROM tenant_memberships AS m
			JOIN users AS u ON u.project_id = m.project_id AND u.id = m.user_id AND u.identity_kind = 'human'
			LEFT JOIN identifiers AS i ON i.project_id = m.project_id AND i.id = m.identifier_id
			WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.status = 'active'
				AND NOT EXISTS (
					SELECT 1 FROM domains AS d
					WHERE d.project_id = m.project_id AND d.tenant_id = m.tenant_id AND d.status = 'verified'
						AND lower(d.domain) = i.domain
				)
		)`,
		identity.ProjectOf(ctx).ID, tenantID)
	if err != nil {
		return false, err
	}
	return *there, nil
}

// belonging is how many people belong to a company by one domain.
type belonging struct {
	Members int `db:"members"`
	Guests  int `db:"guests"`
}

// Belonging counts the people who belong to a company by an address on one domain, members and guests apart. A place
// that is paused or suspended counts: the address could not be freed under it either.
func (a *TenantAddresses) Belonging(ctx context.Context, tenantID, domain string) (members, guests int, err error) {
	n, err := one[belonging](ctx, a.db, `
		SELECT count(*) FILTER (WHERE m.role <> 'guest') AS members, count(*) FILTER (WHERE m.role = 'guest') AS guests
		FROM tenant_memberships AS m
		JOIN identifiers AS i ON i.project_id = m.project_id AND i.id = m.identifier_id
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.status <> 'inactive' AND i.domain = lower($3)`,
		identity.ProjectOf(ctx).ID, tenantID, domain)
	if err != nil {
		return 0, 0, err
	}
	return n.Members, n.Guests, nil
}

// On returns every address on a domain that is not taken back, and every username a company gave on it, offered ones
// included, in the order of the accounts. It is what a company that gives the domain up leaves behind.
//
// An address that only a provider's or a company's sign-in names is not among them. Where nobody holds it,
// OnlyRemembered returns it.
func (a *TenantAddresses) On(ctx context.Context, domain string) ([]identity.Identifier, error) {
	return all[identity.Identifier](ctx, a.db, `
		SELECT `+columns[identity.Identifier]()+`
		FROM identifiers
		WHERE project_id = $1 AND domain = lower($2) AND domain <> '' AND kind IN ('email', 'username')
			AND state <> 'taken_back'
		ORDER BY user_id, id`,
		identity.ProjectOf(ctx).ID, domain)
}

// Behind returns the accounts that have an address or a username on a domain, or whose sign-in at a provider or a company
// last named an address there, and the companies these have a place in, whatever became of it. That is everybody a
// domain that is given up changes, so whoever takes its addresses back locks them first. Each comes once, in the order
// of their ids.
func (a *TenantAddresses) Behind(ctx context.Context, domain string) (accounts, companies []string, err error) {
	projectID := identity.ProjectOf(ctx).ID
	accounts, err = all[string](ctx, a.db, `
		SELECT DISTINCT user_id FROM identifiers
		WHERE project_id = $1 AND domain = lower($2) AND domain <> '' AND state <> 'taken_back'
		ORDER BY user_id`, projectID, domain)
	if err != nil {
		return nil, nil, err
	}
	companies, err = all[string](ctx, a.db, `
		SELECT DISTINCT tenant_id FROM tenant_memberships
		WHERE project_id = $1 AND user_id = ANY($2)
		ORDER BY tenant_id`, projectID, accounts)
	if err != nil {
		return nil, nil, err
	}
	return accounts, companies, nil
}

// OnlyRemembered returns the addresses on a domain that a provider's or a company sign-in's identifier last named and
// nobody holds as an address, in their order: neither as it is looked up by, which on an alias is another, nor as it was
// typed. A domain given up takes these back too, or its next owner would meet the old account. Where the project keeps
// only digests, each is the digest of one.
func (a *TenantAddresses) OnlyRemembered(ctx context.Context, domain string) ([]string, error) {
	return all[string](ctx, a.db, `
		SELECT DISTINCT i.address
		FROM identifiers AS i
		WHERE i.project_id = $1 AND i.domain = lower($2) AND i.domain <> '' AND i.kind IN ('provider', 'company')
			AND i.address <> '' AND i.state <> 'taken_back'
			AND NOT EXISTS (
				SELECT 1 FROM identifiers AS held
				WHERE held.project_id = i.project_id AND held.kind = 'email' AND held.source = ''
					AND held.value = i.address AND held.state <> 'taken_back'
			)
			AND NOT EXISTS (
				SELECT 1 FROM identifiers AS typed
				WHERE typed.project_id = i.project_id AND typed.kind = 'email' AND typed.address = i.address
					AND typed.address <> '' AND typed.state <> 'taken_back'
			)
		ORDER BY i.address`,
		identity.ProjectOf(ctx).ID, domain)
}
