package store

import (
	"context"
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// Domains keeps the domains companies say are theirs. Only a verified one makes its addresses the company's, and the
// index domains_one_verified lets one company of a project have a name verified at a time. A name is kept and asked for
// in lower case.
//
// Table: domains
type Domains struct{ db *DB }

// NewDomains returns the store of db.
func NewDomains(db *DB) *Domains { return &Domains{db: db} }

// Of returns every domain of a company, the newest first. By domains_one_per_company.
func (d *Domains) Of(ctx context.Context, tenantID string) ([]identity.Domain, error) {
	return all[identity.Domain](ctx, d.db, `
		SELECT `+columns[identity.Domain]()+`
		FROM domains
		WHERE project_id = $1 AND tenant_id = $2
		ORDER BY created_at_ms DESC, id`,
		identity.ProjectOf(ctx).ID, tenantID)
}

// ByID returns one domain, or nil. It locks nothing: whoever changes a domain holds its company's row. By the primary
// key.
func (d *Domains) ByID(ctx context.Context, id string) (*identity.Domain, error) {
	return one[identity.Domain](ctx, d.db, `
		SELECT `+columns[identity.Domain]()+`
		FROM domains
		WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id)
}

// HoldName keeps every other change to who has a domain verified waiting until the transaction ends. It is taken after
// the companies' rows, and by whoever verifies, gives up or takes over a name. A row lock would not do, as the name may
// have no row yet. Several names are taken in the order of the names, whatever order they are given in, so two calls
// that hold the same two never wait for each other.
func (d *Domains) HoldName(ctx context.Context, domains ...string) error {
	project := identity.ProjectOf(ctx).ID
	for _, domain := range slices.Sorted(slices.Values(domains)) {
		if err := hold(ctx, d.db, "domain:"+project+":"+domain); err != nil {
			return err
		}
	}
	return nil
}

// Verified returns the domain a name is verified as, in whichever company, or nil when no company has verified it. It
// is the row of the name itself: for an alias, that of the alias. By domains_one_verified, which makes it one row at
// most.
func (d *Domains) Verified(ctx context.Context, domain string) (*identity.Domain, error) {
	return one[identity.Domain](ctx, d.db, `
		SELECT `+columns[identity.Domain]()+`
		FROM domains
		WHERE project_id = $1 AND lower(domain) = $2 AND status = 'verified'`,
		identity.ProjectOf(ctx).ID, domain)
}

// Control returns the domain that people of a name are kept under: the verified domain of that name, or the one it is
// an alias of, with the time from which an address on the name counts as the company's and whether the mailboxes on the
// name open with this login. Nil when no company has it. It is one read, as it is asked for every address somebody
// types: by domains_one_verified and then the primary key.
//
// Whoever ends a main domain ends its aliases first, so an alias whose main domain is not verified cannot be. It would
// give nil here, and not half an answer.
func (d *Domains) Control(ctx context.Context, domain string) (*DomainControl, error) {
	return one[DomainControl](ctx, d.db, `
		SELECT `+columns[identity.Domain]("main")+`, named.verified_at_ms AS name_verified_at_ms,
			named.mailboxes_here AS name_mailboxes_here
		FROM domains AS named
		JOIN domains AS main ON main.project_id = named.project_id
			AND main.id = CASE WHEN named.alias_of_domain_id = '' THEN named.id ELSE named.alias_of_domain_id END
		WHERE named.project_id = $1 AND lower(named.domain) = $2
			AND named.status = 'verified' AND main.status = 'verified'`,
		identity.ProjectOf(ctx).ID, domain)
}

// DomainControl is the domain people of a name are kept under. NameVerifiedAtMs is when the company verified the name
// itself, which for an alias is not when it verified the main one. NameMailboxesHere is the name's own too: a mail goes
// to the name that was typed, so the mark of the main domain says nothing about an alias.
type DomainControl struct {
	identity.Domain
	NameVerifiedAtMs  int64 `db:"name_verified_at_ms"`
	NameMailboxesHere bool  `db:"name_mailboxes_here"`
}

// Add writes a domain a company says is its own. It says false when the company has that name already, which the index
// domains_one_per_company decides, also between two at the same moment. A row of another project is refused here, as no
// policy of the table does it.
//
// A row given as verified while another company has the name verified is an error, and ends the transaction: the caller
// has held the name (HoldName) and read who has it.
func (d *Domains) Add(ctx context.Context, row identity.Domain) (bool, error) {
	if row.ProjectID != identity.ProjectOf(ctx).ID {
		return false, ErrOtherProject
	}
	added, err := insertNew(ctx, d.db, "domains", "(project_id, tenant_id, lower(domain))", row)
	return added > 0, err
}

// SetState moves a domain from one status to another and says whether it did. A domain that becomes verified gets the
// time and the method. One that stops being verified loses its time, is no longer an alias, and nobody says of its
// mailboxes any more that they open with this login. A name another company has verified is an error, as in Add. By the
// primary key.
func (d *Domains) SetState(ctx context.Context, id, from string, to DomainState) (bool, error) {
	tag, err := d.db.Exec(ctx, `
		UPDATE domains SET status = $4, verification_method = $5, verified_at_ms = $6, updated_at_ms = $7,
			alias_of_domain_id = CASE WHEN $4 = 'verified' THEN alias_of_domain_id ELSE '' END,
			mailboxes_here = mailboxes_here AND $4 = 'verified',
			mailboxes_said_by = CASE WHEN $4 = 'verified' THEN mailboxes_said_by ELSE '' END
		WHERE project_id = $1 AND id = $2 AND status = $3`,
		identity.ProjectOf(ctx).ID, id, from, to.Status, to.Method, to.VerifiedAtMs, to.AtMs)
	return tag.RowsAffected() > 0, err
}

// DomainState is a status to give a domain. VerifiedAtMs is 0 but for a verified one.
type DomainState struct {
	Status       string
	Method       string
	VerifiedAtMs int64
	AtMs         int64
}

// Aliases returns the domains that stand for another, in the order of their names. By domains_aliases, which has the
// domains that stand for one and no others.
func (d *Domains) Aliases(ctx context.Context, id string) ([]identity.Domain, error) {
	return all[identity.Domain](ctx, d.db, `
		SELECT `+columns[identity.Domain]()+`
		FROM domains
		WHERE project_id = $1 AND alias_of_domain_id = $2 AND alias_of_domain_id <> ''
		ORDER BY domain`,
		identity.ProjectOf(ctx).ID, id)
}

// SetAlias makes a verified domain stand for another, or for itself again where of is empty, and says whether it did.
// That the other is of the same company, verified and no alias itself is for the caller to see to, under the company's
// lock. By the primary key.
func (d *Domains) SetAlias(ctx context.Context, id, of string, nowMs int64) (bool, error) {
	tag, err := d.db.Exec(ctx, `
		UPDATE domains SET alias_of_domain_id = $3, updated_at_ms = $4
		WHERE project_id = $1 AND id = $2 AND status = 'verified' AND id <> $3`,
		identity.ProjectOf(ctx).ID, id, of, nowMs)
	return tag.RowsAffected() > 0, err
}

// SetJoin turns joining by a domain on or off, and says false when it was so already or the domain is gone. By the
// primary key.
func (d *Domains) SetJoin(ctx context.Context, id string, allow bool, nowMs int64) (bool, error) {
	tag, err := d.db.Exec(ctx, `
		UPDATE domains SET allow_join = $3, updated_at_ms = $4
		WHERE project_id = $1 AND id = $2 AND allow_join <> $3`,
		identity.ProjectOf(ctx).ID, id, allow, nowMs)
	return tag.RowsAffected() > 0, err
}

// Delete deletes a domain, and says whether it was there. Its name is anybody's to verify from then on. By the primary
// key.
func (d *Domains) Delete(ctx context.Context, id string) (bool, error) {
	tag, err := d.db.Exec(ctx, `DELETE FROM domains WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id)
	return tag.RowsAffected() > 0, err
}
