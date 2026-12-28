package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// SetMailboxes says whether the mailboxes on a verified domain open with this login, and who says so, one of the words
// identity.MailboxesByProduct and identity.MailboxesByTenant. Nobody says so of a domain where they do not, so by is
// not kept then. It says false where all is so already, and where the domain is not there or not verified: whoever
// asks holds the company and has read the domain. By the primary key.
func (d *Domains) SetMailboxes(ctx context.Context, id string, here bool, by string, nowMs int64) (bool, error) {
	if !here {
		by = ""
	}
	tag, err := d.db.Exec(ctx, `
		UPDATE domains SET mailboxes_here = $3, mailboxes_said_by = $4, updated_at_ms = $5
		WHERE project_id = $1 AND id = $2 AND status = 'verified' AND (mailboxes_here <> $3 OR mailboxes_said_by <> $4)`,
		identity.ProjectOf(ctx).ID, id, here, by, nowMs)
	return tag.RowsAffected() > 0, err
}

// DomainsUnder counts the verified domains of the project of the context that are one of these names or under one: those
// the product gave (their method is "product"), and those that listing the names to give domains under would take from a
// company, which are its own and, whoever gave it, a name itself. A project asks before it changes its list, which it
// does seldom, as this reads every verified domain it has. No name counts none.
func (p *Projects) DomainsUnder(ctx context.Context, names ...string) (given, held int, err error) {
	counts, err := one[struct {
		Given int `db:"given"`
		Held  int `db:"held"`
	}](ctx, p.db, `
		SELECT count(*) FILTER (WHERE verification_method = 'product') AS given,
			count(*) FILTER (WHERE verification_method <> 'product' OR lower(domain) = ANY($2::text[])) AS held
		FROM domains
		WHERE project_id = $1 AND status = 'verified' AND EXISTS (
			SELECT 1
			FROM unnest($2::text[]) AS listed(name)
			WHERE lower(domain) = listed.name OR right(lower(domain), length(listed.name) + 1) = '.' || listed.name
		)`,
		identity.ProjectOf(ctx).ID, names)
	if err != nil || counts == nil {
		return 0, 0, err
	}
	return counts.Given, counts.Held, nil
}
