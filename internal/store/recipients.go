package store

import "context"

// Recipients reads who a message goes to: the addresses of an account, of a company's owners and admins, and of a
// domain. It writes nothing.
type Recipients struct{ db *DB }

// NewRecipients returns the store.
func NewRecipients(db *DB) *Recipients { return &Recipients{db: db} }

// Recipient is one address of one account, with what decides whether a message goes there. Name is the account's name,
// and empty where it has none. ByIt says that the person is in the company that was asked about by this address.
// ControlledBy is the company that verified the address's domain, and empty where none did. The address of a company's
// own sign-in is among them where that company runs the domain, as it then has a mailbox there.
type Recipient struct {
	UserID       string `db:"user_id"`
	Name         string `db:"name"`
	IdentifierID string `db:"identifier_id"`
	Address      string `db:"address"`
	Domain       string `db:"domain"`
	IsMain       bool   `db:"is_main"`
	ByIt         bool   `db:"by_it"`
	ControlledBy string `db:"controlled_by"`
}

// recipientColumns are what a Recipient is read from: i the identifier, u its account, m the account's place in the
// company that was asked about, whatever that place's status, and d the domain where a company verified it.
const recipientColumns = `i.user_id, u.name, i.id AS identifier_id, i.address, i.domain, i.is_main,
			COALESCE(m.identifier_id = i.id, false) AS by_it, COALESCE(d.tenant_id, '') AS controlled_by`

// mailboxes joins what says whether an identifier i is a mailbox of its account, and isMailbox says it: a proved
// address, or the address a company's own sign-in gave on a domain which that same company runs. What another provider
// calls somebody is a name, and nobody proved that mail to it arrives. Neither is the address of a non-human identity
// one. An address of which only a digest is kept is empty, and nothing can be sent to it.
const (
	mailboxes = `
		LEFT JOIN domains AS d
			ON d.project_id = i.project_id AND lower(d.domain) = i.domain AND d.status = 'verified'
		LEFT JOIN sign_in_connections AS c
			ON c.project_id = i.project_id AND c.id = i.source AND i.kind = 'company'`
	isMailbox = `i.state = 'active' AND i.use <> 'name' AND i.address <> ''
			AND (i.kind = 'email' OR (i.kind = 'company' AND d.tenant_id = c.tenant_id))`
)

// Of returns every proved address of one account, its main one first. ByIt is told for tenantID, and is false on all
// of them where that is empty or the account has no place there. The account's own status is not asked: somebody whose
// account is being closed is still told so. An address the person signs in with and that a company's sign-in gives too
// is there twice.
func (r *Recipients) Of(ctx context.Context, projectID, userID, tenantID string) ([]Recipient, error) {
	return all[Recipient](ctx, r.db, `
		SELECT `+recipientColumns+`
		FROM identifiers AS i
		JOIN users AS u ON u.project_id = i.project_id AND u.id = i.user_id
		LEFT JOIN tenant_memberships AS m
			ON m.project_id = i.project_id AND m.user_id = i.user_id AND m.tenant_id = $3`+mailboxes+`
		WHERE i.project_id = $1 AND i.user_id = $2 AND `+isMailbox+`
		ORDER BY i.is_main DESC, i.added_at_ms, i.id`,
		projectID, userID, tenantID)
}

// Admins returns the addresses of each active owner and admin of a company, person by person: all of them, with ByIt
// on the one they are in the company by, so that somebody whose address there is gone is told at another. Whoever has
// no address at all is not in the answer.
func (r *Recipients) Admins(ctx context.Context, projectID, tenantID string, nowMs int64) ([]Recipient, error) {
	return all[Recipient](ctx, r.db, `
		SELECT `+recipientColumns+`
		FROM tenant_memberships AS m
		JOIN users AS u ON u.project_id = m.project_id AND u.id = m.user_id
		JOIN identifiers AS i ON i.project_id = m.project_id AND i.user_id = m.user_id`+mailboxes+`
		WHERE m.project_id = $1 AND m.tenant_id = $2 AND m.role IN ('owner', 'admin') AND m.status = 'active'
			AND (m.ends_at_ms = 0 OR m.ends_at_ms > $3)
			AND u.status = 'active' AND u.identity_kind = 'human' AND `+isMailbox+`
		ORDER BY i.user_id, i.is_main DESC, i.added_at_ms, i.id`,
		projectID, tenantID, nowMs)
}

// OnDomain returns up to limit proved addresses on a domain, whoever holds them, after the identifier afterID in the
// order of their ids. So everybody on a large domain is told a page at a time. ByIt is false on all of them. An address
// that a directory switched off is among them, as somebody still holds it. The address of a non-human identity is not.
func (r *Recipients) OnDomain(ctx context.Context, projectID, domain, afterID string, limit int) ([]Recipient, error) {
	return all[Recipient](ctx, r.db, `
		SELECT i.user_id, u.name, i.id AS identifier_id, i.address, i.domain, i.is_main,
			false AS by_it, COALESCE(d.tenant_id, '') AS controlled_by
		FROM identifiers AS i
		JOIN users AS u ON u.project_id = i.project_id AND u.id = i.user_id
		LEFT JOIN domains AS d
			ON d.project_id = i.project_id AND lower(d.domain) = i.domain AND d.status = 'verified'
		WHERE i.project_id = $1 AND i.domain = $2 AND i.kind = 'email' AND i.state IN ('active', 'suspended')
			AND i.use <> 'name' AND i.address <> '' AND i.id > $3
		ORDER BY i.id
		LIMIT $4`,
		projectID, domain, afterID, limit)
}

// TenantName returns a company's name as its people typed it, or its domain where it has no name, and empty for a
// company the project does not have.
func (r *Recipients) TenantName(ctx context.Context, projectID, tenantID string) (string, error) {
	name, err := one[string](ctx, r.db, `
		SELECT COALESCE(NULLIF(name, ''), primary_domain) FROM tenants WHERE project_id = $1 AND id = $2`,
		projectID, tenantID)
	if err != nil || name == nil {
		return "", err
	}
	return *name, nil
}

// RunBy returns the company that verified a domain, in lower case, and is empty where none did.
func (r *Recipients) RunBy(ctx context.Context, projectID, domain string) (string, error) {
	tenantID, err := one[string](ctx, r.db, `
		SELECT tenant_id FROM domains WHERE project_id = $1 AND lower(domain) = $2 AND status = 'verified'`,
		projectID, domain)
	if err != nil || tenantID == nil {
		return "", err
	}
	return *tenantID, nil
}

// LastSignIn returns when an account was last signed in to, or 0 for never and for an account that is gone.
func (r *Recipients) LastSignIn(ctx context.Context, projectID, userID string) (int64, error) {
	at, err := one[int64](ctx, r.db, `
		SELECT last_login_at_ms FROM users WHERE project_id = $1 AND id = $2`,
		projectID, userID)
	if err != nil || at == nil {
		return 0, err
	}
	return *at, nil
}
