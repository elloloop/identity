package store

import (
	"context"
	"errors"
	"strings"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// TenantInvitations reads and writes tenant_invitations: a place in a company offered to an address, and the link or
// the code that sets up an account a company made.
//
// Its addresses are kept as emailaddr.Canonicalize gives them, so a mailbox is one address however it was typed.
type TenantInvitations struct{ db *DB }

// NewTenantInvitations returns the store.
func NewTenantInvitations(db *DB) *TenantInvitations { return &TenantInvitations{db: db} }

// InvitationCounts is how many invitations went out within a time, and when the last one went to the same address from
// the same company.
type InvitationCounts struct {
	OfTenant   int   `db:"of_tenant"`
	OfInviter  int   `db:"of_inviter"`
	ToMailbox  int   `db:"to_mailbox"`
	LastToSame int64 `db:"last_to_same"`
}

// errNoSetupNamed is what a caller hears who names no account to end the set-ups of. Every ordinary invitation has none
// either, so it would else end all of them.
var errNoSetupNamed = errors.New("store: whose set-up is not said")

// wentTo is the mailbox the mail of an invitation went to: of a set-up link that is not the account's own address. The
// index tenant_invitations_by_mailbox is on it.
const wentTo = `lower(coalesce(nullif(delivery_email, ''), email))`

// HoldMailbox makes calls that invite one address wait for each other until the transaction ends. Companies that invite
// the same person share no row, so nothing else would make their count right. It is taken after the account and the
// company, last in the order of locks.
func (t *TenantInvitations) HoldMailbox(ctx context.Context, projectID, address string) error {
	return hold(ctx, t.db, "invite:"+projectID+":"+strings.ToLower(address))
}

// Insert adds an invitation. A second open one for the same company and address, or for the same account to set up,
// is an error: the caller revoked the first in the same transaction, with the company locked.
func (t *TenantInvitations) Insert(ctx context.Context, row identity.TenantInvitation) error {
	return insert(ctx, t.db, "tenant_invitations", row)
}

// ByToken returns the invitation the digest of a link's token names, whatever became of it, or nil. It never returns
// one whose code was handed over: that one is found by the account's name only, so a code alone finds nothing.
func (t *TenantInvitations) ByToken(ctx context.Context, projectID, tokenHash string) (*identity.TenantInvitation, error) {
	return one[identity.TenantInvitation](ctx, t.db, `SELECT `+columns[identity.TenantInvitation]()+`
		FROM tenant_invitations WHERE project_id = $1 AND token_hash = $2 AND NOT handed_over`, projectID, tokenHash)
}

// Get returns an invitation by its id, or nil. Its company never changes, so a caller reads it to know which rows to lock
// before it locks this one.
func (t *TenantInvitations) Get(ctx context.Context, projectID, id string) (*identity.TenantInvitation, error) {
	return one[identity.TenantInvitation](ctx, t.db, `SELECT `+columns[identity.TenantInvitation]()+`
		FROM tenant_invitations WHERE project_id = $1 AND id = $2`, projectID, id)
}

// Lock returns an invitation with its row locked until the transaction ends, or nil. Outside a transaction it is an
// error, as nothing would be held.
func (t *TenantInvitations) Lock(ctx context.Context, projectID, id string) (*identity.TenantInvitation, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return one[identity.TenantInvitation](ctx, t.db, `SELECT `+columns[identity.TenantInvitation]()+`
		FROM tenant_invitations WHERE project_id = $1 AND id = $2 FOR UPDATE`, projectID, id)
}

// List returns every invitation of a company, the newest first.
func (t *TenantInvitations) List(ctx context.Context, projectID, tenantID string) ([]identity.TenantInvitation, error) {
	return all[identity.TenantInvitation](ctx, t.db, `SELECT `+columns[identity.TenantInvitation]()+`
		FROM tenant_invitations WHERE project_id = $1 AND tenant_id = $2
		ORDER BY created_at_ms DESC, id DESC`, projectID, tenantID)
}

// Counts says how many invitations went out after a moment from one company, from one inviter over all companies, and
// to one mailbox from all companies, and when the last went from this company to this mailbox, however long ago.
//
// A mailbox is where the mail went, so a set-up link counts for whoever got it, and a code that was handed over for
// nobody. The caller holds the company, the inviter's account and the mailbox, so no invitation it should count is
// being written. Each count has an index of its own.
func (t *TenantInvitations) Counts(ctx context.Context, projectID, tenantID, invitedBy, mailbox string, sinceMs int64) (InvitationCounts, error) {
	counts, err := one[InvitationCounts](ctx, t.db, `SELECT
		(SELECT count(*) FROM tenant_invitations
			WHERE project_id = $1 AND tenant_id = $2 AND created_at_ms > $5) AS of_tenant,
		(SELECT count(*) FROM tenant_invitations
			WHERE project_id = $1 AND invited_by = $3 AND $3 <> '' AND created_at_ms > $5) AS of_inviter,
		(SELECT count(*) FROM tenant_invitations
			WHERE project_id = $1 AND `+wentTo+` = $4 AND $4 <> '' AND NOT handed_over AND created_at_ms > $5) AS to_mailbox,
		(SELECT coalesce(max(created_at_ms), 0) FROM tenant_invitations
			WHERE project_id = $1 AND `+wentTo+` = $4 AND $4 <> '' AND NOT handed_over AND tenant_id = $2) AS last_to_same`,
		projectID, tenantID, invitedBy, strings.ToLower(mailbox), sinceMs)
	if err != nil {
		return InvitationCounts{}, err
	}
	return *counts, nil
}

// Waits says whether a company would let the reader of an address in now: an invitation that is pending and not
// expired, from an inviter who can still give it, to a company that did not make itself. A company somebody made by
// themselves cannot open a project that lets in only the invited.
//
// An invitation of a company's directory stands for the company, so nobody's place is asked for it.
func (t *TenantInvitations) Waits(ctx context.Context, projectID, address string, nowMs int64) (bool, error) {
	waits, err := one[bool](ctx, t.db, `SELECT EXISTS (
		SELECT 1 FROM tenant_invitations i
		JOIN tenants t ON t.project_id = i.project_id AND t.id = i.tenant_id
		LEFT JOIN tenant_memberships m ON m.project_id = i.project_id AND m.tenant_id = i.tenant_id AND m.user_id = i.invited_by
		LEFT JOIN users u ON u.project_id = i.project_id AND u.id = i.invited_by
		WHERE i.project_id = $1 AND lower(i.email) = $2 AND i.status = 'pending' AND i.expires_at_ms > $3 AND i.user_id = ''
			AND t.status IN ('latent', 'claimed') AND t.created_by = ''
			AND (i.invited_by = 'directory' OR (
				m.status = 'active' AND m.role IN ('owner', 'admin') AND (m.ends_at_ms = 0 OR m.ends_at_ms > $3)
				AND u.status = ANY($4))))`,
		projectID, strings.ToLower(address), nowMs, []string{identity.StatusActive, identity.StatusPendingDeletion})
	if err != nil {
		return false, err
	}
	return *waits, nil
}

// Open returns a company's invitation to an address that can be accepted now, or nil. The link that sets up an account
// with that address is none. tenant_invitations_one_open_address makes it one at most. The caller has locked the
// company, so what it reads stays true until its transaction ends.
func (t *TenantInvitations) Open(ctx context.Context, projectID, tenantID, address string, nowMs int64) (*identity.TenantInvitation, error) {
	return one[identity.TenantInvitation](ctx, t.db, `SELECT `+columns[identity.TenantInvitation]()+`
		FROM tenant_invitations
		WHERE project_id = $1 AND tenant_id = $2 AND lower(email COLLATE "C") = $3 AND user_id = '' AND status = 'pending'
			AND expires_at_ms > $4`, projectID, tenantID, strings.ToLower(address), nowMs)
}

// Finish moves an open invitation to accepted, revoked or expired, and says false where it was not open any more. Of
// two calls at the same moment one is told true.
func (t *TenantInvitations) Finish(ctx context.Context, projectID, id, to string, atMs int64) (bool, error) {
	tag, err := t.db.Exec(ctx, `
		UPDATE tenant_invitations
		SET status = $3::text, accepted_at_ms = CASE WHEN $3::text = 'accepted' THEN $4::bigint ELSE 0 END
		WHERE project_id = $1 AND id = $2 AND status = 'pending'`, projectID, id, to, atMs)
	return tag.RowsAffected() == 1, err
}

// RevokeOpen revokes a company's open invitation to an address, as a new one takes its place, and says whether there
// was one. The link that sets up an account with that address stays. The caller has locked the company.
func (t *TenantInvitations) RevokeOpen(ctx context.Context, projectID, tenantID, address string) (bool, error) {
	tag, err := t.db.Exec(ctx, `
		UPDATE tenant_invitations SET status = 'revoked'
		WHERE project_id = $1 AND tenant_id = $2 AND lower(email COLLATE "C") = $3 AND user_id = '' AND status = 'pending'`,
		projectID, tenantID, strings.ToLower(address))
	return tag.RowsAffected() == 1, err
}

// RevokeTo revokes every open invitation to addresses, of every company, and says how many. Whoever reads the address
// next must not be let in by an invitation meant for somebody else. A set-up link that went to one of them ends too.
//
// The addresses may come as somebody typed them, as an account keeps its own.
func (t *TenantInvitations) RevokeTo(ctx context.Context, projectID string, addresses []string) (int, error) {
	mailboxes := canonicalized(addresses)
	if len(mailboxes) == 0 {
		return 0, nil
	}
	tag, err := t.db.Exec(ctx, `
		UPDATE tenant_invitations SET status = 'revoked'
		WHERE project_id = $1 AND status = 'pending'
			AND (lower(email) = ANY($2) OR (delivery_email <> '' AND lower(delivery_email) = ANY($2)))`,
		projectID, mailboxes)
	return int(tag.RowsAffected()), err
}

// RevokeOwnTo revokes a company's own open invitations to addresses it lets nobody have, and says how many. Those of
// other companies stay: they learn nothing of it. A set-up link that went to one of them ends too.
func (t *TenantInvitations) RevokeOwnTo(ctx context.Context, projectID, tenantID string, addresses []string) (int, error) {
	mailboxes := canonicalized(addresses)
	if len(mailboxes) == 0 {
		return 0, nil
	}
	tag, err := t.db.Exec(ctx, `
		UPDATE tenant_invitations SET status = 'revoked'
		WHERE project_id = $1 AND tenant_id = $2 AND status = 'pending'
			AND (lower(email) = ANY($3) OR (delivery_email <> '' AND lower(delivery_email) = ANY($3)))`,
		projectID, tenantID, mailboxes)
	return int(tag.RowsAffected()), err
}

// canonicalized returns addresses as an invitation keeps them, without what is none.
func canonicalized(addresses []string) []string {
	mailboxes := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if mailbox := emailaddr.Canonicalize(address); mailbox != "" {
			mailboxes = append(mailboxes, mailbox)
		}
	}
	return mailboxes
}

// RevokeOn revokes a company's open invitations to addresses on a domain it gives up, and says how many. Whoever has the
// domain next gives the same addresses to others, and nobody there is let in by an invitation meant for who had them
// before. A set-up link that went to such an address ends too. The caller has locked the company.
func (t *TenantInvitations) RevokeOn(ctx context.Context, projectID, tenantID, domain string) (int, error) {
	end := "@" + emailaddr.CanonicalizeDomain(domain)
	tag, err := t.db.Exec(ctx, `
		UPDATE tenant_invitations SET status = 'revoked'
		WHERE project_id = $1 AND tenant_id = $2 AND status = 'pending'
			AND (right(lower(email), length($3::text)) = $3 OR right(lower(delivery_email), length($3::text)) = $3)`,
		projectID, tenantID, end)
	return int(tag.RowsAffected()), err
}

// RevokeSetups revokes every open set-up link and code of an account, and says how many.
func (t *TenantInvitations) RevokeSetups(ctx context.Context, projectID, userID string) (int, error) {
	if userID == "" {
		return 0, errNoSetupNamed
	}
	tag, err := t.db.Exec(ctx, `
		UPDATE tenant_invitations SET status = 'revoked'
		WHERE project_id = $1 AND user_id = $2 AND user_id <> '' AND status = 'pending'`, projectID, userID)
	return int(tag.RowsAffected()), err
}

// AcceptSetup moves the open set-up link or code of an account to accepted, as its holder set the account up another
// way, and returns its id, or an empty one where none was open. tenant_invitations_one_open_account makes it one at
// most.
func (t *TenantInvitations) AcceptSetup(ctx context.Context, projectID, userID string, atMs int64) (id string, err error) {
	if userID == "" {
		return "", errNoSetupNamed
	}
	accepted, err := one[string](ctx, t.db, `
		UPDATE tenant_invitations SET status = 'accepted', accepted_at_ms = $3
		WHERE project_id = $1 AND user_id = $2 AND user_id <> '' AND status = 'pending' AND expires_at_ms > $3
		RETURNING id`, projectID, userID, atMs)
	if err != nil || accepted == nil {
		return "", err
	}
	return *accepted, nil
}

// OpenCode returns the one open set-up code of an account with its row locked until the transaction ends, or nil.
// tenant_invitations_one_open_account makes it one at most. Outside a transaction it is an error, as nothing would be
// held.
func (t *TenantInvitations) OpenCode(ctx context.Context, projectID, userID string, nowMs int64) (*identity.TenantInvitation, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return one[identity.TenantInvitation](ctx, t.db, `SELECT `+columns[identity.TenantInvitation]()+`
		FROM tenant_invitations
		WHERE project_id = $1 AND user_id = $2 AND user_id <> '' AND handed_over AND status = 'pending' AND expires_at_ms > $3
		FOR UPDATE`, projectID, userID, nowMs)
}

// WrongCode counts a wrong code typed for a set-up, and revokes it at the last one allowed. It says whether the code
// still stands. One statement does both, so guesses at the same moment are all counted.
func (t *TenantInvitations) WrongCode(ctx context.Context, projectID, id string, limit int) (bool, error) {
	stands, err := one[bool](ctx, t.db, `
		UPDATE tenant_invitations SET wrong_codes = wrong_codes + 1,
			status = CASE WHEN wrong_codes + 1 >= $3 THEN 'revoked' ELSE status END
		WHERE project_id = $1 AND id = $2 AND status = 'pending'
		RETURNING status = 'pending'`, projectID, id, limit)
	if err != nil || stands == nil {
		return false, err
	}
	return *stands, nil
}
