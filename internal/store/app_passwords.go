package store

import (
	"context"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// AppPasswords reads and writes app_passwords. Only a digest of each is kept. One that ended keeps its row for as long
// as the account has one, because a program that was not told goes on sending it.
type AppPasswords struct{ db *DB }

// NewAppPasswords returns the store of db.
func NewAppPasswords(db *DB) *AppPasswords { return &AppPasswords{db: db} }

// AppPasswordFor is an app password with the address it goes with now: that of its identifier, or the one the project
// issued the account where it has none. Address is empty where the project keeps no address.
type AppPasswordFor struct {
	identity.AppPassword
	Address string `db:"address"`
}

// listedAppPassword is the columns of a list of app passwords p. Its digest is not among them, as a list has no use for it.
var listedAppPassword = strings.Replace(columns[identity.AppPassword]("p"), "p.secret_sha256", "NULL::bytea AS secret_sha256", 1)

// Insert keeps a new app password. The caller holds the account's row, and read under it that the address is the
// account's.
func (a *AppPasswords) Insert(ctx context.Context, row identity.AppPassword) error {
	return insert(ctx, a.db, "app_passwords", row)
}

// CountLive says how many app passwords of an account work. By the index app_passwords_by_user. The caller holds the
// account's row, so two made at once are counted one after the other.
func (a *AppPasswords) CountLive(ctx context.Context, userID string) (int, error) {
	live, err := one[int](ctx, a.db, `
		SELECT count(*) FROM app_passwords WHERE project_id = $1 AND user_id = $2 AND ended_at_ms = 0`,
		identity.ProjectOf(ctx).ID, userID)
	if err != nil {
		return 0, err
	}
	return *live, nil
}

// Live returns the app passwords of an account that work, the newest first, without their digests. By the index
// app_passwords_by_user.
func (a *AppPasswords) Live(ctx context.Context, userID string) ([]AppPasswordFor, error) {
	return all[AppPasswordFor](ctx, a.db, `
		SELECT `+listedAppPassword+`,
			CASE WHEN p.identifier_id = '' THEN u.account_address ELSE COALESCE(i.address, '') END AS address
		FROM app_passwords AS p
		JOIN users AS u ON u.project_id = $1 AND u.id = p.user_id
		LEFT JOIN identifiers AS i ON i.project_id = $1 AND i.id = p.identifier_id
		WHERE p.project_id = $1 AND p.user_id = $2 AND p.ended_at_ms = 0
		ORDER BY p.created_at_ms DESC, p.id`, identity.ProjectOf(ctx).ID, userID)
}

// Revoke ends one app password of an account, and returns it as it is then, or nil where the account never had it.
// Ended already, it keeps the time it ended at.
func (a *AppPasswords) Revoke(ctx context.Context, userID, id string, atMs int64) (*identity.AppPassword, error) {
	return one[identity.AppPassword](ctx, a.db, `
		UPDATE app_passwords SET ended_at_ms = CASE WHEN ended_at_ms = 0 THEN $4 ELSE ended_at_ms END
		WHERE project_id = $1 AND user_id = $2 AND id = $3
		RETURNING `+columns[identity.AppPassword](), identity.ProjectOf(ctx).ID, userID, id, atMs)
}

// EndOf ends the app passwords of one identifier, and says how many. By the index app_passwords_live. An empty id is no
// identifier, and ends none.
func (a *AppPasswords) EndOf(ctx context.Context, identifierID string, atMs int64) (int, error) {
	return a.end(ctx, `
		UPDATE app_passwords SET ended_at_ms = $3
		WHERE project_id = $1 AND identifier_id = $2 AND identifier_id <> '' AND ended_at_ms = 0`, identifierID, atMs)
}

// EndOn ends the app passwords of every address on the domains a company verified, whoever has it, and says how many. By
// the indexes identifiers_by_domain and app_passwords_live. The caller holds the company's rule, and one is made only
// under the same rule, so none is made between this and the end of the transaction.
func (a *AppPasswords) EndOn(ctx context.Context, tenantID string, atMs int64) (int, error) {
	return a.end(ctx, `
		WITH theirs AS (
			SELECT lower(domain) AS domain FROM domains WHERE project_id = $1 AND tenant_id = $2 AND status = 'verified'
		), due AS (
			SELECT p.id
			FROM identifiers AS i
			JOIN app_passwords AS p ON p.project_id = $1 AND p.identifier_id = i.id AND p.ended_at_ms = 0
			WHERE i.project_id = $1 AND i.domain <> '' AND i.domain IN (SELECT domain FROM theirs)
			UNION ALL
			SELECT p.id
			FROM app_passwords AS p
			JOIN users AS u ON u.project_id = $1 AND u.id = p.user_id
			WHERE p.project_id = $1 AND p.identifier_id = '' AND p.ended_at_ms = 0
				AND split_part(u.account_address, '@', 2) IN (SELECT domain FROM theirs)
		)
		UPDATE app_passwords SET ended_at_ms = $3
		WHERE project_id = $1 AND ended_at_ms = 0 AND id IN (SELECT id FROM due)`, tenantID, atMs)
}

// EndIssued ends the app passwords of an account that go with the address the project issued it, and says how many.
func (a *AppPasswords) EndIssued(ctx context.Context, userID string, atMs int64) (int, error) {
	return a.end(ctx, `
		UPDATE app_passwords SET ended_at_ms = $3
		WHERE project_id = $1 AND user_id = $2 AND identifier_id = '' AND ended_at_ms = 0`, userID, atMs)
}

// Move gives the app passwords of an account to another, those that ended included. They go on working for the address
// they go with, so no program has to be set up again. The caller has ended those of an issued address that is given up
// (EndIssued), because without an identifier they would now stand for the address of the other account.
func (a *AppPasswords) Move(ctx context.Context, fromUserID, toUserID string) error {
	_, err := a.db.Exec(ctx, `
		UPDATE app_passwords SET user_id = $3 WHERE project_id = $1 AND user_id = $2`,
		identity.ProjectOf(ctx).ID, fromUserID, toUserID)
	return err
}

// end runs a statement that ends app passwords, with the project, whose they are and the time as its arguments, and says
// how many it ended.
func (a *AppPasswords) end(ctx context.Context, sql, whose string, atMs int64) (int, error) {
	tag, err := a.db.Exec(ctx, sql, identity.ProjectOf(ctx).ID, whose, atMs)
	return int(tag.RowsAffected()), err
}

// MoveTo gives the app passwords of one identifier to another of the same account, those that ended included. One whose
// account is not that of the other identifier stays where it is.
func (a *AppPasswords) MoveTo(ctx context.Context, fromIdentifierID, toIdentifierID string) error {
	_, err := a.db.Exec(ctx, `
		UPDATE app_passwords AS p SET identifier_id = i.id
		FROM identifiers AS i
		WHERE p.project_id = $1 AND p.identifier_id = $2 AND $2 <> ''
			AND i.project_id = $1 AND i.id = $3 AND i.user_id = p.user_id`,
		identity.ProjectOf(ctx).ID, fromIdentifierID, toIdentifierID)
	return err
}

// mailByDigest is the statement of ByDigest. An account has few app passwords, so the index
// app_passwords_by_user finds them and none holds a digest.
var mailByDigest = `
	SELECT ` + columns[identity.AppPassword]() + `
	FROM app_passwords WHERE project_id = $1 AND user_id = $2 AND secret_sha256 = $3
	ORDER BY ended_at_ms = 0 DESC, id LIMIT 1`

// ByDigest returns the app password of an account that has a digest, one that ended included, or nil. An empty user id is
// asked for like any other and finds none, so that an address nobody has takes the same reads.
func (a *AppPasswords) ByDigest(ctx context.Context, userID string, digest []byte) (*identity.AppPassword, error) {
	return one[identity.AppPassword](ctx, a.db, mailByDigest, identity.ProjectOf(ctx).ID, userID, digest)
}

// MailHolder is whoever has an address a mail program signs in with, as far as the answer to it hangs on them.
// IdentifierID is empty where it is the address the project issued the account. Place is the person's place in the
// company asked about: its status, or empty where they have none, its end has come or the company is not open, as one
// that was suspended is not. PasswordOf is the company the account's password counts as the way of, or empty.
type MailHolder struct {
	UserID        string `db:"user_id"`
	IdentifierID  string `db:"identifier_id"`
	Kind          string `db:"identity_kind"`
	Status        string `db:"status"`
	LockedUntilMs int64  `db:"locked_until_ms"`
	PasswordHash  string `db:"password_hash"`
	ChangeFirst   bool   `db:"password_change_required"`
	Place         string `db:"place"`
	PasswordOf    string `db:"password_of"`
}

// mailHolder is the statement of Holder. The indexes identifiers_one_holder and users_project_account_address_uidx
// find the account, and the keys of the other tables the rest.
const mailHolder = `
	SELECT h.user_id, h.identifier_id, u.identity_kind, u.status, u.locked_until_ms, u.password_hash,
		u.password_change_required,
		COALESCE((SELECT m.status FROM tenant_memberships AS m
			JOIN tenants AS t ON t.project_id = $1::text AND t.id = m.tenant_id AND t.status = 'claimed'
			WHERE $4::text <> '' AND m.project_id = $1::text AND m.tenant_id = $4::text AND m.user_id = h.user_id
				AND (m.ends_at_ms = 0 OR m.ends_at_ms > $5::bigint)
		), '') AS place,
		COALESCE((SELECT c.tenant_id FROM credentials_under_tenant AS c
			WHERE c.project_id = $1::text AND c.user_id = h.user_id AND c.kind = 'password' AND c.credential_id = ''
		), '') AS password_of
	FROM (
		SELECT i.user_id, i.id AS identifier_id, array_position($2::text[], i.value) AS nth
		FROM identifiers AS i
		WHERE i.project_id = $1::text AND i.kind = 'email' AND i.source = '' AND i.value = ANY($2::text[])
			AND i.state = 'active' AND i.use = 'sign_in'
			AND (i.proved_at_ms > 0 OR (i.offered_by_tenant_id <> '' AND i.offered_by_tenant_id = $4::text))
		UNION ALL
		SELECT a.id, '', NULL
		FROM users AS a
		WHERE a.project_id = $1::text AND a.account_address = $3::text AND a.account_address <> ''
		ORDER BY nth NULLS LAST LIMIT 1
	) AS h
	JOIN users AS u ON u.project_id = $1::text AND u.id = h.user_id`

// Holder returns who has an address now, or nil. values are the forms the project keeps the address in, and issued is
// the address as one the project issues, or empty. One that is an identifier comes before one that was issued. An account
// that is closed or merged is returned with its status, and the caller refuses it as it refuses nobody.
//
// An identifier counts where it stands (identity.Identifier.Stands). tenantID is the company that has the address's
// domain, or empty.
//
// It is one statement, as a mail service asks for every sign-in of every mail program.
func (a *AppPasswords) Holder(ctx context.Context, values []string, issued, tenantID string, nowMs int64) (*MailHolder, error) {
	return one[MailHolder](ctx, a.db, mailHolder, identity.ProjectOf(ctx).ID, values, issued, tenantID, nowMs)
}

// mailUsed is the statement of Used, by the primary key.
const mailUsed = `
	UPDATE app_passwords SET last_used_at_ms = $3
	WHERE project_id = $1 AND id = $2 AND last_used_at_ms <= $4 AND ended_at_ms = 0`

// Used says that an app password worked at atMs, unless that was written after notSinceMs. A mail program signs in
// every few minutes, and a list needs only to know about when.
func (a *AppPasswords) Used(ctx context.Context, id string, atMs, notSinceMs int64) error {
	_, err := a.db.Exec(ctx, mailUsed, identity.ProjectOf(ctx).ID, id, atMs, notSinceMs)
	return err
}
