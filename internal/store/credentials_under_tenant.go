package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// CredentialsUnderTenant reads and writes credentials_under_tenant: which passwords, passkeys, authenticators, sets of
// recovery codes, addresses and numbers count as a company's way, because they were added while only that company's
// ways could open the account.
type CredentialsUnderTenant struct{ db *DB }

// NewCredentialsUnderTenant returns the store of db.
func NewCredentialsUnderTenant(db *DB) *CredentialsUnderTenant {
	return &CredentialsUnderTenant{db: db}
}

// AccountCredential is one thing beside its names that an account can answer with. TenantID is the company whose way
// it counts as, or empty.
type AccountCredential struct {
	Kind         string `db:"kind"`
	CredentialID string `db:"credential_id"`
	TenantID     string `db:"tenant_id"`
}

// Credentials returns the password, the passkeys, the verified authenticator and the unused recovery codes an account
// has, each once, with the company it counts as. It is one statement, so what counts as a way in is never read half
// before and half after a change.
func (c *CredentialsUnderTenant) Credentials(ctx context.Context, userID string) ([]AccountCredential, error) {
	return all[AccountCredential](ctx, c.db, `
		SELECT has.kind, has.credential_id, COALESCE(marked.tenant_id, '') AS tenant_id
		FROM (
			SELECT 'password' AS kind, '' AS credential_id
			WHERE EXISTS (SELECT 1 FROM users WHERE project_id = $1 AND id = $2 AND password_hash <> '')
			UNION ALL
			SELECT 'passkey', credential_id FROM passkeys WHERE project_id = $1 AND user_id = $2
			UNION ALL
			SELECT 'authenticator', ''
			WHERE EXISTS (SELECT 1 FROM totp_secrets WHERE project_id = $1 AND user_id = $2 AND verified)
			UNION ALL
			SELECT 'recovery_codes', ''
			WHERE EXISTS (SELECT 1 FROM recovery_codes WHERE project_id = $1 AND user_id = $2 AND NOT used)
		) AS has
		LEFT JOIN credentials_under_tenant AS marked
			ON marked.project_id = $1 AND marked.user_id = $2
			AND marked.kind = has.kind AND marked.credential_id = has.credential_id
		ORDER BY has.kind, has.credential_id`,
		identity.ProjectOf(ctx).ID, userID)
}

// Of returns every mark of an account.
func (c *CredentialsUnderTenant) Of(ctx context.Context, userID string) ([]identity.CredentialUnderTenant, error) {
	return all[identity.CredentialUnderTenant](ctx, c.db, `
		SELECT `+columns[identity.CredentialUnderTenant]()+`
		FROM credentials_under_tenant
		WHERE project_id = $1 AND user_id = $2
		ORDER BY added_at_ms, kind, credential_id`,
		identity.ProjectOf(ctx).ID, userID)
}

// Set keeps that something counts as a company's way. Marked already, it is marked anew, and nobody asks to be let go
// by it any more.
func (c *CredentialsUnderTenant) Set(ctx context.Context, row identity.CredentialUnderTenant) error {
	sql, args := insertion("credentials_under_tenant", row)
	_, err := c.db.Exec(ctx, sql+`
		ON CONFLICT (project_id, user_id, kind, credential_id) DO UPDATE
		SET tenant_id = EXCLUDED.tenant_id, added_at_ms = EXCLUDED.added_at_ms, release_asked_at_ms = 0`, args...)
	return err
}

// Clear takes the mark off one thing: it is the person's own from then on. It says whether it had one.
func (c *CredentialsUnderTenant) Clear(ctx context.Context, userID, kind, credentialID string) (bool, error) {
	tag, err := c.db.Exec(ctx, `
		DELETE FROM credentials_under_tenant
		WHERE project_id = $1 AND user_id = $2 AND kind = $3 AND credential_id = $4`,
		identity.ProjectOf(ctx).ID, userID, kind, credentialID)
	return tag.RowsAffected() > 0, err
}

// ClearGone deletes the marks of an account on things it no longer has. Every change that ends one of them ends with
// it, so no mark outlives what it is on.
func (c *CredentialsUnderTenant) ClearGone(ctx context.Context, userID string) error {
	_, err := c.db.Exec(ctx, `
		DELETE FROM credentials_under_tenant AS marked
		WHERE marked.project_id = $1 AND marked.user_id = $2 AND NOT CASE marked.kind
			WHEN 'password' THEN EXISTS (
				SELECT 1 FROM users AS u WHERE u.project_id = $1 AND u.id = $2 AND u.password_hash <> '')
			WHEN 'passkey' THEN EXISTS (
				SELECT 1 FROM passkeys AS p
				WHERE p.project_id = $1 AND p.user_id = $2 AND p.credential_id = marked.credential_id)
			WHEN 'authenticator' THEN EXISTS (
				SELECT 1 FROM totp_secrets AS t WHERE t.project_id = $1 AND t.user_id = $2 AND t.verified)
			WHEN 'recovery_codes' THEN EXISTS (
				SELECT 1 FROM recovery_codes AS r WHERE r.project_id = $1 AND r.user_id = $2)
			WHEN 'identifier' THEN EXISTS (
				SELECT 1 FROM identifiers AS i
				WHERE i.project_id = $1 AND i.user_id = $2 AND i.id = marked.credential_id AND i.state <> 'taken_back')
		END`,
		identity.ProjectOf(ctx).ID, userID)
	return err
}

// AskRelease keeps when the holder of an account asked the company to let it go by one address, 0 to take the ask back.
// It says whether that address is marked as this company's. The company reads the row locked (Asks) when it says yes,
// so an ask that is taken back at the same moment is seen.
func (c *CredentialsUnderTenant) AskRelease(ctx context.Context, userID, identifierID, tenantID string, atMs int64) (bool, error) {
	tag, err := c.db.Exec(ctx, `
		UPDATE credentials_under_tenant SET release_asked_at_ms = $5
		WHERE project_id = $1 AND user_id = $2 AND kind = 'identifier' AND credential_id = $3 AND tenant_id = $4`,
		identity.ProjectOf(ctx).ID, userID, identifierID, tenantID, atMs)
	return tag.RowsAffected() > 0, err
}

// Asks returns the ids of an account's identifiers that ask a company to let the account go, locked until the
// transaction ends, the first ask first.
func (c *CredentialsUnderTenant) Asks(ctx context.Context, userID, tenantID string) ([]string, error) {
	return all[string](ctx, c.db, `
		SELECT credential_id
		FROM credentials_under_tenant
		WHERE project_id = $1 AND user_id = $2 AND tenant_id = $3 AND kind = 'identifier' AND release_asked_at_ms > 0
		ORDER BY release_asked_at_ms, credential_id
		FOR UPDATE`,
		identity.ProjectOf(ctx).ID, userID, tenantID)
}

// DeleteOf deletes the marks of an account, all of them or, where tenantID is given, one company's, and returns them.
func (c *CredentialsUnderTenant) DeleteOf(ctx context.Context, userID, tenantID string) ([]identity.CredentialUnderTenant, error) {
	return all[identity.CredentialUnderTenant](ctx, c.db, `
		DELETE FROM credentials_under_tenant
		WHERE project_id = $1 AND user_id = $2 AND ($3 = '' OR tenant_id = $3)
		RETURNING `+columns[identity.CredentialUnderTenant](),
		identity.ProjectOf(ctx).ID, userID, tenantID)
}
