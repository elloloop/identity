package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// OIDCConsents keeps what people agreed that an app may read of them.
//
// Table: oidc_consents
type OIDCConsents struct{ db *DB }

// NewOIDCConsents returns the store.
func NewOIDCConsents(db *DB) *OIDCConsents { return &OIDCConsents{db: db} }

// OIDCConsent is one person's word to one app. It is about the app as it was at ClientRevision, and about Scopes.
type OIDCConsent struct {
	ProjectID      string   `db:"project_id"`
	UserID         string   `db:"user_id"`
	ClientID       string   `db:"client_id"`
	ClientRevision int64    `db:"client_revision"`
	Scopes         []string `db:"scopes"`
	GrantedAtMs    int64    `db:"granted_at_ms"`
}

// Get returns what a person agreed to for an app, or nil. By the primary key.
func (c *OIDCConsents) Get(ctx context.Context, userID, clientID string) (*OIDCConsent, error) {
	return one[OIDCConsent](ctx, c.db, `
		SELECT `+columns[OIDCConsent]()+` FROM oidc_consents WHERE project_id = $1 AND user_id = $2 AND client_id = $3`,
		identity.ProjectOf(ctx).ID, userID, clientID)
}

// Put keeps what a person agrees to now, in place of what they agreed to before. What they agreed to for a later
// revision of the app stays, so a slow answer never puts an older one back.
func (c *OIDCConsents) Put(ctx context.Context, row OIDCConsent) error {
	sql, args := insertion("oidc_consents", row)
	_, err := c.db.Exec(ctx, sql+`
		ON CONFLICT (project_id, user_id, client_id) DO UPDATE
		SET client_revision = EXCLUDED.client_revision, scopes = EXCLUDED.scopes, granted_at_ms = EXCLUDED.granted_at_ms
		WHERE oidc_consents.client_revision <= EXCLUDED.client_revision`, args...)
	return err
}

// DropGone deletes what accounts that no longer exist agreed to, and says how many rows went. By
// the primary key, and the unique index on accounts by project and id.
func (c *OIDCConsents) DropGone(ctx context.Context, limit int) (int, error) {
	tag, err := c.db.Exec(ctx, `
		WITH gone AS (
			SELECT user_id, client_id FROM oidc_consents c
			WHERE c.project_id = $1
				AND NOT EXISTS (SELECT 1 FROM users u WHERE u.project_id = $1 AND u.id = c.user_id)
			LIMIT $2 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM oidc_consents c USING gone
		WHERE c.project_id = $1 AND c.user_id = gone.user_id AND c.client_id = gone.client_id`,
		identity.ProjectOf(ctx).ID, limit)
	return int(tag.RowsAffected()), err
}
