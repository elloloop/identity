package store

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// OIDCClients reads and writes the registrations of apps: the client each one is known by, its secret's digest, and
// where a browser may be sent back to. What makes a client an app people open is beside it, in Apps and AppLines.
//
// Table: oidc_clients
type OIDCClients struct{ db *DB }

// NewOIDCClients returns the store.
func NewOIDCClients(db *DB) *OIDCClients { return &OIDCClients{db: db} }

// The two types of a client. A confidential one holds a secret, and a public one cannot keep any.
const (
	ClientConfidential = "confidential"
	ClientPublic       = "public"
)

// OIDCClient is one registration. SecretHash is the SHA-256 of the secret in hex, and empty for a public client.
// Revision goes up with every change of the client, of the app beside it and of its lines of access.
type OIDCClient struct {
	ProjectID              string   `db:"project_id"`
	ID                     string   `db:"id"`
	Name                   string   `db:"name"`
	Type                   string   `db:"type"`
	SecretHash             string   `db:"secret_hash"`
	RedirectURIs           []string `db:"redirect_uris"`
	PostLogoutRedirectURIs []string `db:"post_logout_redirect_uris"`
	Scopes                 []string `db:"scopes"`
	RequirePKCE            bool     `db:"require_pkce"`
	RequireConsent         bool     `db:"require_consent"`
	AccessTokenSeconds     int64    `db:"access_token_seconds"`
	IDTokenSeconds         int64    `db:"id_token_seconds"`
	Disabled               bool     `db:"disabled"`
	Revision               int64    `db:"revision"`
	CreatedAtMs            int64    `db:"created_at_ms"`
	UpdatedAtMs            int64    `db:"updated_at_ms"`
	SecretRotatedAtMs      int64    `db:"secret_rotated_at_ms"`
}

// Confidential says whether the client holds a secret.
func (c OIDCClient) Confidential() bool { return c.Type == ClientConfidential }

// Get returns a client, or nil when there is none.
func (c *OIDCClients) Get(ctx context.Context, id string) (*OIDCClient, error) {
	return c.byID(ctx, id, "")
}

// Hold returns a client and keeps it from changing until the transaction ends, or nil when there is none. Openings of
// one app hold it together and do not wait for each other. Whoever changes the app waits for them.
func (c *OIDCClients) Hold(ctx context.Context, id string) (*OIDCClient, error) {
	return c.byID(ctx, id, " FOR SHARE")
}

// Lock returns a client with its row locked for writing until the transaction ends, or nil when there is none.
func (c *OIDCClients) Lock(ctx context.Context, id string) (*OIDCClient, error) {
	return c.byID(ctx, id, " FOR UPDATE")
}

func (c *OIDCClients) byID(ctx context.Context, id, lock string) (*OIDCClient, error) {
	return one[OIDCClient](ctx, c.db, `
		SELECT `+columns[OIDCClient]()+` FROM oidc_clients WHERE project_id = $1 AND id = $2`+lock,
		identity.ProjectOf(ctx).ID, id)
}

// ownClient is true of a client c that is the project's own: a company's has an app beside it that names the company.
const ownClient = `NOT EXISTS (
	SELECT 1 FROM apps a WHERE a.project_id = c.project_id AND a.client_id = c.id AND a.tenant_id <> '')`

// Page returns the project's own clients in the order of their ids, after one of them. A company's app is never here.
func (c *OIDCClients) Page(ctx context.Context, afterID string, limit int) ([]OIDCClient, error) {
	return all[OIDCClient](ctx, c.db, `
		SELECT `+columns[OIDCClient]("c")+` FROM oidc_clients c
		WHERE c.project_id = $1 AND c.id > $2 AND `+ownClient+`
		ORDER BY c.id LIMIT $3`, identity.ProjectOf(ctx).ID, afterID, limit)
}

// Some returns those of the clients that exist, in the order of their ids.
func (c *OIDCClients) Some(ctx context.Context, ids []string) ([]OIDCClient, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	return all[OIDCClient](ctx, c.db, `
		SELECT `+columns[OIDCClient]()+` FROM oidc_clients WHERE project_id = $1 AND id = ANY($2) ORDER BY id`,
		identity.ProjectOf(ctx).ID, ids)
}

// InsertWithin writes a new client of the project's own, and says false where the project has as many as it may.
//
// Until the transaction ends nobody else adds one to the project, so of two at once for the last place the second
// counts the first. Outside a transaction it is an error.
func (c *OIDCClients) InsertWithin(ctx context.Context, row OIDCClient, most int) (bool, error) {
	projectID := identity.ProjectOf(ctx).ID
	// The lock is a statement of its own. One that took it and counted would count what was there before it waited.
	if err := hold(ctx, c.db, "own_apps|"+projectID); err != nil {
		return false, err
	}
	var there int
	err := c.db.QueryRow(ctx, `SELECT count(*) FROM oidc_clients c WHERE c.project_id = $1 AND `+ownClient, projectID).Scan(&there)
	if err != nil || there >= most {
		return false, err
	}
	if err := c.Insert(ctx, row); err != nil {
		return false, err
	}
	return true, nil
}

// Insert writes a new client. The caller holds what bounds their number.
func (c *OIDCClients) Insert(ctx context.Context, row OIDCClient) error {
	return insert(ctx, c.db, "oidc_clients", row)
}

// Change writes a client over the revision that was read, which makes it the next one, and says whether it was still
// that one. Type, id and creation stay as they are.
func (c *OIDCClients) Change(ctx context.Context, row OIDCClient, was int64) (bool, error) {
	tag, err := c.db.Exec(ctx, `
		UPDATE oidc_clients
		SET name = $4, redirect_uris = $5, post_logout_redirect_uris = $6, scopes = $7, require_pkce = $8,
			require_consent = $9, access_token_seconds = $10, id_token_seconds = $11, disabled = $12, secret_hash = $13,
			secret_rotated_at_ms = $14, updated_at_ms = $15, revision = revision + 1
		WHERE project_id = $1 AND id = $2 AND revision = $3`,
		identity.ProjectOf(ctx).ID, row.ID, was,
		row.Name, clientList(row.RedirectURIs), clientList(row.PostLogoutRedirectURIs), clientList(row.Scopes), row.RequirePKCE,
		row.RequireConsent, row.AccessTokenSeconds, row.IDTokenSeconds, row.Disabled, row.SecretHash,
		row.SecretRotatedAtMs, row.UpdatedAtMs)
	return tag.RowsAffected() == 1, err
}

// clientList is a list as its column takes it: none is an empty one and not null.
func clientList(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// Delete deletes a client with its app, its lines, what people agreed to and its requests, and says whether it was
// there. All of them go by their foreign keys. Its app sessions stay, as their app is still to be told.
func (c *OIDCClients) Delete(ctx context.Context, id string) (bool, error) {
	tag, err := c.db.Exec(ctx, `DELETE FROM oidc_clients WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id)
	return tag.RowsAffected() == 1, err
}
