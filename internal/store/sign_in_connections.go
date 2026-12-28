package store

import (
	"context"
	"encoding/json"

	"github.com/elloloop/identity/internal/identity"
)

// SignInConnections keeps companies' own identity providers.
//
// Table: sign_in_connections
type SignInConnections struct{ db *DB }

// NewSignInConnections returns the store of db.
func NewSignInConnections(db *DB) *SignInConnections { return &SignInConnections{db: db} }

// ByID returns one connection, or nil. It locks nothing: whoever writes takes Lock. By the primary key.
func (c *SignInConnections) ByID(ctx context.Context, id string) (*identity.SignInConnection, error) {
	return one[identity.SignInConnection](ctx, c.db, `
		SELECT `+columns[identity.SignInConnection]()+`
		FROM sign_in_connections
		WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id)
}

// Of returns every connection of a company, the oldest first: drafts, those that are on, and those that are off. No
// index has the ones that are off, as a project has few connections.
func (c *SignInConnections) Of(ctx context.Context, tenantID string) ([]identity.SignInConnection, error) {
	return all[identity.SignInConnection](ctx, c.db, `
		SELECT `+columns[identity.SignInConnection]()+`
		FROM sign_in_connections
		WHERE project_id = $1 AND tenant_id = $2
		ORDER BY created_at_ms, id`,
		identity.ProjectOf(ctx).ID, tenantID)
}

// Lock returns every connection of a company with their rows locked until the transaction ends, so that a draft is
// turned on, changed and removed by one call at a time. They are locked in the order of their ids, so two calls for one
// company never wait for each other. Outside a transaction it is an error, as nothing would be held.
//
// It locks only rows that exist. Two first drafts at the same moment are held apart by Add.
func (c *SignInConnections) Lock(ctx context.Context, tenantID string) ([]identity.SignInConnection, error) {
	if !Inside(ctx) {
		return nil, errNoTransaction
	}
	return all[identity.SignInConnection](ctx, c.db, `
		SELECT `+columns[identity.SignInConnection]()+`
		FROM sign_in_connections
		WHERE project_id = $1 AND tenant_id = $2
		ORDER BY id FOR UPDATE`,
		identity.ProjectOf(ctx).ID, tenantID)
}

// Add writes a new connection. It says false when the domain has one in that state already: the indexes
// sign_in_connections_one_on and sign_in_connections_one_draft let one that is on and one draft stand for a domain,
// whoever writes at the same moment.
func (c *SignInConnections) Add(ctx context.Context, row identity.SignInConnection) (bool, error) {
	added, err := insertNew(ctx, c.db, "sign_in_connections", "", row)
	return added > 0, err
}

// Change writes what may change of a connection, at the version the caller read, and gives it the next one. It says
// false when somebody changed it since, or when it is gone. A second one that is on for a domain is an error, and ends
// the transaction: whoever holds Lock sees it before. By the primary key.
func (c *SignInConnections) Change(ctx context.Context, row identity.SignInConnection, from int64) (bool, error) {
	tag, err := c.db.Exec(ctx, `
		UPDATE sign_in_connections SET name = $4, protocol = $5, settings = $6, secret_encrypted = $7, state = $8,
			makes_accounts = $9, replaces_id = $10, tried_at_ms = $11, tried_by = $12, trier_user_id = $13,
			version = version + 1
		WHERE project_id = $1 AND id = $2 AND version = $3`,
		identity.ProjectOf(ctx).ID, row.ID, from, row.Name, row.Protocol, row.Settings, row.SecretEncrypted, row.State,
		row.MakesAccounts, row.ReplacesID, row.TriedAtMs, row.TriedBy, row.TrierUserID)
	return tag.RowsAffected() > 0, err
}

// Delete removes a connection, and says whether it was there. By the primary key.
func (c *SignInConnections) Delete(ctx context.Context, id string) (bool, error) {
	tag, err := c.db.Exec(ctx, `DELETE FROM sign_in_connections WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, id)
	return tag.RowsAffected() > 0, err
}

// Used remembers that somebody signed in through a connection. It writes at most once in every everyMs, so that a
// company whose people all arrive at nine does not queue on one row. It is no change of the connection, so the version
// stays, and one that is gone is no error. By the primary key.
func (c *SignInConnections) Used(ctx context.Context, id string, nowMs, everyMs int64) error {
	_, err := c.db.Exec(ctx, `
		UPDATE sign_in_connections SET last_used_at_ms = $3
		WHERE project_id = $1 AND id = $2 AND last_used_at_ms < $4`,
		identity.ProjectOf(ctx).ID, id, nowMs, nowMs-everyMs)
	return err
}

// Keep writes what the server itself learned about a connection, such as new metadata or that it stopped working. It
// is no change anybody made, so the version stays, and a sign-in that is under way goes on. It says false when
// somebody changed the connection since. By the primary key.
func (c *SignInConnections) Keep(ctx context.Context, id string, version int64, settings json.RawMessage) (bool, error) {
	tag, err := c.db.Exec(ctx, `
		UPDATE sign_in_connections SET settings = $4
		WHERE project_id = $1 AND id = $2 AND version = $3`,
		identity.ProjectOf(ctx).ID, id, version, settings)
	return tag.RowsAffected() > 0, err
}

// On returns every connection of the project that is on, company by company, for the work by the clock. By
// sign_in_connections_one_on.
func (c *SignInConnections) On(ctx context.Context) ([]identity.SignInConnection, error) {
	return all[identity.SignInConnection](ctx, c.db, `
		SELECT `+columns[identity.SignInConnection]()+`
		FROM sign_in_connections
		WHERE project_id = $1 AND state = 'on'
		ORDER BY tenant_id, id`,
		identity.ProjectOf(ctx).ID)
}
