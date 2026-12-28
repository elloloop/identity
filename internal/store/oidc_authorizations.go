package store

import (
	"context"
	"encoding/json"

	"github.com/elloloop/identity/internal/identity"
)

// OIDCAuthorizations reads and writes the requests of apps to let somebody in, from the moment a browser arrives until
// the last access token given for it is over.
//
// Table: oidc_authorizations
type OIDCAuthorizations struct{ db *DB }

// NewOIDCAuthorizations returns the store.
func NewOIDCAuthorizations(db *DB) *OIDCAuthorizations { return &OIDCAuthorizations{db: db} }

// The states of a request.
const (
	RequestPending  = "pending"
	RequestApproved = "approved"
	RequestDenied   = "denied"
)

// OIDCRequest is one request of an app. MaxAgeSec is -1 where the app named none. RequesterDigest says who asked, and
// is there only while the request waits. The digests are of the code and of the newest access token.
//
// SAML is set for the request of an app that speaks SAML, and holds what its answer must repeat. Such a request has no
// scopes, no challenge and no access token, and its code opens the page that hands the answer over.
//
// RefusedTo is the person the request was last refused to, so that a page that is read again writes no second line.
type OIDCRequest struct {
	ProjectID         string          `db:"project_id"`
	ID                string          `db:"id"`
	ClientID          string          `db:"client_id"`
	ClientRevision    int64           `db:"client_revision"`
	RedirectURI       string          `db:"redirect_uri"`
	State             string          `db:"state"`
	Nonce             string          `db:"nonce"`
	Challenge         string          `db:"challenge"`
	Scopes            []string        `db:"scopes"`
	MaxAgeSec         int64           `db:"max_age_sec"`
	ForceConsent      bool            `db:"force_consent"`
	CreatedAtMs       int64           `db:"created_at_ms"`
	ExpiresAtMs       int64           `db:"expires_at_ms"`
	Status            string          `db:"status"`
	UserID            string          `db:"user_id"`
	SessionID         string          `db:"session_id"`
	AMR               []string        `db:"amr"`
	AuthTimeSec       int64           `db:"auth_time_sec"`
	DecidedAtMs       int64           `db:"decided_at_ms"`
	CodeHash          string          `db:"code_hash"`
	CodeExpiresAtMs   int64           `db:"code_expires_at_ms"`
	CodeUsedAtMs      int64           `db:"code_used_at_ms"`
	AccessTokenHash   string          `db:"access_token_hash"`
	AccessExpiresAtMs int64           `db:"access_expires_at_ms"`
	RevokedAtMs       int64           `db:"revoked_at_ms"`
	RetainUntilMs     int64           `db:"retain_until_ms"`
	Revision          int64           `db:"revision"`
	RequesterDigest   string          `db:"requester_digest"`
	AppSessionID      string          `db:"app_session_id"`
	SAML              json.RawMessage `db:"saml"`
	RefusedTo         string          `db:"refused_to"`
}

// RequestLimits is how many requests may wait at once for one app, and of those from one network.
type RequestLimits struct {
	PerClient    int
	PerRequester int
}

// InsertWithin writes a new request, and says false where too many wait already.
//
// Until the transaction ends nobody else adds one for the same app, so of two at once for the last place the second
// counts the first. Outside a transaction it has one of its own. The indexes on requests that wait, by client and by
// client and requester, serve the counts.
func (a *OIDCAuthorizations) InsertWithin(ctx context.Context, row OIDCRequest, limits RequestLimits) (bool, error) {
	// A request that waits has no amr yet, and one of an app that speaks SAML has no scopes either.
	row.Scopes, row.AMR = clientList(row.Scopes), clientList(row.AMR)
	written := false
	err := a.db.InTx(ctx, func(ctx context.Context) error {
		written = false
		projectID := identity.ProjectOf(ctx).ID
		// The lock is a statement of its own. One that took it and counted would count what was there before it waited.
		if err := hold(ctx, a.db, "app_requests|"+projectID+"|"+row.ClientID); err != nil {
			return err
		}
		var ofClient, ofRequester int
		if err := a.db.QueryRow(ctx, `
			SELECT
				(SELECT count(*) FROM oidc_authorizations
					WHERE project_id = $1 AND client_id = $2 AND expires_at_ms > $4 AND status = 'pending' AND revoked_at_ms = 0),
				(SELECT count(*) FROM oidc_authorizations
					WHERE project_id = $1 AND client_id = $2 AND requester_digest = $3 AND expires_at_ms > $4
						AND status = 'pending' AND revoked_at_ms = 0)`,
			projectID, row.ClientID, row.RequesterDigest, row.CreatedAtMs).Scan(&ofClient, &ofRequester); err != nil {
			return err
		}
		if ofClient >= limits.PerClient || ofRequester >= limits.PerRequester {
			return nil
		}
		written = true
		return insert(ctx, a.db, "oidc_authorizations", row)
	})
	return written && err == nil, err
}

// Get returns a request, or nil when there is none. By the primary key.
func (a *OIDCAuthorizations) Get(ctx context.Context, id string) (*OIDCRequest, error) {
	return one[OIDCRequest](ctx, a.db, `
		SELECT `+columns[OIDCRequest]()+` FROM oidc_authorizations WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id)
}

// Decide writes who decided a waiting request and how, and says whether it still waited at the revision that was read.
// Of two decisions at once one is written, so a request gives one code. It forgets who asked. By the primary key.
func (a *OIDCAuthorizations) Decide(ctx context.Context, row OIDCRequest, was int64) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		UPDATE oidc_authorizations
		SET status = $4, user_id = $5, session_id = $6, amr = $7, auth_time_sec = $8, decided_at_ms = $9, code_hash = $10,
			code_expires_at_ms = $11, app_session_id = $12, retain_until_ms = $13, requester_digest = '',
			revision = revision + 1
		WHERE project_id = $1 AND id = $2 AND revision = $3 AND status = 'pending' AND revoked_at_ms = 0 AND expires_at_ms > $9`,
		identity.ProjectOf(ctx).ID, row.ID, was,
		row.Status, row.UserID, row.SessionID, clientList(row.AMR), row.AuthTimeSec, row.DecidedAtMs, row.CodeHash,
		row.CodeExpiresAtMs, row.AppSessionID, row.RetainUntilMs)
	return tag.RowsAffected() == 1, err
}

// SetRefused writes whom a waiting request was refused to, and says whether it is news. The revision stays, as the
// request goes on waiting: the person may sign in with another account on the same page. By the primary key.
func (a *OIDCAuthorizations) SetRefused(ctx context.Context, id, userID string) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		UPDATE oidc_authorizations SET refused_to = $3
		WHERE project_id = $1 AND id = $2 AND status = 'pending' AND refused_to <> $3`,
		identity.ProjectOf(ctx).ID, id, userID)
	return tag.RowsAffected() == 1, err
}

// ByCode returns the request a code was given for, spent or not, with its row locked until the transaction ends, or
// nil. The lock makes two trades of one code take turns. By the unique index on codes, which has no row without one, so
// an empty digest finds nothing.
func (a *OIDCAuthorizations) ByCode(ctx context.Context, codeHash string) (*OIDCRequest, error) {
	return one[OIDCRequest](ctx, a.db, `
		SELECT `+columns[OIDCRequest]()+` FROM oidc_authorizations
		WHERE project_id = $1 AND code_hash = $2 AND code_hash <> '' FOR UPDATE`, identity.ProjectOf(ctx).ID, codeHash)
}

// SpendCode marks a code used and keeps the access token given for it, and says whether it was unused. The digest is
// empty for an app that speaks SAML, which is given none, and for one that renews, whose access tokens stand with its
// renewal tokens. By the primary key.
func (a *OIDCAuthorizations) SpendCode(ctx context.Context, id string, usedAtMs int64, accessTokenHash string, accessExpiresAtMs int64) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		UPDATE oidc_authorizations SET code_used_at_ms = $3, access_token_hash = $4, access_expires_at_ms = $5
		WHERE project_id = $1 AND id = $2 AND code_used_at_ms = 0 AND revoked_at_ms = 0`,
		identity.ProjectOf(ctx).ID, id, usedAtMs, accessTokenHash, accessExpiresAtMs)
	return tag.RowsAffected() == 1, err
}

// ByAccessToken returns the request an access token was given for with its code, or nil where none has it. Whether it is over is the
// caller's to say. By the unique index on access tokens, which has no row without one, so an empty digest finds nothing.
func (a *OIDCAuthorizations) ByAccessToken(ctx context.Context, accessTokenHash string) (*OIDCRequest, error) {
	return one[OIDCRequest](ctx, a.db, `
		SELECT `+columns[OIDCRequest]()+` FROM oidc_authorizations
		WHERE project_id = $1 AND access_token_hash = $2 AND access_token_hash <> '' AND revoked_at_ms = 0`,
		identity.ProjectOf(ctx).ID, accessTokenHash)
}

// Revoke takes back what a request gave: its code and its access token. By the primary key.
func (a *OIDCAuthorizations) Revoke(ctx context.Context, id string, atMs int64) error {
	_, err := a.db.Exec(ctx, `
		UPDATE oidc_authorizations SET revoked_at_ms = $3 WHERE project_id = $1 AND id = $2 AND revoked_at_ms = 0`,
		identity.ProjectOf(ctx).ID, id, atMs)
	return err
}

// DropOld deletes requests nobody can use any more, the oldest first, and says how many. It passes over one that
// somebody is at. By the index on how long they are kept.
func (a *OIDCAuthorizations) DropOld(ctx context.Context, beforeMs int64, limit int) (int, error) {
	tag, err := a.db.Exec(ctx, `
		WITH old AS (
			SELECT id FROM oidc_authorizations WHERE project_id = $1 AND retain_until_ms < $2
			ORDER BY retain_until_ms, id LIMIT $3 FOR UPDATE SKIP LOCKED
		)
		DELETE FROM oidc_authorizations a USING old WHERE a.project_id = $1 AND a.id = old.id`,
		identity.ProjectOf(ctx).ID, beforeMs, limit)
	return int(tag.RowsAffected()), err
}
