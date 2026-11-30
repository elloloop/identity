package sqlite

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/oidcprovider"
)

var _ oidcprovider.Store = (*sqliteRepository)(nil)

const oidcClientCols = "client_id, name, client_type, client_secret_hash, redirect_uris, post_logout_uris, allowed_scopes, require_pkce, skip_consent, created_at_ms, updated_at_ms, revoked_at_ms"

func scanOidcClient(row interface{ Scan(...any) error }) (*oidcprovider.Client, error) {
	var c oidcprovider.Client
	var clientType, redirectJSON, logoutJSON, scopesJSON string
	var requirePKCE, skipConsent int
	if err := row.Scan(
		&c.ClientID, &c.Name, &clientType, &c.ClientSecretHash,
		&redirectJSON, &logoutJSON, &scopesJSON,
		&requirePKCE, &skipConsent,
		&c.CreatedAtMs, &c.UpdatedAtMs, &c.RevokedAtMs,
	); err != nil {
		return nil, err
	}
	c.ClientType = oidcprovider.ClientType(clientType)
	c.RequirePKCE = requirePKCE != 0
	c.SkipConsent = skipConsent != 0
	if err := json.Unmarshal([]byte(redirectJSON), &c.RedirectURIs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(logoutJSON), &c.PostLogoutURIs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(scopesJSON), &c.AllowedScopes); err != nil {
		return nil, err
	}
	return &c, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func marshalStringSlice(s []string) (string, error) {
	if s == nil {
		s = []string{}
	}
	b, err := json.Marshal(s)
	return string(b), err
}

func (r *sqliteRepository) CreateOidcClient(ctx context.Context, c *oidcprovider.Client) error {
	redirects, err := marshalStringSlice(c.RedirectURIs)
	if err != nil {
		return err
	}
	logouts, err := marshalStringSlice(c.PostLogoutURIs)
	if err != nil {
		return err
	}
	scopes, err := marshalStringSlice(c.AllowedScopes)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(ctx,
		`INSERT INTO oidc_clients (project_id, `+oidcClientCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		r.projectID, c.ClientID, c.Name, string(c.ClientType), c.ClientSecretHash,
		redirects, logouts, scopes, boolToInt(c.RequirePKCE), boolToInt(c.SkipConsent),
		c.CreatedAtMs, c.UpdatedAtMs, c.RevokedAtMs,
	)
	if wrapped := wrapErr("CreateOidcClient", err); wrapped != nil {
		if errors.Is(wrapped, service.ErrAlreadyExists) {
			return oidcprovider.ErrClientExists
		}
		return wrapped
	}
	return nil
}

func (r *sqliteRepository) GetOidcClient(ctx context.Context, clientID string) (*oidcprovider.Client, error) {
	c, err := scanOidcClient(r.db.QueryRow(ctx,
		`SELECT `+oidcClientCols+` FROM oidc_clients WHERE project_id=$1 AND client_id=$2`,
		r.projectID, clientID,
	))
	if noRows(err) {
		return nil, oidcprovider.ErrClientNotFound
	}
	return c, wrapErr("GetOidcClient", err)
}

func (r *sqliteRepository) ListOidcClients(ctx context.Context) ([]*oidcprovider.Client, error) {
	rows, err := r.db.Query(ctx,
		`SELECT `+oidcClientCols+` FROM oidc_clients WHERE project_id=$1 ORDER BY client_id COLLATE BINARY ASC`,
		r.projectID,
	)
	if err != nil {
		return nil, wrapErr("ListOidcClients", err)
	}
	defer rows.Close()
	out := make([]*oidcprovider.Client, 0)
	for rows.Next() {
		c, err := scanOidcClient(rows)
		if err != nil {
			return nil, wrapErr("ListOidcClients", err)
		}
		out = append(out, c)
	}
	return out, wrapErr("ListOidcClients", rows.Err())
}

func (r *sqliteRepository) UpdateOidcClient(ctx context.Context, c *oidcprovider.Client) error {
	redirects, err := marshalStringSlice(c.RedirectURIs)
	if err != nil {
		return err
	}
	logouts, err := marshalStringSlice(c.PostLogoutURIs)
	if err != nil {
		return err
	}
	scopes, err := marshalStringSlice(c.AllowedScopes)
	if err != nil {
		return err
	}
	res, err := r.db.Exec(ctx,
		`UPDATE oidc_clients SET name=$3, client_type=$4, client_secret_hash=$5, redirect_uris=$6, post_logout_uris=$7, allowed_scopes=$8, require_pkce=$9, skip_consent=$10, updated_at_ms=$11, revoked_at_ms=$12 WHERE project_id=$1 AND client_id=$2`,
		r.projectID, c.ClientID, c.Name, string(c.ClientType), c.ClientSecretHash,
		redirects, logouts, scopes, boolToInt(c.RequirePKCE), boolToInt(c.SkipConsent),
		c.UpdatedAtMs, c.RevokedAtMs,
	)
	if err != nil {
		return wrapErr("UpdateOidcClient", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return oidcprovider.ErrClientNotFound
	}
	return nil
}

func (r *sqliteRepository) RevokeOidcClient(ctx context.Context, clientID string, atMs int64) error {
	res, err := r.db.Exec(ctx,
		`UPDATE oidc_clients SET revoked_at_ms=$3, updated_at_ms=$3 WHERE project_id=$1 AND client_id=$2`,
		r.projectID, clientID, atMs,
	)
	if err != nil {
		return wrapErr("RevokeOidcClient", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return oidcprovider.ErrClientNotFound
	}
	return nil
}

func (r *sqliteRepository) CreateOidcAuthCode(ctx context.Context, code *oidcprovider.AuthCode) error {
	scopes, err := marshalStringSlice(code.Scopes)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(ctx,
		`INSERT INTO oidc_auth_codes (code_hash, project_id, client_id, user_id, redirect_uri, scopes, code_challenge, code_challenge_method, nonce, expires_at_ms, consumed_at_ms, created_at_ms) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		code.CodeHash, r.projectID, code.ClientID, code.UserID, code.RedirectURI, scopes,
		code.CodeChallenge, code.CodeChallengeMethod, code.Nonce, code.ExpiresAtMs, code.ConsumedAtMs, code.CreatedAtMs,
	)
	return wrapErr("CreateOidcAuthCode", err)
}

func (r *sqliteRepository) ConsumeOidcAuthCode(ctx context.Context, codeHash string, nowMs int64) (*oidcprovider.AuthCode, error) {
	res, err := r.db.Exec(ctx,
		`UPDATE oidc_auth_codes SET consumed_at_ms=$3 WHERE project_id=$1 AND code_hash=$2 AND consumed_at_ms=0 AND expires_at_ms>=$3`,
		r.projectID, codeHash, nowMs,
	)
	if err != nil {
		return nil, wrapErr("ConsumeOidcAuthCode", err)
	}
	var ac oidcprovider.AuthCode
	var scopesJSON string
	err = r.db.QueryRow(ctx,
		`SELECT code_hash, client_id, user_id, redirect_uri, scopes, code_challenge, code_challenge_method, nonce, expires_at_ms, consumed_at_ms, created_at_ms FROM oidc_auth_codes WHERE project_id=$1 AND code_hash=$2`,
		r.projectID, codeHash,
	).Scan(
		&ac.CodeHash, &ac.ClientID, &ac.UserID, &ac.RedirectURI, &scopesJSON,
		&ac.CodeChallenge, &ac.CodeChallengeMethod, &ac.Nonce, &ac.ExpiresAtMs, &ac.ConsumedAtMs, &ac.CreatedAtMs,
	)
	if noRows(err) {
		return nil, oidcprovider.ErrCodeNotFound
	}
	if err != nil {
		return nil, wrapErr("ConsumeOidcAuthCode", err)
	}
	if err := json.Unmarshal([]byte(scopesJSON), &ac.Scopes); err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if ac.ConsumedAtMs > 0 {
			return &ac, oidcprovider.ErrCodeAlreadyUsed
		}
		return nil, oidcprovider.ErrCodeExpired
	}
	return &ac, nil
}

func (r *sqliteRepository) GetOidcConsent(ctx context.Context, userID, clientID string) (*oidcprovider.Consent, error) {
	var c oidcprovider.Consent
	var scopesJSON string
	err := r.db.QueryRow(ctx,
		`SELECT user_id, client_id, scopes, granted_at_ms, updated_at_ms FROM oidc_consents WHERE project_id=$1 AND user_id=$2 AND client_id=$3`,
		r.projectID, userID, clientID,
	).Scan(&c.UserID, &c.ClientID, &scopesJSON, &c.GrantedAtMs, &c.UpdatedAtMs)
	if noRows(err) {
		return nil, oidcprovider.ErrConsentNotFound
	}
	if err != nil {
		return nil, wrapErr("GetOidcConsent", err)
	}
	if err := json.Unmarshal([]byte(scopesJSON), &c.Scopes); err != nil {
		return nil, err
	}
	return &c, nil
}

func (r *sqliteRepository) UpsertOidcConsent(ctx context.Context, c *oidcprovider.Consent) error {
	scopes, err := marshalStringSlice(c.Scopes)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(ctx,
		`INSERT INTO oidc_consents (project_id, user_id, client_id, scopes, granted_at_ms, updated_at_ms) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT(project_id, user_id, client_id) DO UPDATE SET scopes=excluded.scopes, updated_at_ms=excluded.updated_at_ms`,
		r.projectID, c.UserID, c.ClientID, scopes, c.GrantedAtMs, c.UpdatedAtMs,
	)
	return wrapErr("UpsertOidcConsent", err)
}

func (r *sqliteRepository) RevokeOidcConsent(ctx context.Context, userID, clientID string) error {
	_, err := r.db.Exec(ctx,
		`DELETE FROM oidc_consents WHERE project_id=$1 AND user_id=$2 AND client_id=$3`,
		r.projectID, userID, clientID,
	)
	return wrapErr("RevokeOidcConsent", err)
}

func (r *sqliteRepository) CreateOidcRefreshToken(ctx context.Context, rt *oidcprovider.RefreshToken) error {
	scopes, err := marshalStringSlice(rt.Scopes)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(ctx,
		`INSERT INTO oidc_refresh_tokens (token_hash, project_id, client_id, user_id, scopes, auth_code, expires_at_ms, revoked_at_ms, created_at_ms) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		rt.TokenHash, r.projectID, rt.ClientID, rt.UserID, scopes, rt.AuthCode, rt.ExpiresAtMs, rt.RevokedAtMs, rt.CreatedAtMs,
	)
	return wrapErr("CreateOidcRefreshToken", err)
}

func (r *sqliteRepository) GetOidcRefreshToken(ctx context.Context, tokenHash string) (*oidcprovider.RefreshToken, error) {
	var rt oidcprovider.RefreshToken
	var scopesJSON string
	err := r.db.QueryRow(ctx,
		`SELECT token_hash, client_id, user_id, scopes, auth_code, expires_at_ms, revoked_at_ms, created_at_ms FROM oidc_refresh_tokens WHERE project_id=$1 AND token_hash=$2`,
		r.projectID, tokenHash,
	).Scan(&rt.TokenHash, &rt.ClientID, &rt.UserID, &scopesJSON, &rt.AuthCode, &rt.ExpiresAtMs, &rt.RevokedAtMs, &rt.CreatedAtMs)
	if noRows(err) {
		return nil, oidcprovider.ErrTokenNotFound
	}
	if err != nil {
		return nil, wrapErr("GetOidcRefreshToken", err)
	}
	if err := json.Unmarshal([]byte(scopesJSON), &rt.Scopes); err != nil {
		return nil, err
	}
	return &rt, nil
}

func (r *sqliteRepository) RevokeOidcRefreshToken(ctx context.Context, tokenHash string, atMs int64) error {
	res, err := r.db.Exec(ctx,
		`UPDATE oidc_refresh_tokens SET revoked_at_ms=$3 WHERE project_id=$1 AND token_hash=$2`,
		r.projectID, tokenHash, atMs,
	)
	if err != nil {
		return wrapErr("RevokeOidcRefreshToken", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return oidcprovider.ErrTokenNotFound
	}
	return nil
}

func (r *sqliteRepository) RevokeOidcTokensByAuthCode(ctx context.Context, codeHash string, atMs int64) error {
	_, err := r.db.Exec(ctx,
		`UPDATE oidc_refresh_tokens SET revoked_at_ms=$3 WHERE project_id=$1 AND auth_code=$2 AND revoked_at_ms=0`,
		r.projectID, codeHash, atMs,
	)
	return wrapErr("RevokeOidcTokensByAuthCode", err)
}
