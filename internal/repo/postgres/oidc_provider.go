package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/oidcprovider"
)

var _ oidcprovider.Store = (*pgRepository)(nil)

const oidcClientCols = "client_id, name, client_type, client_secret_hash, redirect_uris, post_logout_uris, allowed_scopes, require_pkce, skip_consent, created_at_ms, updated_at_ms, revoked_at_ms"

func scanOidcClient(row interface{ Scan(...any) error }) (*oidcprovider.Client, error) {
	var c oidcprovider.Client
	var clientType string
	var redirectJSON, logoutJSON, scopesJSON []byte
	if err := row.Scan(
		&c.ClientID, &c.Name, &clientType, &c.ClientSecretHash,
		&redirectJSON, &logoutJSON, &scopesJSON,
		&c.RequirePKCE, &c.SkipConsent,
		&c.CreatedAtMs, &c.UpdatedAtMs, &c.RevokedAtMs,
	); err != nil {
		return nil, err
	}
	c.ClientType = oidcprovider.ClientType(clientType)
	if err := json.Unmarshal(redirectJSON, &c.RedirectURIs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(logoutJSON, &c.PostLogoutURIs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(scopesJSON, &c.AllowedScopes); err != nil {
		return nil, err
	}
	return &c, nil
}

func marshalJSONStrings(s []string) (string, error) {
	if s == nil {
		s = []string{}
	}
	b, err := json.Marshal(s)
	return string(b), err
}

func (r *pgRepository) CreateOidcClient(ctx context.Context, c *oidcprovider.Client) error {
	redirects, err := marshalJSONStrings(c.RedirectURIs)
	if err != nil {
		return err
	}
	logouts, err := marshalJSONStrings(c.PostLogoutURIs)
	if err != nil {
		return err
	}
	scopes, err := marshalJSONStrings(c.AllowedScopes)
	if err != nil {
		return err
	}
	_, err = r.pool.Exec(ctx,
		`INSERT INTO oidc_clients (project_id, `+oidcClientCols+`) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9,$10,$11,$12,$13)`,
		r.projectID, c.ClientID, c.Name, string(c.ClientType), c.ClientSecretHash,
		redirects, logouts, scopes, c.RequirePKCE, c.SkipConsent,
		c.CreatedAtMs, c.UpdatedAtMs, c.RevokedAtMs,
	)
	if wrapped := wrapPgErr("CreateOidcClient", err); wrapped != nil {
		if errors.Is(wrapped, service.ErrAlreadyExists) {
			return oidcprovider.ErrClientExists
		}
		return wrapped
	}
	return nil
}

func (r *pgRepository) GetOidcClient(ctx context.Context, clientID string) (*oidcprovider.Client, error) {
	c, err := scanOidcClient(r.pool.QueryRow(ctx,
		`SELECT `+oidcClientCols+` FROM oidc_clients WHERE project_id=$1 AND client_id=$2`,
		r.projectID, clientID,
	))
	if noRows(err) {
		return nil, oidcprovider.ErrClientNotFound
	}
	return c, wrapPgErr("GetOidcClient", err)
}

func (r *pgRepository) ListOidcClients(ctx context.Context) ([]*oidcprovider.Client, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT `+oidcClientCols+` FROM oidc_clients WHERE project_id=$1 ORDER BY client_id COLLATE "C" ASC`,
		r.projectID,
	)
	if err != nil {
		return nil, wrapPgErr("ListOidcClients", err)
	}
	defer rows.Close()
	out := make([]*oidcprovider.Client, 0)
	for rows.Next() {
		c, err := scanOidcClient(rows)
		if err != nil {
			return nil, wrapPgErr("ListOidcClients", err)
		}
		out = append(out, c)
	}
	return out, wrapPgErr("ListOidcClients", rows.Err())
}

func (r *pgRepository) UpdateOidcClient(ctx context.Context, c *oidcprovider.Client) error {
	redirects, err := marshalJSONStrings(c.RedirectURIs)
	if err != nil {
		return err
	}
	logouts, err := marshalJSONStrings(c.PostLogoutURIs)
	if err != nil {
		return err
	}
	scopes, err := marshalJSONStrings(c.AllowedScopes)
	if err != nil {
		return err
	}
	tag, err := r.pool.Exec(ctx,
		`UPDATE oidc_clients SET name=$3, client_type=$4, client_secret_hash=$5, redirect_uris=$6::jsonb, post_logout_uris=$7::jsonb, allowed_scopes=$8::jsonb, require_pkce=$9, skip_consent=$10, updated_at_ms=$11, revoked_at_ms=$12 WHERE project_id=$1 AND client_id=$2`,
		r.projectID, c.ClientID, c.Name, string(c.ClientType), c.ClientSecretHash,
		redirects, logouts, scopes, c.RequirePKCE, c.SkipConsent,
		c.UpdatedAtMs, c.RevokedAtMs,
	)
	if err != nil {
		return wrapPgErr("UpdateOidcClient", err)
	}
	if tag.RowsAffected() == 0 {
		return oidcprovider.ErrClientNotFound
	}
	return nil
}

func (r *pgRepository) RevokeOidcClient(ctx context.Context, clientID string, atMs int64) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE oidc_clients SET revoked_at_ms=$3, updated_at_ms=$3 WHERE project_id=$1 AND client_id=$2`,
		r.projectID, clientID, atMs,
	)
	if err != nil {
		return wrapPgErr("RevokeOidcClient", err)
	}
	if tag.RowsAffected() == 0 {
		return oidcprovider.ErrClientNotFound
	}
	return nil
}

func (r *pgRepository) CreateOidcAuthCode(ctx context.Context, code *oidcprovider.AuthCode) error {
	scopes, err := marshalJSONStrings(code.Scopes)
	if err != nil {
		return err
	}
	_, err = r.pool.Exec(ctx,
		`INSERT INTO oidc_auth_codes (code_hash, project_id, client_id, user_id, redirect_uri, scopes, code_challenge, code_challenge_method, nonce, expires_at_ms, consumed_at_ms, created_at_ms) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11,$12)`,
		code.CodeHash, r.projectID, code.ClientID, code.UserID, code.RedirectURI, scopes,
		code.CodeChallenge, code.CodeChallengeMethod, code.Nonce, code.ExpiresAtMs, code.ConsumedAtMs, code.CreatedAtMs,
	)
	return wrapPgErr("CreateOidcAuthCode", err)
}

func (r *pgRepository) ConsumeOidcAuthCode(ctx context.Context, codeHash string, nowMs int64) (*oidcprovider.AuthCode, error) {
	tag, err := r.pool.Exec(ctx,
		`UPDATE oidc_auth_codes SET consumed_at_ms=$3 WHERE project_id=$1 AND code_hash=$2 AND consumed_at_ms=0 AND expires_at_ms>=$3`,
		r.projectID, codeHash, nowMs,
	)
	if err != nil {
		return nil, wrapPgErr("ConsumeOidcAuthCode", err)
	}
	var ac oidcprovider.AuthCode
	var scopesJSON []byte
	err = r.pool.QueryRow(ctx,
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
		return nil, wrapPgErr("ConsumeOidcAuthCode", err)
	}
	if err := json.Unmarshal(scopesJSON, &ac.Scopes); err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if ac.ConsumedAtMs > 0 {
			return &ac, oidcprovider.ErrCodeAlreadyUsed
		}
		return nil, oidcprovider.ErrCodeExpired
	}
	return &ac, nil
}

func (r *pgRepository) GetOidcConsent(ctx context.Context, userID, clientID string) (*oidcprovider.Consent, error) {
	var c oidcprovider.Consent
	var scopesJSON []byte
	err := r.pool.QueryRow(ctx,
		`SELECT user_id, client_id, scopes, granted_at_ms, updated_at_ms FROM oidc_consents WHERE project_id=$1 AND user_id=$2 AND client_id=$3`,
		r.projectID, userID, clientID,
	).Scan(&c.UserID, &c.ClientID, &scopesJSON, &c.GrantedAtMs, &c.UpdatedAtMs)
	if noRows(err) {
		return nil, oidcprovider.ErrConsentNotFound
	}
	if err != nil {
		return nil, wrapPgErr("GetOidcConsent", err)
	}
	if err := json.Unmarshal(scopesJSON, &c.Scopes); err != nil {
		return nil, err
	}
	return &c, nil
}

func (r *pgRepository) UpsertOidcConsent(ctx context.Context, c *oidcprovider.Consent) error {
	scopes, err := marshalJSONStrings(c.Scopes)
	if err != nil {
		return err
	}
	_, err = r.pool.Exec(ctx,
		`INSERT INTO oidc_consents (project_id, user_id, client_id, scopes, granted_at_ms, updated_at_ms) VALUES ($1,$2,$3,$4::jsonb,$5,$6) ON CONFLICT(project_id, user_id, client_id) DO UPDATE SET scopes=EXCLUDED.scopes, updated_at_ms=EXCLUDED.updated_at_ms`,
		r.projectID, c.UserID, c.ClientID, scopes, c.GrantedAtMs, c.UpdatedAtMs,
	)
	return wrapPgErr("UpsertOidcConsent", err)
}

func (r *pgRepository) RevokeOidcConsent(ctx context.Context, userID, clientID string) error {
	_, err := r.pool.Exec(ctx,
		`DELETE FROM oidc_consents WHERE project_id=$1 AND user_id=$2 AND client_id=$3`,
		r.projectID, userID, clientID,
	)
	return wrapPgErr("RevokeOidcConsent", err)
}

func (r *pgRepository) CreateOidcRefreshToken(ctx context.Context, rt *oidcprovider.RefreshToken) error {
	scopes, err := marshalJSONStrings(rt.Scopes)
	if err != nil {
		return err
	}
	_, err = r.pool.Exec(ctx,
		`INSERT INTO oidc_refresh_tokens (token_hash, project_id, client_id, user_id, scopes, auth_code, expires_at_ms, revoked_at_ms, created_at_ms) VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9)`,
		rt.TokenHash, r.projectID, rt.ClientID, rt.UserID, scopes, rt.AuthCode, rt.ExpiresAtMs, rt.RevokedAtMs, rt.CreatedAtMs,
	)
	return wrapPgErr("CreateOidcRefreshToken", err)
}

func (r *pgRepository) GetOidcRefreshToken(ctx context.Context, tokenHash string) (*oidcprovider.RefreshToken, error) {
	var rt oidcprovider.RefreshToken
	var scopesJSON []byte
	err := r.pool.QueryRow(ctx,
		`SELECT token_hash, client_id, user_id, scopes, auth_code, expires_at_ms, revoked_at_ms, created_at_ms FROM oidc_refresh_tokens WHERE project_id=$1 AND token_hash=$2`,
		r.projectID, tokenHash,
	).Scan(&rt.TokenHash, &rt.ClientID, &rt.UserID, &scopesJSON, &rt.AuthCode, &rt.ExpiresAtMs, &rt.RevokedAtMs, &rt.CreatedAtMs)
	if noRows(err) {
		return nil, oidcprovider.ErrTokenNotFound
	}
	if err != nil {
		return nil, wrapPgErr("GetOidcRefreshToken", err)
	}
	if err := json.Unmarshal(scopesJSON, &rt.Scopes); err != nil {
		return nil, err
	}
	return &rt, nil
}

func (r *pgRepository) RevokeOidcRefreshToken(ctx context.Context, tokenHash string, atMs int64) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE oidc_refresh_tokens SET revoked_at_ms=$3 WHERE project_id=$1 AND token_hash=$2`,
		r.projectID, tokenHash, atMs,
	)
	if err != nil {
		return wrapPgErr("RevokeOidcRefreshToken", err)
	}
	if tag.RowsAffected() == 0 {
		return oidcprovider.ErrTokenNotFound
	}
	return nil
}

func (r *pgRepository) RevokeOidcTokensByAuthCode(ctx context.Context, codeHash string, atMs int64) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE oidc_refresh_tokens SET revoked_at_ms=$3 WHERE project_id=$1 AND auth_code=$2 AND revoked_at_ms=0`,
		r.projectID, codeHash, atMs,
	)
	return wrapPgErr("RevokeOidcTokensByAuthCode", err)
}
