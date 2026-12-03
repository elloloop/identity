package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/elloloop/identity/internal/service"
)

var _ service.OIDCProviderRepository = (*pgRepository)(nil)

const oidcClientColumns = "id, name, type, secret_hash, redirect_uris, post_logout_redirect_uris, scopes, require_pkce, require_consent, access_token_seconds, id_token_seconds, disabled, revision, created_at_ms, updated_at_ms, secret_rotated_at_ms"

const oidcAuthorizationColumns = "id, client_id, client_revision, redirect_uri, state, nonce, challenge, scopes, max_age_sec, force_consent, requester_digest, created_at_ms, expires_at_ms, status, user_id, session_id, amr, auth_time_sec, decided_at_ms, code_hash, code_expires_at_ms, code_used_at_ms, access_token_hash, access_expires_at_ms, revoked_at_ms, retain_until_ms, revision"

// pgErrCodeForeignKeyViolation is the SQLSTATE of an authorization or consent
// that names no client of its project.
const pgErrCodeForeignKeyViolation = "23503"

// wrapOIDCWriteErr is wrapPgErr for a write that names a client: a client
// the project does not hold is service.ErrNotFound, as the memory store
// answers.
func wrapOIDCWriteErr(op string, err error) error {
	if isPgError(err, pgErrCodeForeignKeyViolation) {
		return fmt.Errorf("postgres: %s: %w", op, service.ErrNotFound)
	}
	return wrapPgErr(op, err)
}

func oidcStrings(values []string) (string, error) {
	if values == nil {
		values = []string{}
	}
	encoded, err := json.Marshal(values)
	return string(encoded), err
}

func scanOIDCClient(row pgx.Row) (*service.OIDCClient, error) {
	var c service.OIDCClient
	var redirects, logouts, scopes []byte
	if err := row.Scan(&c.ID, &c.Name, &c.Type, &c.SecretHash, &redirects, &logouts, &scopes, &c.RequirePKCE, &c.RequireConsent,
		&c.AccessTokenSeconds, &c.IDTokenSeconds, &c.Disabled, &c.Revision, &c.CreatedAtMs, &c.UpdatedAtMs, &c.SecretRotatedAtMs); err != nil {
		return nil, err
	}
	for _, field := range []struct {
		raw []byte
		dst *[]string
	}{{redirects, &c.RedirectURIs}, {logouts, &c.PostLogoutRedirectURIs}, {scopes, &c.Scopes}} {
		if err := json.Unmarshal(field.raw, field.dst); err != nil {
			return nil, err
		}
	}
	if len(c.PostLogoutRedirectURIs) == 0 {
		c.PostLogoutRedirectURIs = nil
	}
	return &c, nil
}

func scanOIDCAuthorization(row pgx.Row) (*service.OIDCAuthorization, error) {
	var a service.OIDCAuthorization
	var scopes, amr []byte
	if err := row.Scan(&a.ID, &a.ClientID, &a.ClientRevision, &a.RedirectURI, &a.State, &a.Nonce, &a.Challenge, &scopes, &a.MaxAgeSec, &a.ForceConsent, &a.RequesterDigest,
		&a.CreatedAtMs, &a.ExpiresAtMs, &a.Status, &a.UserID, &a.SessionID, &amr, &a.AuthTimeSec, &a.DecidedAtMs, &a.CodeHash, &a.CodeExpiresAtMs, &a.CodeUsedAtMs,
		&a.AccessTokenHash, &a.AccessExpiresAtMs, &a.RevokedAtMs, &a.RetainUntilMs, &a.Revision); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(scopes, &a.Scopes); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(amr, &a.AMR); err != nil {
		return nil, err
	}
	if len(a.AMR) == 0 {
		a.AMR = nil
	}
	return &a, nil
}

func (r *pgRepository) CreateOIDCClient(ctx context.Context, client *service.OIDCClient) error {
	if err := service.ValidateNewOIDCClient(client); err != nil {
		return err
	}
	redirects, err := oidcStrings(client.RedirectURIs)
	if err != nil {
		return err
	}
	logouts, err := oidcStrings(client.PostLogoutRedirectURIs)
	if err != nil {
		return err
	}
	scopes, err := oidcStrings(client.Scopes)
	if err != nil {
		return err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return wrapPgErr("CreateOIDCClient", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockXact(ctx, tx, "CreateOIDCClient", advisoryKey("oidc_clients", r.projectID)); err != nil {
		return err
	}
	var exists bool
	var count int
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM oidc_clients WHERE project_id=$1 AND id=$2), (SELECT count(*) FROM oidc_clients WHERE project_id=$1)`, r.projectID, client.ID).Scan(&exists, &count); err != nil {
		return wrapPgErr("CreateOIDCClient", err)
	}
	if exists {
		return service.ErrAlreadyExists
	}
	if count >= service.MaxOIDCClientsPerProject {
		return service.ErrOIDCClientLimit
	}
	_, err = tx.Exec(ctx, `INSERT INTO oidc_clients (project_id, `+oidcClientColumns+`) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		r.projectID, client.ID, client.Name, client.Type, client.SecretHash, redirects, logouts, scopes, client.RequirePKCE, client.RequireConsent,
		client.AccessTokenSeconds, client.IDTokenSeconds, client.Disabled, client.Revision, client.CreatedAtMs, client.UpdatedAtMs, client.SecretRotatedAtMs)
	if err != nil {
		return wrapPgErr("CreateOIDCClient", err)
	}
	return wrapPgErr("CreateOIDCClient", tx.Commit(ctx))
}

func (r *pgRepository) GetOIDCClient(ctx context.Context, id string) (*service.OIDCClient, error) {
	client, err := scanOIDCClient(r.pool.QueryRow(ctx, `SELECT `+oidcClientColumns+` FROM oidc_clients WHERE project_id=$1 AND id=$2`, r.projectID, id))
	if noRows(err) {
		return nil, nil
	}
	return client, wrapPgErr("GetOIDCClient", err)
}

func (r *pgRepository) ListOIDCClients(ctx context.Context, afterID string, limit int) ([]*service.OIDCClient, error) {
	if err := service.ValidateOIDCClientPage(afterID, limit); err != nil {
		return nil, err
	}
	rows, err := r.pool.Query(ctx, `SELECT `+oidcClientColumns+` FROM oidc_clients WHERE project_id=$1 AND id COLLATE "C">$2 ORDER BY id COLLATE "C" ASC LIMIT $3`, r.projectID, afterID, limit)
	if err != nil {
		return nil, wrapPgErr("ListOIDCClients", err)
	}
	defer rows.Close()
	clients := make([]*service.OIDCClient, 0)
	for rows.Next() {
		client, err := scanOIDCClient(rows)
		if err != nil {
			return nil, wrapPgErr("ListOIDCClients", err)
		}
		clients = append(clients, client)
	}
	return clients, wrapPgErr("ListOIDCClients", rows.Err())
}

func (r *pgRepository) UpdateOIDCClient(ctx context.Context, client *service.OIDCClient, expectedRevision int64) error {
	if err := service.ValidateOIDCClientUpdate(client, expectedRevision); err != nil {
		return err
	}
	redirects, err := oidcStrings(client.RedirectURIs)
	if err != nil {
		return err
	}
	logouts, err := oidcStrings(client.PostLogoutRedirectURIs)
	if err != nil {
		return err
	}
	scopes, err := oidcStrings(client.Scopes)
	if err != nil {
		return err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return wrapPgErr("UpdateOIDCClient", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var storedType string
	var storedRevision, storedCreated int64
	err = tx.QueryRow(ctx, `SELECT type, revision, created_at_ms FROM oidc_clients WHERE project_id=$1 AND id=$2 FOR UPDATE`, r.projectID, client.ID).Scan(&storedType, &storedRevision, &storedCreated)
	if noRows(err) {
		return service.ErrNotFound
	}
	if err != nil {
		return wrapPgErr("UpdateOIDCClient", err)
	}
	if storedRevision != expectedRevision {
		return service.ErrOIDCClientRevision
	}
	if storedType != client.Type || storedCreated != client.CreatedAtMs {
		return service.ErrInvalidArgument
	}
	_, err = tx.Exec(ctx, `UPDATE oidc_clients SET name=$3, secret_hash=$4, redirect_uris=$5::jsonb, post_logout_redirect_uris=$6::jsonb, scopes=$7::jsonb, require_pkce=$8, require_consent=$9, access_token_seconds=$10, id_token_seconds=$11, disabled=$12, revision=$13, updated_at_ms=$14, secret_rotated_at_ms=$15 WHERE project_id=$1 AND id=$2`,
		r.projectID, client.ID, client.Name, client.SecretHash, redirects, logouts, scopes, client.RequirePKCE, client.RequireConsent,
		client.AccessTokenSeconds, client.IDTokenSeconds, client.Disabled, client.Revision, client.UpdatedAtMs, client.SecretRotatedAtMs)
	if err != nil {
		return wrapPgErr("UpdateOIDCClient", err)
	}
	return wrapPgErr("UpdateOIDCClient", tx.Commit(ctx))
}

func (r *pgRepository) CreateOIDCAuthorization(ctx context.Context, a *service.OIDCAuthorization, caps service.OIDCPendingCaps) error {
	if err := service.ValidateNewOIDCAuthorization(a); err != nil {
		return err
	}
	scopes, err := oidcStrings(a.Scopes)
	if err != nil {
		return err
	}
	amr, err := oidcStrings(a.AMR)
	if err != nil {
		return err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return wrapPgErr("CreateOIDCAuthorization", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// One creator per client at a time, so concurrent requests cannot each
	// count below a cap and all insert past it.
	if err = lockXact(ctx, tx, "CreateOIDCAuthorization", advisoryKey("oidc_pending", r.projectID, a.ClientID)); err != nil {
		return err
	}
	var pending, fromRequester int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM oidc_authorizations WHERE project_id=$1 AND client_id=$2 AND status='pending' AND revoked_at_ms=0 AND expires_at_ms>$3 LIMIT $4) pending`,
		r.projectID, a.ClientID, a.CreatedAtMs, caps.PerClient).Scan(&pending); err != nil {
		return wrapPgErr("CreateOIDCAuthorization", err)
	}
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM oidc_authorizations WHERE project_id=$1 AND client_id=$2 AND requester_digest=$3 AND status='pending' AND revoked_at_ms=0 AND expires_at_ms>$4 LIMIT $5) pending`,
		r.projectID, a.ClientID, a.RequesterDigest, a.CreatedAtMs, caps.PerRequester).Scan(&fromRequester); err != nil {
		return wrapPgErr("CreateOIDCAuthorization", err)
	}
	if pending >= caps.PerClient || fromRequester >= caps.PerRequester {
		return service.ErrOIDCPendingLimit
	}
	_, err = tx.Exec(ctx, `INSERT INTO oidc_authorizations (project_id, `+oidcAuthorizationColumns+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12,$13,$14,$15,$16,$17,$18::jsonb,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28)`,
		r.projectID, a.ID, a.ClientID, a.ClientRevision, a.RedirectURI, a.State, a.Nonce, a.Challenge, scopes, a.MaxAgeSec, a.ForceConsent,
		a.RequesterDigest, a.CreatedAtMs, a.ExpiresAtMs, a.Status, a.UserID, a.SessionID, amr, a.AuthTimeSec, a.DecidedAtMs, a.CodeHash, a.CodeExpiresAtMs, a.CodeUsedAtMs,
		a.AccessTokenHash, a.AccessExpiresAtMs, a.RevokedAtMs, a.RetainUntilMs, a.Revision)
	if err != nil {
		return wrapOIDCWriteErr("CreateOIDCAuthorization", err)
	}
	return wrapPgErr("CreateOIDCAuthorization", tx.Commit(ctx))
}

func (r *pgRepository) GetOIDCAuthorization(ctx context.Context, id string) (*service.OIDCAuthorization, error) {
	return r.findOIDCAuthorization(ctx, "GetOIDCAuthorization", `id=$2`, id)
}

func (r *pgRepository) FindOIDCAuthorizationByCode(ctx context.Context, codeHash string) (*service.OIDCAuthorization, error) {
	return r.findOIDCAuthorization(ctx, "FindOIDCAuthorizationByCode", `code_hash=$2 AND code_hash<>''`, codeHash)
}

func (r *pgRepository) FindOIDCAuthorizationByAccessToken(ctx context.Context, accessTokenHash string) (*service.OIDCAuthorization, error) {
	return r.findOIDCAuthorization(ctx, "FindOIDCAuthorizationByAccessToken", `access_token_hash=$2 AND access_token_hash<>''`, accessTokenHash)
}

// findOIDCAuthorization reads the one authorization of this project that
// predicate, a constant naming $2, selects.
func (r *pgRepository) findOIDCAuthorization(ctx context.Context, op, predicate, value string) (*service.OIDCAuthorization, error) {
	a, err := scanOIDCAuthorization(r.pool.QueryRow(ctx, `SELECT `+oidcAuthorizationColumns+` FROM oidc_authorizations WHERE project_id=$1 AND `+predicate, r.projectID, value))
	if noRows(err) {
		return nil, nil
	}
	return a, wrapPgErr(op, err)
}

func (r *pgRepository) MutateOIDCAuthorization(ctx context.Context, id string, m service.OIDCAuthorizationMutation) (*service.OIDCAuthorization, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, wrapPgErr("MutateOIDCAuthorization", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	current, err := scanOIDCAuthorization(tx.QueryRow(ctx, `SELECT `+oidcAuthorizationColumns+` FROM oidc_authorizations WHERE project_id=$1 AND id=$2 FOR UPDATE`, r.projectID, id))
	if noRows(err) {
		current, err = nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("MutateOIDCAuthorization", err)
	}
	next, applyErr := service.ApplyOIDCAuthorizationMutation(current, m)
	if next == nil || (applyErr != nil && !errors.Is(applyErr, service.ErrOIDCCodeReused)) {
		return next, applyErr
	}
	amr, err := oidcStrings(next.AMR)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `UPDATE oidc_authorizations SET status=$3, user_id=$4, session_id=$5, auth_time_sec=$6, decided_at_ms=$7, code_hash=$8, code_expires_at_ms=$9, code_used_at_ms=$10, access_token_hash=$11, access_expires_at_ms=$12, revoked_at_ms=$13, retain_until_ms=$14, revision=$15, amr=$16::jsonb, requester_digest=$17 WHERE project_id=$1 AND id=$2`,
		r.projectID, id, next.Status, next.UserID, next.SessionID, next.AuthTimeSec, next.DecidedAtMs, next.CodeHash, next.CodeExpiresAtMs, next.CodeUsedAtMs,
		next.AccessTokenHash, next.AccessExpiresAtMs, next.RevokedAtMs, next.RetainUntilMs, next.Revision, amr, next.RequesterDigest)
	if err != nil {
		return nil, wrapPgErr("MutateOIDCAuthorization", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, wrapPgErr("MutateOIDCAuthorization", err)
	}
	return next, applyErr
}

func (r *pgRepository) GetOIDCConsent(ctx context.Context, userID, clientID string) (*service.OIDCConsent, error) {
	c := service.OIDCConsent{UserID: userID, ClientID: clientID}
	var scopes []byte
	err := r.pool.QueryRow(ctx, `SELECT client_revision, scopes, granted_at_ms FROM oidc_consents WHERE project_id=$1 AND user_id=$2 AND client_id=$3`, r.projectID, userID, clientID).Scan(&c.ClientRevision, &scopes, &c.GrantedAtMs)
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapPgErr("GetOIDCConsent", err)
	}
	if err := json.Unmarshal(scopes, &c.Scopes); err != nil {
		return nil, err
	}
	return &c, nil
}

func (r *pgRepository) PutOIDCConsent(ctx context.Context, consent *service.OIDCConsent) error {
	if err := service.ValidateOIDCConsent(consent); err != nil {
		return err
	}
	scopes, err := oidcStrings(consent.Scopes)
	if err != nil {
		return err
	}
	_, err = r.pool.Exec(ctx, `INSERT INTO oidc_consents (project_id, user_id, client_id, client_revision, scopes, granted_at_ms) VALUES ($1,$2,$3,$4,$5::jsonb,$6)
ON CONFLICT (project_id, user_id, client_id) DO UPDATE SET client_revision=EXCLUDED.client_revision, scopes=EXCLUDED.scopes, granted_at_ms=EXCLUDED.granted_at_ms`,
		r.projectID, consent.UserID, consent.ClientID, consent.ClientRevision, scopes, consent.GrantedAtMs)
	return wrapOIDCWriteErr("PutOIDCConsent", err)
}

func (r *pgRepository) DeleteExpiredOIDCAuthorizations(ctx context.Context, beforeMs int64, limit int) error {
	if limit < 1 || limit > service.MaxUserListLimit {
		return service.ErrInvalidArgument
	}
	// Materialize the locked batch so the delete cannot re-evaluate its limit.
	_, err := r.pool.Exec(ctx, `WITH expired AS MATERIALIZED (
		SELECT id FROM oidc_authorizations
		WHERE project_id=$1 AND retain_until_ms<$2
		ORDER BY retain_until_ms, id COLLATE "C" LIMIT $3 FOR UPDATE SKIP LOCKED
	)
	DELETE FROM oidc_authorizations WHERE project_id=$1 AND id IN (SELECT id FROM expired)`, r.projectID, beforeMs, limit)
	return wrapPgErr("DeleteExpiredOIDCAuthorizations", err)
}
