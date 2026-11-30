SET LOCAL lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS oidc_clients (
    project_id         TEXT   NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    client_id          TEXT   NOT NULL,
    name               TEXT   NOT NULL,
    client_type        TEXT   NOT NULL CHECK (client_type IN ('confidential', 'public')),
    client_secret_hash TEXT   NOT NULL DEFAULT '',
    redirect_uris      JSONB  NOT NULL DEFAULT '[]'::jsonb,
    post_logout_uris   JSONB  NOT NULL DEFAULT '[]'::jsonb,
    allowed_scopes     JSONB  NOT NULL DEFAULT '["openid","profile","email","groups"]'::jsonb,
    require_pkce       BOOLEAN NOT NULL DEFAULT TRUE,
    skip_consent       BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms      BIGINT NOT NULL,
    updated_at_ms      BIGINT NOT NULL,
    revoked_at_ms      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (project_id, client_id)
);

CREATE TABLE IF NOT EXISTS oidc_auth_codes (
    code_hash             TEXT   PRIMARY KEY,
    project_id            TEXT   NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    client_id             TEXT   NOT NULL,
    user_id               TEXT   NOT NULL,
    redirect_uri          TEXT   NOT NULL,
    scopes                JSONB  NOT NULL DEFAULT '[]'::jsonb,
    code_challenge        TEXT   NOT NULL DEFAULT '',
    code_challenge_method TEXT   NOT NULL DEFAULT '',
    nonce                 TEXT   NOT NULL DEFAULT '',
    expires_at_ms         BIGINT NOT NULL,
    consumed_at_ms        BIGINT NOT NULL DEFAULT 0,
    created_at_ms         BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oidc_auth_codes_expires ON oidc_auth_codes (expires_at_ms);

CREATE TABLE IF NOT EXISTS oidc_consents (
    project_id    TEXT   NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id       TEXT   NOT NULL,
    client_id     TEXT   NOT NULL,
    scopes        JSONB  NOT NULL DEFAULT '[]'::jsonb,
    granted_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (project_id, user_id, client_id)
);

CREATE TABLE IF NOT EXISTS oidc_refresh_tokens (
    token_hash    TEXT   PRIMARY KEY,
    project_id    TEXT   NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    client_id     TEXT   NOT NULL,
    user_id       TEXT   NOT NULL,
    scopes        JSONB  NOT NULL DEFAULT '[]'::jsonb,
    auth_code     TEXT   NOT NULL DEFAULT '',
    expires_at_ms BIGINT NOT NULL,
    revoked_at_ms BIGINT NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oidc_refresh_tokens_auth_code ON oidc_refresh_tokens (project_id, auth_code);

ALTER TABLE oidc_clients ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_clients FORCE ROW LEVEL SECURITY;
CREATE POLICY oidc_clients_project_isolation ON oidc_clients
    USING (project_id = current_setting('app.current_project_id', true));

ALTER TABLE oidc_auth_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_auth_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY oidc_auth_codes_project_isolation ON oidc_auth_codes
    USING (project_id = current_setting('app.current_project_id', true));

ALTER TABLE oidc_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_consents FORCE ROW LEVEL SECURITY;
CREATE POLICY oidc_consents_project_isolation ON oidc_consents
    USING (project_id = current_setting('app.current_project_id', true));

ALTER TABLE oidc_refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_refresh_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY oidc_refresh_tokens_project_isolation ON oidc_refresh_tokens
    USING (project_id = current_setting('app.current_project_id', true));
