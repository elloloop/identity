CREATE TABLE IF NOT EXISTS oidc_clients (
    project_id         TEXT    NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    client_id          TEXT    NOT NULL,
    name               TEXT    NOT NULL,
    client_type        TEXT    NOT NULL CHECK (client_type IN ('confidential', 'public')),
    client_secret_hash TEXT    NOT NULL DEFAULT '',
    redirect_uris      TEXT    NOT NULL DEFAULT '[]',
    post_logout_uris   TEXT    NOT NULL DEFAULT '[]',
    allowed_scopes     TEXT    NOT NULL DEFAULT '["openid","profile","email","groups"]',
    require_pkce       INTEGER NOT NULL DEFAULT 1,
    skip_consent       INTEGER NOT NULL DEFAULT 0,
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL,
    revoked_at_ms      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (project_id, client_id)
);

CREATE TABLE IF NOT EXISTS oidc_auth_codes (
    code_hash             TEXT    PRIMARY KEY,
    project_id            TEXT    NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    client_id             TEXT    NOT NULL,
    user_id               TEXT    NOT NULL,
    redirect_uri          TEXT    NOT NULL,
    scopes                TEXT    NOT NULL DEFAULT '[]',
    code_challenge        TEXT    NOT NULL DEFAULT '',
    code_challenge_method TEXT    NOT NULL DEFAULT '',
    nonce                 TEXT    NOT NULL DEFAULT '',
    expires_at_ms         INTEGER NOT NULL,
    consumed_at_ms        INTEGER NOT NULL DEFAULT 0,
    created_at_ms         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oidc_auth_codes_expires ON oidc_auth_codes (expires_at_ms);

CREATE TABLE IF NOT EXISTS oidc_consents (
    project_id    TEXT    NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id       TEXT    NOT NULL,
    client_id     TEXT    NOT NULL,
    scopes        TEXT    NOT NULL DEFAULT '[]',
    granted_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (project_id, user_id, client_id)
);

CREATE TABLE IF NOT EXISTS oidc_refresh_tokens (
    token_hash    TEXT    PRIMARY KEY,
    project_id    TEXT    NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    client_id     TEXT    NOT NULL,
    user_id       TEXT    NOT NULL,
    scopes        TEXT    NOT NULL DEFAULT '[]',
    auth_code     TEXT    NOT NULL DEFAULT '',
    expires_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oidc_refresh_tokens_auth_code ON oidc_refresh_tokens (project_id, auth_code);
