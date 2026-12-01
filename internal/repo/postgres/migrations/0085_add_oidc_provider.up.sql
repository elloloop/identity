-- 0085_add_oidc_provider.up.sql
--
-- The OpenID Connect provider's store (ADR-0026), each table under forced
-- row-level security like every data-plane table:
--   - oidc_clients: the relying parties a project registered. Only the
--     SHA-256 digest of a confidential client's secret is kept; a public
--     client has none (the _secret check). The list columns are JSON arrays
--     of strings. revision advances on every change.
--   - oidc_authorizations: one row per sign-in a relying party asked for,
--     from the pending request to the human's decision, the single-use code
--     and the access token it was redeemed for. Only digests of the code and
--     the access token are kept, each unique in its project once set.
--     retain_until_ms is when nothing in the row can still be used; the
--     sweep deletes rows past it, through the retain index.
--   - oidc_consents: a human's consent to a client, for the scopes and the
--     client revision it was given for.
--
-- An authorization and a consent reference their client (project_id,
-- client_id), so neither can name a client of another project or one that
-- does not exist. Nothing references users: every read of an authorization
-- or consent checks the account and its session again, so a deleted account
-- leaves rows that grant nothing until the sweep removes them.
--
-- The project's new oidc_provider settings section joins the sections whose
-- change does not revoke delegated non-human identity grants (ADR-0016):
-- delegation admission never reads it. A section not on that list revokes
-- every grant of the project when it changes, so the list in
-- non_human_identity_delegation_authority_settings, last written by 0082,
-- is replaced with 'oidc_provider' added and nothing else changed.
--
-- Locks: CREATE TABLE and CREATE INDEX on new, empty tables, and CREATE OR
-- REPLACE FUNCTION. lock_timeout bounds the wait for the projects table the
-- foreign keys reference. On a timeout, or any failure, the file rolls back
-- and version 85 is left dirty: `identity migrate force 84`, then
-- `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE TABLE oidc_clients (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 id TEXT COLLATE "C" NOT NULL,
 name TEXT NOT NULL,
 type TEXT NOT NULL CONSTRAINT oidc_clients_type_check CHECK (type IN ('confidential','public')),
 secret_hash TEXT NOT NULL DEFAULT '',
 redirect_uris JSONB NOT NULL,
 post_logout_redirect_uris JSONB NOT NULL DEFAULT '[]'::jsonb,
 scopes JSONB NOT NULL,
 require_pkce BOOLEAN NOT NULL,
 require_consent BOOLEAN NOT NULL,
 access_token_seconds BIGINT NOT NULL,
 id_token_seconds BIGINT NOT NULL,
 disabled BOOLEAN NOT NULL DEFAULT FALSE,
 revision BIGINT NOT NULL CONSTRAINT oidc_clients_revision_check CHECK (revision > 0),
 created_at_ms BIGINT NOT NULL,
 updated_at_ms BIGINT NOT NULL,
 secret_rotated_at_ms BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY (project_id, id),
 CONSTRAINT oidc_clients_secret_check CHECK ((type = 'confidential') = (secret_hash <> ''))
);
ALTER TABLE oidc_clients ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_clients FORCE ROW LEVEL SECURITY;
CREATE POLICY oidc_clients_project_isolation ON oidc_clients
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE oidc_authorizations (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 id TEXT COLLATE "C" NOT NULL,
 client_id TEXT COLLATE "C" NOT NULL,
 client_revision BIGINT NOT NULL,
 redirect_uri TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT '',
 nonce TEXT NOT NULL DEFAULT '',
 challenge TEXT NOT NULL DEFAULT '',
 scopes JSONB NOT NULL,
 max_age_sec BIGINT NOT NULL DEFAULT -1,
 force_consent BOOLEAN NOT NULL DEFAULT FALSE,
 created_at_ms BIGINT NOT NULL,
 expires_at_ms BIGINT NOT NULL,
 status TEXT NOT NULL CONSTRAINT oidc_authorizations_status_check CHECK (status IN ('pending','approved','denied')),
 user_id TEXT NOT NULL DEFAULT '',
 session_id TEXT NOT NULL DEFAULT '',
 amr JSONB NOT NULL DEFAULT '[]'::jsonb,
 auth_time_sec BIGINT NOT NULL DEFAULT 0,
 decided_at_ms BIGINT NOT NULL DEFAULT 0,
 code_hash TEXT COLLATE "C" NOT NULL DEFAULT '',
 code_expires_at_ms BIGINT NOT NULL DEFAULT 0,
 code_used_at_ms BIGINT NOT NULL DEFAULT 0,
 access_token_hash TEXT COLLATE "C" NOT NULL DEFAULT '',
 access_expires_at_ms BIGINT NOT NULL DEFAULT 0,
 revoked_at_ms BIGINT NOT NULL DEFAULT 0,
 retain_until_ms BIGINT NOT NULL,
 revision BIGINT NOT NULL CONSTRAINT oidc_authorizations_revision_check CHECK (revision > 0),
 PRIMARY KEY (project_id, id),
 FOREIGN KEY (project_id, client_id) REFERENCES oidc_clients (project_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX oidc_authorizations_code_idx ON oidc_authorizations (project_id, code_hash) WHERE code_hash <> '';
CREATE UNIQUE INDEX oidc_authorizations_access_idx ON oidc_authorizations (project_id, access_token_hash) WHERE access_token_hash <> '';
CREATE INDEX oidc_authorizations_retain_idx ON oidc_authorizations (project_id, retain_until_ms, id);
-- oidc_authorizations_pending_idx serves the count of a client's requests
-- awaiting a decision that bounds them (MaxOIDCPendingAuthorizationsPerClient).
CREATE INDEX oidc_authorizations_pending_idx ON oidc_authorizations (project_id, client_id, expires_at_ms) WHERE status = 'pending' AND revoked_at_ms = 0;
ALTER TABLE oidc_authorizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_authorizations FORCE ROW LEVEL SECURITY;
CREATE POLICY oidc_authorizations_project_isolation ON oidc_authorizations
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE oidc_consents (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL,
 client_id TEXT COLLATE "C" NOT NULL,
 client_revision BIGINT NOT NULL,
 scopes JSONB NOT NULL,
 granted_at_ms BIGINT NOT NULL,
 PRIMARY KEY (project_id, user_id, client_id),
 FOREIGN KEY (project_id, client_id) REFERENCES oidc_clients (project_id, id) ON DELETE CASCADE
);
ALTER TABLE oidc_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_consents FORCE ROW LEVEL SECURITY;
CREATE POLICY oidc_consents_project_isolation ON oidc_consents
    USING (project_id = current_setting('app.current_project_id', true));

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','non_human_identities','oidc_provider','phone','tenants']
 END
$$;
