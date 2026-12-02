-- 0041_add_oidc_provider.up.sql
--
-- SQLite mirror of postgres 0085: the OpenID Connect provider's store
-- (ADR-0026). The tables are the same, minus row-level security (every
-- statement of the store names its project_id). The list columns hold JSON
-- arrays of strings; the flags are 0 or 1.
--
--   - oidc_clients: the relying parties a project registered. Only the
--     SHA-256 digest of a confidential client's secret is kept; a public
--     client has none.
--   - oidc_authorizations: one row per sign-in a relying party asked for,
--     from the pending request to the human's decision, the single-use code
--     and the access token it was redeemed for. Only digests of the code and
--     the access token are kept, each unique in its project once set. The
--     sweep deletes rows past retain_until_ms.
--   - oidc_consents: a human's consent to a client, for the scopes and the
--     client revision it was given for.
--
-- An authorization and a consent reference their client (project_id,
-- client_id). Nothing references users: every read of an authorization or
-- consent checks the account and its session again.
--
-- The project's new oidc_provider settings section joins the sections whose
-- change does not revoke delegated non-human identity grants (ADR-0016):
-- delegation admission never reads it. A section not on that list revokes
-- every grant of the project when it changes, so the project-policy trigger
-- of 0040 is dropped and created again with '$.oidc_provider' added to its
-- lists and nothing else changed.
CREATE TABLE oidc_clients (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 id TEXT NOT NULL,
 name TEXT NOT NULL,
 type TEXT NOT NULL CHECK (type IN ('confidential','public')),
 secret_hash TEXT NOT NULL DEFAULT '',
 redirect_uris TEXT NOT NULL,
 post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]',
 scopes TEXT NOT NULL,
 require_pkce INTEGER NOT NULL CHECK (require_pkce IN (0,1)),
 require_consent INTEGER NOT NULL CHECK (require_consent IN (0,1)),
 access_token_seconds INTEGER NOT NULL,
 id_token_seconds INTEGER NOT NULL,
 disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0,1)),
 revision INTEGER NOT NULL CHECK (revision > 0),
 created_at_ms INTEGER NOT NULL,
 updated_at_ms INTEGER NOT NULL,
 secret_rotated_at_ms INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY (project_id, id),
 CHECK ((type = 'confidential') = (secret_hash <> ''))
);

CREATE TABLE oidc_authorizations (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 id TEXT NOT NULL,
 client_id TEXT NOT NULL,
 client_revision INTEGER NOT NULL,
 redirect_uri TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT '',
 nonce TEXT NOT NULL DEFAULT '',
 challenge TEXT NOT NULL DEFAULT '',
 scopes TEXT NOT NULL,
 max_age_sec INTEGER NOT NULL DEFAULT -1,
 force_consent INTEGER NOT NULL DEFAULT 0 CHECK (force_consent IN (0,1)),
 created_at_ms INTEGER NOT NULL,
 expires_at_ms INTEGER NOT NULL,
 status TEXT NOT NULL CHECK (status IN ('pending','approved','denied')),
 user_id TEXT NOT NULL DEFAULT '',
 session_id TEXT NOT NULL DEFAULT '',
 amr TEXT NOT NULL DEFAULT '[]',
 auth_time_sec INTEGER NOT NULL DEFAULT 0,
 decided_at_ms INTEGER NOT NULL DEFAULT 0,
 code_hash TEXT NOT NULL DEFAULT '',
 code_expires_at_ms INTEGER NOT NULL DEFAULT 0,
 code_used_at_ms INTEGER NOT NULL DEFAULT 0,
 access_token_hash TEXT NOT NULL DEFAULT '',
 access_expires_at_ms INTEGER NOT NULL DEFAULT 0,
 revoked_at_ms INTEGER NOT NULL DEFAULT 0,
 retain_until_ms INTEGER NOT NULL,
 revision INTEGER NOT NULL CHECK (revision > 0),
 PRIMARY KEY (project_id, id),
 FOREIGN KEY (project_id, client_id) REFERENCES oidc_clients (project_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX oidc_authorizations_code_idx ON oidc_authorizations (project_id, code_hash) WHERE code_hash <> '';
CREATE UNIQUE INDEX oidc_authorizations_access_idx ON oidc_authorizations (project_id, access_token_hash) WHERE access_token_hash <> '';
CREATE INDEX oidc_authorizations_retain_idx ON oidc_authorizations (project_id, retain_until_ms, id);
-- oidc_authorizations_pending_idx serves the count of a client's requests
-- awaiting a decision that bounds them (MaxOIDCPendingAuthorizationsPerClient).
CREATE INDEX oidc_authorizations_pending_idx ON oidc_authorizations (project_id, client_id, expires_at_ms) WHERE status = 'pending' AND revoked_at_ms = 0;

CREATE TABLE oidc_consents (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL,
 client_id TEXT NOT NULL,
 client_revision INTEGER NOT NULL,
 scopes TEXT NOT NULL,
 granted_at_ms INTEGER NOT NULL,
 PRIMARY KEY (project_id, user_id, client_id),
 FOREIGN KEY (project_id, client_id) REFERENCES oidc_clients (project_id, id) ON DELETE CASCADE
);

DROP TRIGGER non_human_identity_delegation_project_policy;
CREATE TRIGGER non_human_identity_delegation_project_policy AFTER UPDATE OF config_json,status ON projects
WHEN json_array_length((SELECT json_group_array(key) FROM (
  SELECT 'status' AS key WHERE OLD.status IS NOT NEW.status
  UNION ALL
  SELECT 'config_json' WHERE NOT (json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object') AND OLD.config_json IS NOT NEW.config_json
  UNION ALL
  SELECT key FROM (
   SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(OLD.config_json,'$.products')='object' THEN json_set(OLD.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(OLD.config_json,'$.products'))) ELSE OLD.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.non_human_identities','$.oidc_provider','$.phone','$.tenants'))
   UNION ALL
   SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(NEW.config_json,'$.products')='object' THEN json_set(NEW.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(NEW.config_json,'$.products'))) ELSE NEW.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.non_human_identities','$.oidc_provider','$.phone','$.tenants'))
  ) WHERE json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object' GROUP BY key HAVING count(*) = 1 OR count(DISTINCT type) > 1 OR count(DISTINCT value) > 1
 ))) > 0
BEGIN
 INSERT INTO audit_events(id,project_id,event_type,actor,target,success,details,occurred_at_ms)
  SELECT lower(hex(randomblob(16))), OLD.id, revoked.event_type, 'system:non_human_identity_delegation_authority', revoked.id, 1,
   json_object('cause','project_settings','owner_id',revoked.owner_id,'changed',json((SELECT json_group_array(key ORDER BY ord, key) FROM (
    SELECT 0 AS ord, 'status' AS key WHERE OLD.status IS NOT NEW.status
    UNION ALL
    SELECT 1, 'config_json' WHERE NOT (json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object') AND OLD.config_json IS NOT NEW.config_json
    UNION ALL
    SELECT 1, key FROM (
     SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(OLD.config_json,'$.products')='object' THEN json_set(OLD.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(OLD.config_json,'$.products'))) ELSE OLD.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.non_human_identities','$.oidc_provider','$.phone','$.tenants'))
     UNION ALL
     SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(NEW.config_json,'$.products')='object' THEN json_set(NEW.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(NEW.config_json,'$.products'))) ELSE NEW.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.non_human_identities','$.oidc_provider','$.phone','$.tenants'))
    ) WHERE json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object' GROUP BY key HAVING count(*) = 1 OR count(DISTINCT type) > 1 OR count(DISTINCT value) > 1
   )))),
   MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER))
  FROM (
   SELECT 'non_human_identity_delegation_revoked' AS event_type, a.owner_id, a.id FROM non_human_identity_authorizations a WHERE a.project_id=OLD.id AND a.revoked_at_ms=0
    AND a.owner_id<>''
  ) revoked;
 UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.id AND revoked_at_ms=0;
END;
