-- 0079_add_non_human_identity_sign_in.down.sql
--
-- Restores the schema of 0078, with its four tables empty: what the up
-- migration dropped is gone, and so are the provisioner credentials it
-- deleted. Every key an identity enrolled since, every session it opened and
-- what is kept beside its account are dropped; the accounts stay.
--
-- The sessions an identity opened are revoked first, each in its sessions row,
-- the record an access token is checked against: dropping
-- non_human_identity_sessions would otherwise leave those records live, and a
-- token an identity was issued would go on authenticating under the schema
-- that no longer knows it opened one. Each project in turn, as sessions is
-- under FORCE ROW LEVEL SECURITY, with app.current_project_id set for the
-- transaction as 0079 does.
SET LOCAL lock_timeout = '10s';

DO $$
DECLARE
    project TEXT;
BEGIN
    FOR project IN SELECT id FROM projects LOOP
        PERFORM set_config('app.current_project_id', project, true);
        UPDATE sessions SET revoked_at_ms = GREATEST(1, (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT)
         WHERE project_id = project AND revoked_at_ms = 0
           AND sid IN (SELECT sid FROM non_human_identity_sessions WHERE project_id = project);
    END LOOP;
    PERFORM set_config('app.current_project_id', '', true);
END $$;

CREATE OR REPLACE FUNCTION agent_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','phone','tenants']
 END
$$;

DROP TRIGGER non_human_identity_session_tenant ON non_human_identity_sessions;
DROP FUNCTION require_non_human_identity_tenant_member();
DROP TRIGGER non_human_identity_tenant_deleted ON tenants;
DROP TRIGGER non_human_identity_tenant_stopped ON tenants;
DROP TRIGGER non_human_identity_membership_removed ON tenant_memberships;
DROP TRIGGER non_human_identity_membership_ended ON tenant_memberships;
DROP FUNCTION end_non_human_identity_tenant_sessions_of_tenant();
DROP FUNCTION end_non_human_identity_membership_sessions();
DROP FUNCTION end_non_human_identity_tenant_sessions(TEXT, TEXT, TEXT);
DROP TRIGGER non_human_identity_reactivated ON users;
DROP FUNCTION mark_non_human_identity_reactivated();
DROP TRIGGER non_human_identity_owner_update ON users;
DROP TRIGGER non_human_identity_owner_delete ON users;
DROP FUNCTION mark_non_human_identity_owned();
DROP FUNCTION mark_non_human_identities_unowned();
DROP TABLE non_human_identity_states;
DROP TABLE non_human_identity_sessions;
DROP TABLE non_human_identity_assertions;
DROP TABLE non_human_identity_retired_keys;
DROP TABLE non_human_identity_keys;
DROP INDEX users_project_id_id_key;

ALTER TABLE project_credentials DROP CONSTRAINT project_credentials_kind_check;
ALTER TABLE project_credentials ADD CONSTRAINT project_credentials_kind_check
    CHECK (kind IN ('publishable','secret','mtls','directory_reader','non_human_identity_key_provisioner','tenant_operator','managed_child_reader','account_classifier'));

CREATE TABLE non_human_identity_keys (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 id TEXT COLLATE "C" NOT NULL,
 external_id TEXT COLLATE "C" NOT NULL,
 agent_user_id TEXT NOT NULL,
 public_key BYTEA NOT NULL,
 algorithm TEXT NOT NULL CONSTRAINT non_human_identity_keys_algorithm_check CHECK (algorithm IN ('ed25519','ecdsa_p256')),
 created_at_ms BIGINT NOT NULL CONSTRAINT non_human_identity_keys_created_at_ms_check CHECK (created_at_ms > 0),
 revoked_at_ms BIGINT NOT NULL DEFAULT 0,
 revocation_reason TEXT NOT NULL DEFAULT '' CONSTRAINT non_human_identity_keys_check CHECK ((revoked_at_ms = 0) = (revocation_reason = '')),
 approval_id TEXT NOT NULL DEFAULT '',
 approved_by_user_id TEXT NOT NULL DEFAULT '',
 agent_owner_user_id TEXT NOT NULL DEFAULT '',
 provisioner_credential_id TEXT NOT NULL DEFAULT '',
 labels JSONB NOT NULL DEFAULT '{}' CONSTRAINT non_human_identity_keys_labels_check CHECK (jsonb_typeof(labels) = 'object'),
 PRIMARY KEY (project_id, id),
 CONSTRAINT non_human_identity_keys_project_id_external_id_key UNIQUE (project_id, external_id),
 CONSTRAINT non_human_identity_keys_project_id_public_key_key UNIQUE (project_id, public_key),
 CONSTRAINT non_human_identity_keys_approved CHECK ((approval_id = '') = (approved_by_user_id = '') AND (approval_id <> '' OR revoked_at_ms <> 0)),
 CONSTRAINT non_human_identity_keys_bound CHECK (revoked_at_ms <> 0 OR (agent_owner_user_id <> '' AND provisioner_credential_id <> ''))
);
CREATE INDEX non_human_identity_keys_revoked_idx ON non_human_identity_keys (project_id, revoked_at_ms, id) WHERE revoked_at_ms <> 0;
CREATE INDEX non_human_identity_keys_agent_idx ON non_human_identity_keys (project_id, agent_user_id, id);
ALTER TABLE non_human_identity_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY non_human_identity_keys_project_isolation ON non_human_identity_keys
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE non_human_identity_key_challenges (
 project_id TEXT NOT NULL,
 id TEXT NOT NULL,
 key_id TEXT COLLATE "C" NOT NULL,
 message TEXT NOT NULL,
 created_at_ms BIGINT NOT NULL,
 expires_at_ms BIGINT NOT NULL CONSTRAINT non_human_identity_key_challenges_check CHECK (expires_at_ms > created_at_ms),
 PRIMARY KEY (project_id, id),
 FOREIGN KEY (project_id, key_id) REFERENCES non_human_identity_keys (project_id, id) ON DELETE CASCADE
);
CREATE INDEX non_human_identity_key_challenges_key_idx ON non_human_identity_key_challenges (project_id, key_id, expires_at_ms);
CREATE INDEX non_human_identity_key_challenges_sweep_idx ON non_human_identity_key_challenges (project_id, expires_at_ms, id);
ALTER TABLE non_human_identity_key_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_key_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY non_human_identity_key_challenges_project_isolation ON non_human_identity_key_challenges
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE non_human_identity_key_approvals (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 id TEXT COLLATE "C" NOT NULL,
 approved_by_user_id TEXT NOT NULL CONSTRAINT non_human_identity_key_approvals_approved_by_user_id_check CHECK (approved_by_user_id <> ''),
 agent_user_id TEXT NOT NULL,
 created_at_ms BIGINT NOT NULL CONSTRAINT non_human_identity_key_approvals_created_at_ms_check CHECK (created_at_ms > 0),
 expires_at_ms BIGINT NOT NULL CONSTRAINT non_human_identity_key_approvals_check CHECK (expires_at_ms > created_at_ms),
 used_at_ms BIGINT NOT NULL DEFAULT 0,
 used_external_id TEXT COLLATE "C" NOT NULL DEFAULT '' CONSTRAINT non_human_identity_key_approvals_check1 CHECK ((used_at_ms = 0) = (used_external_id = '')),
 agent_owner_user_id TEXT NOT NULL DEFAULT '',
 labels JSONB NOT NULL DEFAULT '{}' CONSTRAINT non_human_identity_key_approvals_labels_check CHECK (jsonb_typeof(labels) = 'object'),
 PRIMARY KEY (project_id, id)
);
CREATE INDEX non_human_identity_key_approvals_sweep_idx ON non_human_identity_key_approvals (project_id, expires_at_ms, id);
ALTER TABLE non_human_identity_key_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_key_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY non_human_identity_key_approvals_project_isolation ON non_human_identity_key_approvals
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE non_human_identity_key_revoked_external_ids (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 external_id TEXT COLLATE "C" NOT NULL,
 revoked_at_ms BIGINT NOT NULL CONSTRAINT non_human_identity_key_revoked_external_ids_revoked_at_ms_check CHECK (revoked_at_ms > 0),
 revocation_reason TEXT NOT NULL CONSTRAINT non_human_identity_key_revoked_external_ids_reason_check CHECK (revocation_reason <> ''),
 PRIMARY KEY (project_id, external_id)
);
CREATE INDEX non_human_identity_key_revoked_external_ids_sweep_idx ON non_human_identity_key_revoked_external_ids (project_id, revoked_at_ms, external_id);
ALTER TABLE non_human_identity_key_revoked_external_ids ENABLE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_key_revoked_external_ids FORCE ROW LEVEL SECURITY;
CREATE POLICY non_human_identity_key_revoked_external_ids_project_isolation ON non_human_identity_key_revoked_external_ids
    USING (project_id = current_setting('app.current_project_id', true));
