-- 0079_bind_and_expire_non_human_identity_keys.down.sql
--
-- Restores the schema and functions of 0078. What does not survive:
--   - a key's expiry: a key that had expired works again under the previous
--     release, which knows no expiry, so revoke such keys first;
--   - the reasons the previous release cannot show: owner_changed and
--     authority_changed become removed;
--   - what an approval named beyond its agent and labels, and every one-time
--     id a key has used. Unused approvals are deleted: the previous release
--     would let one register any key that carries its labels.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION agent_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','phone','tenants']
 END
$$;

CREATE OR REPLACE FUNCTION invalidate_agent_oauth_governed(affected_project TEXT, affected_tenants TEXT[], affected_domains TEXT[])
RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE
 prior_project TEXT := current_setting('app.current_project_id',true);
 governed TEXT[];
BEGIN
 PERFORM set_config('app.current_project_id',affected_project,true);
 governed := ARRAY(SELECT m.user_id FROM tenant_memberships m
                    WHERE m.project_id=affected_project AND m.tenant_id = ANY(affected_tenants));
 IF cardinality(affected_domains) > 0 THEN
  governed := governed || ARRAY(SELECT d.user_id FROM agent_oauth_domain_users(affected_project,affected_domains) d);
 END IF;
 IF cardinality(governed) > 0 THEN
  UPDATE agent_machines SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
   WHERE project_id=affected_project AND revoked_at_ms=0 AND owner_id = ANY(governed);
  UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
   WHERE project_id=affected_project AND revoked_at_ms=0
     AND (owner_id = ANY(governed) OR agent_id = ANY(governed));
 END IF;
 PERFORM set_config('app.current_project_id',COALESCE(prior_project,''),true);
END; $$;

CREATE OR REPLACE FUNCTION invalidate_agent_oauth_project(affected_project TEXT, cause JSONB) RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE prior_project TEXT := current_setting('app.current_project_id',true);
BEGIN
 PERFORM set_config('app.current_project_id',affected_project,true);
 WITH revoked AS (
  UPDATE agent_machines SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
   WHERE project_id=affected_project AND revoked_at_ms=0 RETURNING id,owner_id,revoked_at_ms)
 INSERT INTO audit_events(id,project_id,event_type,actor,target,success,details,occurred_at_ms)
  SELECT replace(gen_random_uuid()::text,'-',''),affected_project,'agent_machine_revoked','system:agent_authority',id,TRUE,
   cause || jsonb_build_object('owner_id',owner_id),revoked_at_ms FROM revoked;
 WITH revoked AS (
  UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
   WHERE project_id=affected_project AND revoked_at_ms=0 RETURNING id,owner_id,revoked_at_ms)
 INSERT INTO audit_events(id,project_id,event_type,actor,target,success,details,occurred_at_ms)
  SELECT replace(gen_random_uuid()::text,'-',''),affected_project,'agent_oauth_revoked','system:agent_authority',id,TRUE,
   cause || jsonb_build_object('owner_id',owner_id),revoked_at_ms FROM revoked WHERE owner_id<>'';
 PERFORM set_config('app.current_project_id',COALESCE(prior_project,''),true);
END; $$;

CREATE OR REPLACE FUNCTION revoke_agent_oauth_guardian_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_machines SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0;
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

CREATE OR REPLACE FUNCTION revoke_agent_oauth_user_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_machines SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.id AND revoked_at_ms=0;
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR agent_id=OLD.id) AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

DROP FUNCTION end_non_human_identity_keys(TEXT, TEXT[], TEXT, JSONB);

DROP TABLE non_human_identity_key_assertions;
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

DO $$
DECLARE
 prior_project TEXT := current_setting('app.current_project_id', true);
 project TEXT;
BEGIN
 FOR project IN SELECT id FROM projects ORDER BY id LOOP
  PERFORM set_config('app.current_project_id', project, true);
  UPDATE non_human_identity_keys SET revocation_reason = 'unenrolled' WHERE revocation_reason = 'deprovisioned';
  UPDATE non_human_identity_keys SET revocation_reason = 'removed' WHERE revocation_reason IN ('owner_changed', 'authority_changed');
  UPDATE non_human_identity_key_revoked_external_ids SET revocation_reason = 'unenrolled' WHERE revocation_reason = 'deprovisioned';
  DELETE FROM non_human_identity_key_approvals WHERE used_external_id = '';
 END LOOP;
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
END; $$;

DROP INDEX non_human_identity_keys_approver_idx;
DROP INDEX non_human_identity_keys_owner_idx;
DROP INDEX non_human_identity_keys_stops_idx;
CREATE INDEX non_human_identity_keys_revoked_idx ON non_human_identity_keys (project_id, revoked_at_ms, id) WHERE revoked_at_ms <> 0;
ALTER TABLE non_human_identity_keys
    DROP CONSTRAINT non_human_identity_keys_stops_check,
    DROP CONSTRAINT non_human_identity_keys_expires_at_ms_check,
    DROP COLUMN expires_at_ms;
ALTER TABLE non_human_identity_key_approvals
    DROP COLUMN lifetime_ms,
    DROP COLUMN public_key_sha256,
    DROP COLUMN external_id;
