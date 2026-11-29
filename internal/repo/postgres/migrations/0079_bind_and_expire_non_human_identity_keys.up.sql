-- 0079_bind_and_expire_non_human_identity_keys.up.sql
--
-- Non-human identity keys (ADR-0024, decision 7):
--
--   - An approval names the whole registration it approves. It gains the
--     external id, the SHA-256 of the key's DER SubjectPublicKeyInfo and the
--     lifetime asked for (0: the project's maximum); its labels become all
--     of the key's labels, not a subset. An approval made before this file
--     names neither an external id nor a key, so it can register nothing:
--     the unused ones are deleted here, and a person approves again. A used
--     one is filled in from the key it registered.
--   - Every key expires. Each existing key gets 90 days from now, the
--     default maximum: no key stops because of the upgrade, and none is left
--     without an end. A key is never stored as revoked at or after its
--     expiry (the _stops check), so "when it stops" is one comparison.
--   - The key's holder signs its own assertion and needs no challenge, so
--     the challenges table goes. non_human_identity_key_assertions remembers
--     each one-time id a key has used until the assertion expires.
--   - The revocation reason 'unenrolled' becomes 'deprovisioned', on keys and
--     on external ids revoked before they had a key.
--   - Whatever ends an agent machine ends keys. end_non_human_identity_keys
--     deletes the unused approvals that stand on the accounts given (as the
--     agent, its owner or the approver; every account when the list is
--     NULL), then stops each key that stands on them and still works, and
--     records each in audit_events (non_human_identity_key_revoked, actor
--     system:agent_authority, as 0071 records machines). The four functions
--     that end agent machines and agent authorizations call it: an account
--     that changed or was deleted (0041, 0042), a deleted guardian edge
--     (0042), a project's settings or status or a login policy (0071), and a
--     tenant or verified domain (0046). Their bodies are otherwise unchanged.
--     Approvals go first: a registration consuming one holds its row, so the
--     change waits for it and then sees the key it committed, or deletes the
--     approval and the registration finds none. Both statements take their
--     rows in id order, so two changes that touch the same keys cannot
--     deadlock.
--   - The project setting non_human_identity_keys (the longest a key may
--     live) joins the settings agent authority does not depend on, so a
--     change to it revokes nothing (0071, 0076).
--
-- Clock: every time this file's functions write is clock_timestamp(), the
-- database's, as the triggers of 0041 already do.
--
-- Row-level security is forced on these tables (0016, 0050, 0055, 0077), so
-- the rows are rewritten project by project with app.current_project_id set,
-- as in 0078. A role that bypasses it sees every row in the first pass and
-- the rest are no-ops.
--
-- Locks: the ALTER TABLEs take ACCESS EXCLUSIVE on the three key tables for
-- a catalog change each (the new columns have constant defaults, so no table
-- is rewritten), and the two CHECKs scan non_human_identity_keys, which is
-- small. CREATE OR REPLACE FUNCTION locks no table. lock_timeout bounds the
-- wait to acquire each lock. On a timeout, or any failure, the file rolls
-- back and version 79 is left dirty: `identity migrate force 78`, then
-- `identity migrate` again.
SET LOCAL lock_timeout = '10s';

ALTER TABLE non_human_identity_keys ADD COLUMN expires_at_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE non_human_identity_key_approvals
    ADD COLUMN external_id TEXT COLLATE "C" NOT NULL DEFAULT '',
    ADD COLUMN public_key_sha256 BYTEA NOT NULL DEFAULT '\x',
    ADD COLUMN lifetime_ms BIGINT NOT NULL DEFAULT 0 CONSTRAINT non_human_identity_key_approvals_lifetime_ms_check CHECK (lifetime_ms >= 0);

DO $$
DECLARE
 prior_project TEXT := current_setting('app.current_project_id', true);
 project TEXT;
 now_ms BIGINT := (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;
 default_lifetime_ms CONSTANT BIGINT := 7776000000;
BEGIN
 FOR project IN SELECT id FROM projects ORDER BY id LOOP
  PERFORM set_config('app.current_project_id', project, true);
  UPDATE non_human_identity_keys SET expires_at_ms = now_ms + default_lifetime_ms WHERE expires_at_ms = 0;
  UPDATE non_human_identity_keys SET revocation_reason = 'deprovisioned' WHERE revocation_reason = 'unenrolled';
  UPDATE non_human_identity_key_revoked_external_ids SET revocation_reason = 'deprovisioned' WHERE revocation_reason = 'unenrolled';
  DELETE FROM non_human_identity_key_approvals WHERE used_external_id = '';
  UPDATE non_human_identity_key_approvals a SET external_id = a.used_external_id,
         public_key_sha256 = COALESCE((SELECT sha256(k.public_key) FROM non_human_identity_keys k
                                        WHERE k.project_id = a.project_id AND k.approval_id = a.id), '\x')
   WHERE a.external_id = '';
 END LOOP;
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
END; $$;

ALTER TABLE non_human_identity_keys ALTER COLUMN expires_at_ms DROP DEFAULT;
ALTER TABLE non_human_identity_keys
    ADD CONSTRAINT non_human_identity_keys_expires_at_ms_check CHECK (expires_at_ms > created_at_ms),
    ADD CONSTRAINT non_human_identity_keys_stops_check CHECK (revoked_at_ms < expires_at_ms);
ALTER TABLE non_human_identity_key_approvals
    ALTER COLUMN external_id DROP DEFAULT,
    ALTER COLUMN public_key_sha256 DROP DEFAULT,
    ALTER COLUMN lifetime_ms DROP DEFAULT;
-- The sweep finds keys by when they stopped: their revocation, else their
-- expiry.
DROP INDEX non_human_identity_keys_revoked_idx;
CREATE INDEX non_human_identity_keys_stops_idx
    ON non_human_identity_keys (project_id, (CASE WHEN revoked_at_ms <> 0 THEN revoked_at_ms ELSE expires_at_ms END), id);
-- What ends keys finds them by each account they stand on; the agent's are
-- indexed already (0077).
CREATE INDEX non_human_identity_keys_owner_idx ON non_human_identity_keys (project_id, agent_owner_user_id, id);
CREATE INDEX non_human_identity_keys_approver_idx ON non_human_identity_keys (project_id, approved_by_user_id, id);

DROP TABLE non_human_identity_key_challenges;
CREATE TABLE non_human_identity_key_assertions (
 project_id TEXT NOT NULL,
 key_id TEXT COLLATE "C" NOT NULL,
 jti TEXT COLLATE "C" NOT NULL,
 expires_at_ms BIGINT NOT NULL,
 PRIMARY KEY (project_id, key_id, jti),
 FOREIGN KEY (project_id, key_id) REFERENCES non_human_identity_keys (project_id, id) ON DELETE CASCADE
);
CREATE INDEX non_human_identity_key_assertions_sweep_idx ON non_human_identity_key_assertions (project_id, expires_at_ms, key_id, jti);
ALTER TABLE non_human_identity_key_assertions ENABLE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_key_assertions FORCE ROW LEVEL SECURITY;
CREATE POLICY non_human_identity_key_assertions_project_isolation ON non_human_identity_key_assertions
    USING (project_id = current_setting('app.current_project_id', true));

-- The caller has set app.current_project_id to affected_project.
CREATE FUNCTION end_non_human_identity_keys(affected_project TEXT, affected_users TEXT[], ended_for TEXT, cause JSONB)
RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE ended_at_ms BIGINT;
BEGIN
 DELETE FROM non_human_identity_key_approvals WHERE project_id = affected_project AND id IN (
  SELECT a.id FROM non_human_identity_key_approvals a
   WHERE a.project_id = affected_project AND a.used_external_id = ''
     AND (affected_users IS NULL OR a.agent_user_id = ANY(affected_users)
          OR a.agent_owner_user_id = ANY(affected_users) OR a.approved_by_user_id = ANY(affected_users))
   ORDER BY a.id FOR UPDATE);
 ended_at_ms := GREATEST(1, (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT);
 WITH ended AS (
  UPDATE non_human_identity_keys SET revoked_at_ms = ended_at_ms, revocation_reason = ended_for
   WHERE project_id = affected_project AND id IN (
    SELECT k.id FROM non_human_identity_keys k
     WHERE k.project_id = affected_project
       AND ended_at_ms < (CASE WHEN k.revoked_at_ms <> 0 THEN k.revoked_at_ms ELSE k.expires_at_ms END)
       AND (affected_users IS NULL OR k.agent_user_id = ANY(affected_users)
            OR k.agent_owner_user_id = ANY(affected_users) OR k.approved_by_user_id = ANY(affected_users))
     ORDER BY k.id FOR UPDATE)
   RETURNING id, external_id, agent_user_id, revoked_at_ms)
 INSERT INTO audit_events(id,project_id,event_type,actor,target,success,details,occurred_at_ms)
  SELECT replace(gen_random_uuid()::text,'-',''),affected_project,'non_human_identity_key_revoked','system:agent_authority',id,TRUE,
   cause || jsonb_build_object('external_id',external_id,'reason',ended_for,'key_registered',TRUE,'revoked_at_ms',revoked_at_ms,'agent_user_id',agent_user_id),
   revoked_at_ms FROM ended;
END; $$;

CREATE OR REPLACE FUNCTION revoke_agent_oauth_user_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_machines SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.id AND revoked_at_ms=0;
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR agent_id=OLD.id) AND revoked_at_ms=0;
 IF TG_OP = 'UPDATE' THEN
  IF OLD.owner_user_id IS DISTINCT FROM NEW.owner_user_id THEN
   PERFORM end_non_human_identity_keys(OLD.project_id, ARRAY[OLD.id], 'owner_changed', jsonb_build_object('cause','agent_owner','user_id',OLD.id));
   RETURN NULL;
  END IF;
  PERFORM end_non_human_identity_keys(OLD.project_id, ARRAY[OLD.id], 'authority_changed', jsonb_build_object('cause','account','user_id',OLD.id));
  RETURN NULL;
 END IF;
 PERFORM end_non_human_identity_keys(OLD.project_id, ARRAY[OLD.id], 'authority_changed', jsonb_build_object('cause','account_deleted','user_id',OLD.id));
 RETURN NULL;
END; $$;

CREATE OR REPLACE FUNCTION revoke_agent_oauth_guardian_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_machines SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0;
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0;
 PERFORM end_non_human_identity_keys(OLD.project_id, ARRAY[OLD.child_user_id], 'authority_changed', jsonb_build_object('cause','guardian','user_id',OLD.child_user_id));
 RETURN NULL;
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
 PERFORM end_non_human_identity_keys(affected_project, NULL, 'authority_changed', cause);
 PERFORM set_config('app.current_project_id',COALESCE(prior_project,''),true);
END; $$;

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
  PERFORM end_non_human_identity_keys(affected_project, governed, 'authority_changed', jsonb_build_object('cause','tenant_governance'));
 END IF;
 PERFORM set_config('app.current_project_id',COALESCE(prior_project,''),true);
END; $$;

CREATE OR REPLACE FUNCTION agent_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','non_human_identity_keys','phone','tenants']
 END
$$;
