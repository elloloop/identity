-- 0071_scope_project_agent_revocation.up.sql
--
-- A project settings write revokes the project's agent machines and agent
-- authorizations only when it changes a setting their authority depends on.
-- 0041's trigger fired on any change to config_json, so a write that changed
-- only branding, a sign-up mode, an allowed CORS origin or a phone setting
-- revoked every agent machine and grant in the project, and every owner had
-- to sign in again to register their machines.
--
-- agent_authority_settings is the part of config_json agent authority depends
-- on: the whole blob without the settings no agent owner's admission reads.
-- Those are
--   - branding, and each product's branding (products.<slug>.branding): the
--     text and look of mail and pages;
--   - cors: which browser origins may call the API;
--   - email_delivery: whether transactional mail is sent;
--   - accounts: the account-address domain and who may create an account;
--   - tenants: whether a signed-in user may create a tenant;
--   - phone: phone verification;
--   - anonymous: anonymous sign-in, whose accounts never own an agent;
--   - guardian: the step-up a guardian's actions on a child need.
-- Every other key, one this file does not know included, is kept, so a new
-- setting revokes until a later migration says it does not. A status change
-- still revokes everything, as does a config_json that is not an object.
--
-- agent_authority_changes names the kept keys whose value differs, or
-- config_json when either side is not an object. The trigger revokes only
-- when it names one or the status changes, and passes the names to
-- invalidate_agent_oauth_project, which now records each machine and grant it
-- revokes in audit_events (agent_machine_revoked, agent_oauth_revoked): actor
-- system:agent_authority, since the database cannot tell who wrote the
-- change, target the machine or grant, and details the cause, the owner_id
-- and the names. A request no owner has approved is revoked unrecorded. A
-- login-policy change revokes project-wide as before and is recorded the same
-- way. A write that revokes nothing records nothing.
--
-- Locks: DROP TRIGGER takes ACCESS EXCLUSIVE on projects, blocking reads and
-- writes of it for as long as the catalog change takes. lock_timeout bounds
-- the wait to acquire it. On a timeout the file rolls back and version 71 is
-- left dirty: `identity migrate force 70`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE FUNCTION agent_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','cors','email_delivery','guardian','phone','tenants']
 END
$$;

CREATE FUNCTION agent_authority_changes(before JSONB, after JSONB) RETURNS TEXT[] LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE
  WHEN jsonb_typeof(b) = 'object' AND jsonb_typeof(a) = 'object' THEN ARRAY(
   SELECT key FROM (SELECT jsonb_object_keys(b) UNION SELECT jsonb_object_keys(a)) keys(key)
    WHERE b->key IS DISTINCT FROM a->key ORDER BY key)
  WHEN b IS DISTINCT FROM a THEN ARRAY['config_json']
  ELSE ARRAY[]::TEXT[]
 END
 FROM (SELECT agent_authority_settings(before), agent_authority_settings(after)) settings(b, a)
$$;

DROP FUNCTION invalidate_agent_oauth_project(TEXT);
CREATE FUNCTION invalidate_agent_oauth_project(affected_project TEXT, cause JSONB) RETURNS VOID LANGUAGE plpgsql AS $$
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

CREATE OR REPLACE FUNCTION revoke_agent_oauth_project_policy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE changed TEXT[] := agent_authority_changes(OLD.config_json, NEW.config_json);
BEGIN
 IF OLD.status IS DISTINCT FROM NEW.status THEN
  changed := array_prepend('status', changed);
 END IF;
 IF cardinality(changed) = 0 THEN
  RETURN NULL;
 END IF;
 PERFORM invalidate_agent_oauth_project(OLD.id, jsonb_build_object('cause','project_settings','changed',to_jsonb(changed)));
 RETURN NULL;
END; $$;

CREATE OR REPLACE FUNCTION revoke_agent_oauth_governance_policy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  PERFORM invalidate_agent_oauth_project(NEW.project_id, jsonb_build_object('cause','login_policy'));
 ELSE
  PERFORM invalidate_agent_oauth_project(OLD.project_id, jsonb_build_object('cause','login_policy'));
 END IF;
 RETURN NULL;
END; $$;

DROP TRIGGER agent_oauth_project_policy ON projects;
CREATE TRIGGER agent_oauth_project_policy AFTER UPDATE OF config_json,status ON projects FOR EACH ROW
 WHEN (OLD.config_json IS DISTINCT FROM NEW.config_json OR OLD.status IS DISTINCT FROM NEW.status)
 EXECUTE FUNCTION revoke_agent_oauth_project_policy();
