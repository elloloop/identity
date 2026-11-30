-- 0080_remove_agent_machines.up.sql
--
-- Agent machines are removed (ADR-0025, which supersedes ADR-0017): a
-- non-human identity signs in by itself, with a key of its own, and a second
-- way for a machine to act as many identities is a second set of rules.
--
-- Removed:
--   - agent_machines and agent_machine_challenges, with every row, which
--     revokes every registration at once, and revoke_agent_machine_children,
--     the function of the trigger that went with agent_machines;
--   - the delegations a machine held: the agent_authorizations rows with a
--     machine_id. They are deleted rather than left revoked, since without
--     the column nothing would tell them from a grant an owner approved;
--   - agent_authorizations.machine_id and its two indexes;
--   - the agent_machine grant type from each OAuth client's stored
--     registration, which the server no longer accepts. The client's
--     revision is left as it is: the grants its owners approved do not
--     depend on that grant type, and a new revision would revoke them all.
-- The accounts, the OAuth clients and the grants owners approved are kept.
-- The agent_machine_* rows of audit_events are history and stay.
--
-- Six functions name what is dropped here. PostgreSQL does not record what a
-- PL/pgSQL body reads or writes, so dropping agent_machines would leave them
-- in place and each would fail the statement that fires it: a change of a
-- user's password, email or status, a user's or a guardian edge's deletion,
-- an OAuth client's new revision, a project settings or login-policy write,
-- a tenant's or a verified domain's change, the end of a session. Each is
-- replaced in this file, before the drop, with its latest definition less
-- the machine statement, and nothing else changed:
--   - revoke_agent_oauth_user_authority, _client_authority and
--     _guardian_authority (0042) no longer revoke the owner's or the client's
--     machines;
--   - revoke_agent_oauth_session_authority (0042) no longer tests
--     machine_id, which is the column dropped;
--   - invalidate_agent_oauth_project (0071) no longer revokes the project's
--     machines, nor records them as agent_machine_revoked;
--   - invalidate_agent_oauth_governed (0046) no longer revokes the governed
--     users' machines.
-- Their signatures are the same, so the triggers that call them are left
-- alone.
--
-- The deletes and the registration rewrite run under FORCE ROW LEVEL
-- SECURITY, one project at a time, with app.current_project_id set for the
-- transaction as the triggers of 0041 set it.
--
-- Locks, each held until commit: DROP TABLE takes ACCESS EXCLUSIVE on the two
-- dropped tables and, to remove their foreign keys, on projects and
-- oauth_clients; DROP COLUMN takes it on agent_authorizations. All are
-- catalog changes: no table is rewritten. lock_timeout bounds the wait to
-- acquire each. On a timeout, or any failure, the file rolls back and version
-- 80 is left dirty: `identity migrate force 79`, then `identity migrate`
-- again.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION revoke_agent_oauth_user_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR agent_id=OLD.id) AND revoked_at_ms=0;
 RETURN NULL;
END; $$;
CREATE OR REPLACE FUNCTION revoke_agent_oauth_session_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND human_sid=OLD.sid AND revoked_at_ms=0;
 RETURN NULL;
END; $$;
CREATE OR REPLACE FUNCTION revoke_agent_oauth_client_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND client_id=OLD.id AND revoked_at_ms=0;
 RETURN NULL;
END; $$;
CREATE OR REPLACE FUNCTION revoke_agent_oauth_guardian_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

CREATE OR REPLACE FUNCTION invalidate_agent_oauth_project(affected_project TEXT, cause JSONB) RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE prior_project TEXT := current_setting('app.current_project_id',true);
BEGIN
 PERFORM set_config('app.current_project_id',affected_project,true);
 WITH revoked AS (
  UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
   WHERE project_id=affected_project AND revoked_at_ms=0 RETURNING id,owner_id,revoked_at_ms)
 INSERT INTO audit_events(id,project_id,event_type,actor,target,success,details,occurred_at_ms)
  SELECT replace(gen_random_uuid()::text,'-',''),affected_project,'agent_oauth_revoked','system:agent_authority',id,TRUE,
   cause || jsonb_build_object('owner_id',owner_id),revoked_at_ms FROM revoked WHERE owner_id<>'';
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
  UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
   WHERE project_id=affected_project AND revoked_at_ms=0
     AND (owner_id = ANY(governed) OR agent_id = ANY(governed));
 END IF;
 PERFORM set_config('app.current_project_id',COALESCE(prior_project,''),true);
END; $$;

DO $$
DECLARE
    project TEXT;
BEGIN
    FOR project IN SELECT id FROM projects LOOP
        PERFORM set_config('app.current_project_id', project, true);
        DELETE FROM agent_authorizations
         WHERE project_id = project AND machine_id IS NOT NULL;
        UPDATE oauth_clients
           SET registration_json = jsonb_set(registration_json, '{grant_types}', (registration_json->'grant_types') - 'agent_machine')
         WHERE project_id = project AND jsonb_typeof(registration_json->'grant_types') = 'array'
           AND registration_json->'grant_types' ? 'agent_machine';
    END LOOP;
END $$;

DROP INDEX agent_authorizations_machine_key_idx;
DROP INDEX agent_authorizations_machine_agent_idx;
ALTER TABLE agent_authorizations DROP COLUMN machine_id;

DROP TABLE agent_machine_challenges;
DROP TABLE agent_machines;
DROP FUNCTION revoke_agent_machine_children();
