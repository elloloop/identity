-- 0071_scope_project_agent_revocation.down.sql
--
-- Restores 0041's project trigger, which revokes every agent machine and
-- agent authorization in the project on any change to config_json or status,
-- and 0042's invalidate_agent_oauth_project, which records nothing in
-- audit_events. Nothing is revoked by the down migration itself, and the
-- audit events the trigger wrote stay. lock_timeout bounds the wait for the
-- locks, as the up migration does.
SET LOCAL lock_timeout = '10s';

DROP TRIGGER agent_oauth_project_policy ON projects;

DROP FUNCTION invalidate_agent_oauth_project(TEXT, JSONB);
CREATE FUNCTION invalidate_agent_oauth_project(affected_project TEXT) RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE prior_project TEXT := current_setting('app.current_project_id',true);
BEGIN
 PERFORM set_config('app.current_project_id',affected_project,true);
 UPDATE agent_machines SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=affected_project AND revoked_at_ms=0;
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=affected_project AND revoked_at_ms=0;
 PERFORM set_config('app.current_project_id',COALESCE(prior_project,''),true);
END; $$;

CREATE OR REPLACE FUNCTION revoke_agent_oauth_project_policy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 PERFORM invalidate_agent_oauth_project(OLD.id);
 RETURN NULL;
END; $$;

CREATE OR REPLACE FUNCTION revoke_agent_oauth_governance_policy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  PERFORM invalidate_agent_oauth_project(NEW.project_id);
 ELSE
  PERFORM invalidate_agent_oauth_project(OLD.project_id);
 END IF;
 RETURN NULL;
END; $$;

CREATE TRIGGER agent_oauth_project_policy AFTER UPDATE OF config_json,status ON projects FOR EACH ROW WHEN (OLD.config_json IS DISTINCT FROM NEW.config_json OR OLD.status IS DISTINCT FROM NEW.status) EXECUTE FUNCTION revoke_agent_oauth_project_policy();

DROP FUNCTION agent_authority_changes(JSONB, JSONB);
DROP FUNCTION agent_authority_settings(JSONB);
