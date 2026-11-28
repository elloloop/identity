-- 0035_scope_project_agent_revocation.down.sql
--
-- Restores 0025's project trigger, which revokes every agent machine and
-- agent authorization in the project on any change to config_json or status
-- and records nothing in audit_events. Nothing is revoked by the down
-- migration itself, and the audit events the trigger wrote stay.
BEGIN;

DROP TRIGGER agent_oauth_project_policy;
CREATE TRIGGER agent_oauth_project_policy AFTER UPDATE OF config_json,status ON projects WHEN OLD.config_json IS NOT NEW.config_json OR OLD.status IS NOT NEW.status BEGIN UPDATE agent_machines SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.id AND revoked_at_ms=0; UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.id AND revoked_at_ms=0; END;

COMMIT;
