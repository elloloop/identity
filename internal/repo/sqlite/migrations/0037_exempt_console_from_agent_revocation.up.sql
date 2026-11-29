-- 0037_exempt_console_from_agent_revocation.up.sql
--
-- SQLite mirror of postgres 0076: a change to the console section of
-- config_json, which only the project console reads and no agent owner's
-- admission does, leaves the project's agent machines and agent
-- authorizations standing. The trigger is 0035's with console added to the
-- settings it ignores, in each of the four places 0035 writes them out.
BEGIN;

DROP TRIGGER agent_oauth_project_policy;
CREATE TRIGGER agent_oauth_project_policy AFTER UPDATE OF config_json,status ON projects
WHEN json_array_length((SELECT json_group_array(key) FROM (
  SELECT 'status' AS key WHERE OLD.status IS NOT NEW.status
  UNION ALL
  SELECT 'config_json' WHERE NOT (json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object') AND OLD.config_json IS NOT NEW.config_json
  UNION ALL
  SELECT key FROM (
   SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(OLD.config_json,'$.products')='object' THEN json_set(OLD.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(OLD.config_json,'$.products'))) ELSE OLD.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.phone','$.tenants'))
   UNION ALL
   SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(NEW.config_json,'$.products')='object' THEN json_set(NEW.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(NEW.config_json,'$.products'))) ELSE NEW.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.phone','$.tenants'))
  ) WHERE json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object' GROUP BY key HAVING count(*) = 1 OR count(DISTINCT type) > 1 OR count(DISTINCT value) > 1
 ))) > 0
BEGIN
 INSERT INTO audit_events(id,project_id,event_type,actor,target,success,details,occurred_at_ms)
  SELECT lower(hex(randomblob(16))), OLD.id, revoked.event_type, 'system:agent_authority', revoked.id, 1,
   json_object('cause','project_settings','owner_id',revoked.owner_id,'changed',json((SELECT json_group_array(key ORDER BY ord, key) FROM (
    SELECT 0 AS ord, 'status' AS key WHERE OLD.status IS NOT NEW.status
    UNION ALL
    SELECT 1, 'config_json' WHERE NOT (json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object') AND OLD.config_json IS NOT NEW.config_json
    UNION ALL
    SELECT 1, key FROM (
     SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(OLD.config_json,'$.products')='object' THEN json_set(OLD.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(OLD.config_json,'$.products'))) ELSE OLD.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.phone','$.tenants'))
     UNION ALL
     SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(NEW.config_json,'$.products')='object' THEN json_set(NEW.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(NEW.config_json,'$.products'))) ELSE NEW.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.phone','$.tenants'))
    ) WHERE json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object' GROUP BY key HAVING count(*) = 1 OR count(DISTINCT type) > 1 OR count(DISTINCT value) > 1
   )))),
   MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER))
  FROM (
   SELECT 'agent_machine_revoked' AS event_type, owner_id, id FROM agent_machines WHERE project_id=OLD.id AND revoked_at_ms=0
   UNION ALL
   SELECT 'agent_oauth_revoked', a.owner_id, a.id FROM agent_authorizations a WHERE a.project_id=OLD.id AND a.revoked_at_ms=0
    AND a.owner_id<>'' AND NOT EXISTS (SELECT 1 FROM agent_machines m WHERE m.project_id=a.project_id AND m.id=a.machine_id AND m.revoked_at_ms=0)
  ) revoked;
 UPDATE agent_machines SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.id AND revoked_at_ms=0;
 UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.id AND revoked_at_ms=0;
END;

COMMIT;
