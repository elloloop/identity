-- 0039_remove_agent_machines.up.sql
--
-- SQLite mirror of postgres 0080: agent machines are removed (ADR-0025, which
-- supersedes ADR-0017). agent_machines and agent_machine_challenges are
-- dropped with every row, the delegations a machine held (the
-- agent_authorizations rows with a machine_id) are deleted, machine_id and
-- its two indexes are dropped, and the agent_machine grant type leaves each
-- OAuth client's stored registration, at the client's revision as it is. The
-- accounts, the OAuth clients and the grants owners approved are kept, and
-- the agent_machine_* rows of audit_events stay.
--
-- Eight triggers name what is dropped: the two on users, the two on sessions
-- and those on refresh_tokens, oauth_clients, guardian_edges and projects. A
-- trigger left naming a dropped table fails the statement that fires it, and
-- one naming machine_id stops the column being dropped at all, so each is
-- dropped first and created again with its latest definition (0030 for
-- agent_oauth_user_update, 0037 for agent_oauth_project_policy, 0025 for the
-- rest) less the machine statement or test, and nothing else changed.
BEGIN;

DROP TRIGGER agent_oauth_user_update;
DROP TRIGGER agent_oauth_user_delete;
DROP TRIGGER agent_oauth_session_update;
DROP TRIGGER agent_oauth_session_delete;
DROP TRIGGER agent_oauth_refresh_delete;
DROP TRIGGER agent_oauth_client_update;
DROP TRIGGER agent_oauth_guardian_delete;
DROP TRIGGER agent_oauth_project_policy;
DROP TRIGGER agent_machine_revoke;

DELETE FROM agent_authorizations WHERE machine_id IS NOT NULL;
UPDATE oauth_clients
   SET registration_json = json_set(registration_json, '$.grant_types',
       json((SELECT json_group_array(value ORDER BY key) FROM json_each(registration_json, '$.grant_types') WHERE value <> 'agent_machine')))
 WHERE json_type(registration_json, '$.grant_types') = 'array'
   AND EXISTS (SELECT 1 FROM json_each(registration_json, '$.grant_types') WHERE value = 'agent_machine');

DROP INDEX agent_authorizations_machine_key_idx;
DROP INDEX agent_authorizations_machine_agent_idx;
ALTER TABLE agent_authorizations DROP COLUMN machine_id;
DROP TABLE agent_machine_challenges;
DROP TABLE agent_machines;

CREATE TRIGGER agent_oauth_user_update AFTER UPDATE OF password_hash,password_change_required,owner_user_id,kind,status,is_anonymous,merged_into_user_id,email,email_verified,idv_verified,date_of_birth_ms,date_of_birth_present,market,role ON users WHEN OLD.password_hash IS NOT NEW.password_hash OR OLD.password_change_required IS NOT NEW.password_change_required OR OLD.owner_user_id IS NOT NEW.owner_user_id OR OLD.kind IS NOT NEW.kind OR OLD.status IS NOT NEW.status OR OLD.is_anonymous IS NOT NEW.is_anonymous OR OLD.merged_into_user_id IS NOT NEW.merged_into_user_id OR OLD.email IS NOT NEW.email OR OLD.email_verified IS NOT NEW.email_verified OR OLD.idv_verified IS NOT NEW.idv_verified OR OLD.date_of_birth_ms IS NOT NEW.date_of_birth_ms OR OLD.date_of_birth_present IS NOT NEW.date_of_birth_present OR OLD.market IS NOT NEW.market OR OLD.role IS NOT NEW.role BEGIN UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR agent_id=OLD.id) AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_user_delete AFTER DELETE ON users BEGIN UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR agent_id=OLD.id) AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_session_update AFTER UPDATE OF revoked_at_ms ON sessions WHEN OLD.revoked_at_ms IS NOT NEW.revoked_at_ms BEGIN UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND human_sid=OLD.sid AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_session_delete AFTER DELETE ON sessions BEGIN UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND human_sid=OLD.sid AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_refresh_delete AFTER DELETE ON refresh_tokens BEGIN UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND human_sid=OLD.sid AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_client_update AFTER UPDATE OF revision ON oauth_clients WHEN OLD.revision IS NOT NEW.revision BEGIN UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND client_id=OLD.id AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_guardian_delete AFTER DELETE ON guardian_edges BEGIN UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_project_policy AFTER UPDATE OF config_json,status ON projects
WHEN json_array_length((SELECT json_group_array(key) FROM (
  SELECT 'status' AS key WHERE OLD.status IS NOT NEW.status
  UNION ALL
  SELECT 'config_json' WHERE NOT (json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object') AND OLD.config_json IS NOT NEW.config_json
  UNION ALL
  SELECT key FROM (
   SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(OLD.config_json,'$.products')='object' THEN json_set(OLD.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(OLD.config_json,'$.products'))) ELSE OLD.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.non_human_identities','$.phone','$.tenants'))
   UNION ALL
   SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(NEW.config_json,'$.products')='object' THEN json_set(NEW.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(NEW.config_json,'$.products'))) ELSE NEW.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.non_human_identities','$.phone','$.tenants'))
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
     SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(OLD.config_json,'$.products')='object' THEN json_set(OLD.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(OLD.config_json,'$.products'))) ELSE OLD.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.non_human_identities','$.phone','$.tenants'))
     UNION ALL
     SELECT key, type, value FROM json_each(json_remove(CASE WHEN json_type(NEW.config_json,'$.products')='object' THEN json_set(NEW.config_json,'$.products',(SELECT json_group_object(key,CASE type WHEN 'object' THEN json_remove(value,'$.branding') ELSE value END) FROM json_each(NEW.config_json,'$.products'))) ELSE NEW.config_json END,'$.accounts','$.anonymous','$.branding','$.console','$.cors','$.email_delivery','$.guardian','$.non_human_identities','$.phone','$.tenants'))
    ) WHERE json_type(OLD.config_json)='object' AND json_type(NEW.config_json)='object' GROUP BY key HAVING count(*) = 1 OR count(DISTINCT type) > 1 OR count(DISTINCT value) > 1
   )))),
   MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER))
  FROM (
   SELECT 'agent_oauth_revoked' AS event_type, a.owner_id, a.id FROM agent_authorizations a WHERE a.project_id=OLD.id AND a.revoked_at_ms=0
    AND a.owner_id<>''
  ) revoked;
 UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.id AND revoked_at_ms=0;
END;

COMMIT;
