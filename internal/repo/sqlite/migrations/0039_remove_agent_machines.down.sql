-- 0039_remove_agent_machines.down.sql
--
-- Restores the schema of 0037: agent_machines and agent_machine_challenges,
-- empty, with their indexes and trigger; agent_authorizations' machine_id,
-- null in every row, and its two indexes; and the eight triggers as 0025,
-- 0030 and 0037 last defined them, revoking machines again. What the up
-- migration removed is gone: the registrations, the delegations they held
-- and the agent_machine grant type of each OAuth client that had it.
BEGIN;

DROP TRIGGER agent_oauth_user_update;
DROP TRIGGER agent_oauth_user_delete;
DROP TRIGGER agent_oauth_session_update;
DROP TRIGGER agent_oauth_session_delete;
DROP TRIGGER agent_oauth_refresh_delete;
DROP TRIGGER agent_oauth_client_update;
DROP TRIGGER agent_oauth_guardian_delete;
DROP TRIGGER agent_oauth_project_policy;

CREATE TABLE agent_machines (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 id TEXT NOT NULL,
 owner_id TEXT NOT NULL,
 client_id TEXT NOT NULL,
 data_json TEXT NOT NULL,
 registration_json TEXT NOT NULL,
 revision INTEGER NOT NULL CHECK (revision > 0),
 revoked_at_ms INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(project_id,id),
 FOREIGN KEY(project_id,client_id) REFERENCES oauth_clients(project_id,id) ON DELETE CASCADE
);
CREATE INDEX agent_machines_owner_idx ON agent_machines(project_id,owner_id,id);
CREATE INDEX agent_machines_client_idx ON agent_machines(project_id,client_id);
ALTER TABLE agent_authorizations ADD COLUMN machine_id TEXT;
CREATE UNIQUE INDEX agent_authorizations_machine_agent_idx ON agent_authorizations(project_id,machine_id,agent_id) WHERE machine_id IS NOT NULL;
CREATE TRIGGER agent_machine_revoke AFTER UPDATE OF revoked_at_ms ON agent_machines WHEN OLD.revoked_at_ms=0 AND NEW.revoked_at_ms<>0 BEGIN UPDATE agent_authorizations SET revoked_at_ms=NEW.revoked_at_ms,revision=revision+1 WHERE project_id=NEW.project_id AND machine_id=NEW.id AND revoked_at_ms=0; END;

CREATE TABLE agent_machine_challenges (
 project_id TEXT NOT NULL,
 id TEXT NOT NULL,
 machine_id TEXT NOT NULL,
 data_json TEXT NOT NULL,
 created_at_ms INTEGER NOT NULL,
 expires_at_ms INTEGER NOT NULL,
 PRIMARY KEY(project_id,id),
 FOREIGN KEY(project_id,machine_id) REFERENCES agent_machines(project_id,id) ON DELETE CASCADE
);
CREATE INDEX agent_machine_challenges_expiry_idx ON agent_machine_challenges(project_id,machine_id,expires_at_ms);

CREATE UNIQUE INDEX agent_authorizations_machine_key_idx ON agent_authorizations(project_id,machine_id,(json_extract(data_json,'$.MachinePublicKey'))) WHERE machine_id IS NOT NULL;
CREATE INDEX agent_machine_challenges_sweep_idx ON agent_machine_challenges(project_id,expires_at_ms,id);

CREATE TRIGGER agent_oauth_user_update AFTER UPDATE OF password_hash,password_change_required,owner_user_id,kind,status,is_anonymous,merged_into_user_id,email,email_verified,idv_verified,date_of_birth_ms,date_of_birth_present,market,role ON users WHEN OLD.password_hash IS NOT NEW.password_hash OR OLD.password_change_required IS NOT NEW.password_change_required OR OLD.owner_user_id IS NOT NEW.owner_user_id OR OLD.kind IS NOT NEW.kind OR OLD.status IS NOT NEW.status OR OLD.is_anonymous IS NOT NEW.is_anonymous OR OLD.merged_into_user_id IS NOT NEW.merged_into_user_id OR OLD.email IS NOT NEW.email OR OLD.email_verified IS NOT NEW.email_verified OR OLD.idv_verified IS NOT NEW.idv_verified OR OLD.date_of_birth_ms IS NOT NEW.date_of_birth_ms OR OLD.date_of_birth_present IS NOT NEW.date_of_birth_present OR OLD.market IS NOT NEW.market OR OLD.role IS NOT NEW.role BEGIN UPDATE agent_machines SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.id AND revoked_at_ms=0; UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR agent_id=OLD.id) AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_user_delete AFTER DELETE ON users BEGIN UPDATE agent_machines SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.id AND revoked_at_ms=0; UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR agent_id=OLD.id) AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_session_update AFTER UPDATE OF revoked_at_ms ON sessions WHEN OLD.revoked_at_ms IS NOT NEW.revoked_at_ms BEGIN UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND machine_id IS NULL AND human_sid=OLD.sid AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_session_delete AFTER DELETE ON sessions BEGIN UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND machine_id IS NULL AND human_sid=OLD.sid AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_refresh_delete AFTER DELETE ON refresh_tokens BEGIN UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND machine_id IS NULL AND human_sid=OLD.sid AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_client_update AFTER UPDATE OF revision ON oauth_clients WHEN OLD.revision IS NOT NEW.revision BEGIN UPDATE agent_machines SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND client_id=OLD.id AND revoked_at_ms=0; UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND client_id=OLD.id AND revoked_at_ms=0; END;
CREATE TRIGGER agent_oauth_guardian_delete AFTER DELETE ON guardian_edges BEGIN UPDATE agent_machines SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0; UPDATE agent_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0; END;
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
