-- 0040_rename_agents_to_non_human_identities.down.sql
--
-- Restores the names and the stored kinds of 0039: users.kind holds 'person'
-- and 'agent' again, the delegated-access and creation-receipt tables, columns,
-- indexes and triggers carry their v5 names, and the grants' JSON key is
-- AgentID again. Every row is kept. The two triggers that name kind are
-- created again only after the column holds the old values, so restoring the
-- labels does not revoke a grant. Audit rows written since 0040 keep the event
-- types and the actor the new triggers wrote.
BEGIN;

DROP TRIGGER non_human_identity_delegation_user_update;
DROP TRIGGER non_human_identity_delegation_user_delete;
DROP TRIGGER non_human_identity_delegation_session_update;
DROP TRIGGER non_human_identity_delegation_session_delete;
DROP TRIGGER non_human_identity_delegation_refresh_delete;
DROP TRIGGER non_human_identity_delegation_client_update;
DROP TRIGGER non_human_identity_delegation_guardian_delete;
DROP TRIGGER non_human_identity_delegation_project_policy;
DROP TRIGGER users_invalidate_non_human_identity_creation_receipts_update;
DROP TRIGGER users_invalidate_non_human_identity_creation_receipts_delete;
DROP TRIGGER non_human_identity_owner_delete;
DROP TRIGGER non_human_identity_owner_update;
DROP TRIGGER non_human_identity_reactivated;

DROP INDEX users_project_non_human_idx;
DROP INDEX users_project_owner_idx;
DROP INDEX users_project_pending_owner_idx;

ALTER TABLE users ADD COLUMN kind_prev TEXT NOT NULL DEFAULT 'person' CHECK (kind_prev IN ('person', 'agent'));
ALTER TABLE users ADD COLUMN owner_prev TEXT NOT NULL DEFAULT '' CHECK ((kind_prev = 'agent') = (owner_prev <> ''));
ALTER TABLE users ADD COLUMN pending_owner_prev TEXT NOT NULL DEFAULT '' CHECK (pending_owner_prev = '' OR kind_prev = 'agent');
UPDATE users SET kind_prev = 'agent', owner_prev = owner_user_id, pending_owner_prev = pending_owner_user_id WHERE identity_kind = 'non_human';
ALTER TABLE users DROP COLUMN owner_user_id;
ALTER TABLE users DROP COLUMN pending_owner_user_id;
ALTER TABLE users DROP COLUMN identity_kind;
ALTER TABLE users RENAME COLUMN kind_prev TO kind;
ALTER TABLE users RENAME COLUMN owner_prev TO owner_user_id;
ALTER TABLE users RENAME COLUMN pending_owner_prev TO pending_owner_user_id;
CREATE INDEX users_project_owner_idx
    ON users (project_id, owner_user_id)
    WHERE owner_user_id <> '';
CREATE INDEX users_project_pending_owner_idx
    ON users (project_id, pending_owner_user_id)
    WHERE pending_owner_user_id <> '';

DROP INDEX non_human_identity_authorizations_code_idx;
DROP INDEX non_human_identity_authorizations_owner_idx;
DROP INDEX non_human_identity_authorizations_identity_idx;
DROP INDEX non_human_identity_authorizations_sid_idx;
DROP INDEX non_human_identity_authorizations_client_idx;
DROP INDEX non_human_identity_authorizations_expiry_idx;
DROP INDEX non_human_identity_creation_receipts_subject_idx;
DROP INDEX non_human_identity_creation_receipts_owner_idx;

ALTER TABLE non_human_identity_authorizations RENAME TO agent_authorizations;
ALTER TABLE non_human_identity_creation_receipts RENAME TO agent_creation_receipts;
ALTER TABLE non_human_identity_delegation_refresh_tokens RENAME TO agent_oauth_refresh_tokens;
ALTER TABLE agent_authorizations RENAME COLUMN non_human_identity_id TO agent_id;
ALTER TABLE agent_creation_receipts RENAME COLUMN non_human_identity_id TO agent_id;
CREATE UNIQUE INDEX agent_authorizations_code_idx ON agent_authorizations(project_id,code_hash) WHERE code_hash <> '';
CREATE INDEX agent_authorizations_owner_idx ON agent_authorizations(project_id,owner_id,id);
CREATE INDEX agent_authorizations_agent_idx ON agent_authorizations(project_id,agent_id);
CREATE INDEX agent_authorizations_sid_idx ON agent_authorizations(project_id,human_sid);
CREATE INDEX agent_authorizations_client_idx ON agent_authorizations(project_id,client_id);
CREATE INDEX agent_authorizations_expiry_idx ON agent_authorizations(project_id,expires_at_ms);
CREATE INDEX agent_creation_receipts_subject_idx ON agent_creation_receipts(project_id,agent_id);
CREATE INDEX agent_creation_receipts_owner_idx ON agent_creation_receipts(project_id,owner_id);

UPDATE agent_authorizations
   SET data_json = json_set(json_remove(data_json, '$.NonHumanIdentityID'), '$.AgentID', json_extract(data_json, '$.NonHumanIdentityID'))
 WHERE json_type(data_json, '$.NonHumanIdentityID') IS NOT NULL;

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
CREATE TRIGGER users_invalidate_agent_creation_receipts_update
 AFTER UPDATE OF owner_user_id,kind,status,is_anonymous,merged_into_user_id,role ON users
 WHEN OLD.owner_user_id <> NEW.owner_user_id OR OLD.kind <> NEW.kind OR
 (lower(NEW.status) NOT IN ('','active') AND OLD.status <> NEW.status) OR
 (NOT OLD.is_anonymous AND NEW.is_anonymous) OR
 (OLD.merged_into_user_id <> NEW.merged_into_user_id AND NEW.merged_into_user_id <> '') OR
 (lower(OLD.role) = 'admin' AND lower(NEW.role) <> 'admin')
 BEGIN
 UPDATE agent_creation_receipts SET invalidated=true WHERE project_id=OLD.project_id AND (agent_id=OLD.id OR owner_id=OLD.id OR caller_id=OLD.id);
 END;
CREATE TRIGGER users_invalidate_agent_creation_receipts_delete AFTER DELETE ON users
 BEGIN
 UPDATE agent_creation_receipts SET invalidated=true WHERE project_id=OLD.project_id AND (agent_id=OLD.id OR owner_id=OLD.id OR caller_id=OLD.id);
 END;

CREATE TRIGGER non_human_identity_owner_delete AFTER DELETE ON users
WHEN OLD.owner_user_id = ''
BEGIN
 INSERT INTO non_human_identity_states (project_id, identity_id, unowned_since_ms)
  SELECT u.project_id, u.id, MAX(1, CAST(ROUND(unixepoch('subsec')*1000) AS INTEGER)) FROM users u
   WHERE u.project_id = OLD.project_id AND u.owner_user_id <> '' AND u.owner_user_id = OLD.id
 ON CONFLICT (project_id, identity_id) DO UPDATE SET unowned_since_ms = excluded.unowned_since_ms;
END;

CREATE TRIGGER non_human_identity_owner_update AFTER UPDATE OF owner_user_id ON users
WHEN OLD.owner_user_id IS NOT NEW.owner_user_id
BEGIN
 UPDATE non_human_identity_states SET unowned_since_ms = 0
  WHERE project_id = NEW.project_id AND identity_id = NEW.id AND unowned_since_ms <> 0;
END;

CREATE TRIGGER non_human_identity_reactivated AFTER UPDATE OF status ON users
WHEN NEW.owner_user_id <> '' AND lower(NEW.status) IN ('', 'active') AND lower(OLD.status) NOT IN ('', 'active')
BEGIN
 INSERT INTO non_human_identity_states (project_id, identity_id, last_active_at_ms)
  SELECT NEW.project_id, NEW.id, MAX(1, CAST(ROUND(unixepoch('subsec')*1000) AS INTEGER)) WHERE true
 ON CONFLICT (project_id, identity_id) DO UPDATE SET last_active_at_ms = excluded.last_active_at_ms, suspended_authority = 0;
END;

COMMIT;
