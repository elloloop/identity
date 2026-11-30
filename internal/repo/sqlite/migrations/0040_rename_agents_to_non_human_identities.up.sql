-- 0040_rename_agents_to_non_human_identities.up.sql
--
-- SQLite mirror of postgres 0082: v6.0.0 names the account kinds human and
-- non-human identity, where v5 said person and agent, and names the delegated
-- access feature (ADR-0016) for what it grants.
--
--   - users.kind becomes users.identity_kind: 'person' becomes 'human' and
--     'agent' becomes 'non_human'.
--   - agent_authorizations, agent_creation_receipts and
--     agent_oauth_refresh_tokens become non_human_identity_authorizations,
--     non_human_identity_creation_receipts and
--     non_human_identity_delegation_refresh_tokens, with agent_id renamed
--     non_human_identity_id, their indexes renamed to match, and the
--     triggers on them under their new names.
--   - the JSON key AgentID in non_human_identity_authorizations.data_json,
--     the Go field name a grant is stored under, is now NonHumanIdentityID.
--
-- Not renamed: audit_events rows are history and keep the event types and the
-- actor they were written with.
--
-- The trigger agent_oauth_user_update (0039) revoked a user's delegated grants
-- when users.kind changed, and users_invalidate_agent_creation_receipts_update
-- (0022) invalidated its creation receipts. Both are created again, under
-- their new names, without kind: a relabel is not a change of authority, and
-- kind cannot change without owner_user_id changing, which both still watch,
-- because the owner check ties them.
--
-- SQLite cannot alter a column's CHECK or default, and cannot drop a column
-- that an index, a trigger or another column's CHECK names. owner_user_id and
-- pending_owner_user_id carry CHECKs that name kind, so all three columns are
-- replaced, after every trigger and index that names one is dropped. The
-- triggers and indexes are created again at the end.
--
-- A row v5's rules do not hold for is refused, not relabelled. Its CHECKs
-- should make one impossible, but a table edited with checks off or restored
-- from elsewhere may hold one, and the UPDATE below would then fail on a
-- CHECK that names no row. The first statements of this file stop, with the
-- query that finds the rows and what to do about them, if an account's kind
-- is neither 'person' nor 'agent', an agent has no owner, or a person has an
-- owner or a pending owner. The repair is the operator's to choose (give the
-- agent its owner, or make it a person), so nothing is guessed. The same
-- check in postgres 0082 behaves alike.
--
-- The runner applies SQLite migrations without a transaction of its own, so
-- the file holds its own, and a failure rolls everything back.
--
-- The upgrade is not rolling, and the column's name is what enforces it: v5
-- reads accounts with a SELECT that names users.kind and tells an agent by
-- kind = 'agent' alone, so a v5 process that found the column under its old
-- name would take a non-human identity for a human. With the column named
-- identity_kind, each of v5's account reads and writes fails instead. Stop
-- every v5 process before migrating.
BEGIN;

-- SQLite raises a message only from a trigger, so a temporary one, on a
-- temporary table, carries it.
CREATE TEMP TABLE non_human_identity_upgrade_refusal (refused INTEGER);
CREATE TEMP TRIGGER non_human_identity_upgrade_refused AFTER INSERT ON non_human_identity_upgrade_refusal
BEGIN
 SELECT RAISE(ROLLBACK, 'accounts break the rules of the v5 account kinds (an agent has an owner, a person has none, and no other kind exists), so the upgrade will not relabel them. Find them with SELECT project_id, id, kind, owner_user_id, pending_owner_user_id FROM users WHERE kind NOT IN (''person'', ''agent'') OR (kind = ''agent'') <> (owner_user_id <> '''') OR (pending_owner_user_id <> '''' AND kind <> ''agent''). Give each agent its owner (UPDATE users SET owner_user_id = ''<owner id>'' ...) or make it a person (UPDATE users SET kind = ''person'', owner_user_id = '''', pending_owner_user_id = '''' ...), as you intend, then run `identity migrate force 39` and migrate again.');
END;
INSERT INTO non_human_identity_upgrade_refusal
 SELECT 1 WHERE EXISTS (SELECT 1 FROM users WHERE kind NOT IN ('person', 'agent') OR (kind = 'agent') <> (owner_user_id <> '') OR (pending_owner_user_id <> '' AND kind <> 'agent'));
DROP TRIGGER non_human_identity_upgrade_refused;
DROP TABLE non_human_identity_upgrade_refusal;

-- Every trigger that names a renamed table or column, or a column replaced
-- below, goes first; a column a trigger names cannot be dropped.
DROP TRIGGER agent_oauth_user_update;
DROP TRIGGER agent_oauth_user_delete;
DROP TRIGGER agent_oauth_session_update;
DROP TRIGGER agent_oauth_session_delete;
DROP TRIGGER agent_oauth_refresh_delete;
DROP TRIGGER agent_oauth_client_update;
DROP TRIGGER agent_oauth_guardian_delete;
DROP TRIGGER agent_oauth_project_policy;
DROP TRIGGER users_invalidate_agent_creation_receipts_update;
DROP TRIGGER users_invalidate_agent_creation_receipts_delete;
DROP TRIGGER non_human_identity_owner_delete;
DROP TRIGGER non_human_identity_owner_update;
DROP TRIGGER non_human_identity_reactivated;

-- The two indexes on the replaced columns go with them.
DROP INDEX users_project_owner_idx;
DROP INDEX users_project_pending_owner_idx;

-- users.kind, owner_user_id and pending_owner_user_id. The two new columns
-- that carry a CHECK naming identity_kind are added while every row is still a
-- human's, which their checks accept; one UPDATE then sets all three on each
-- non-human identity, so no check sees a row half changed. No trigger exists
-- to fire on it.
ALTER TABLE users ADD COLUMN identity_kind TEXT NOT NULL DEFAULT 'human' CHECK (identity_kind IN ('human', 'non_human'));
ALTER TABLE users ADD COLUMN owner_next TEXT NOT NULL DEFAULT '' CHECK ((identity_kind = 'non_human') = (owner_next <> ''));
ALTER TABLE users ADD COLUMN pending_owner_next TEXT NOT NULL DEFAULT '' CHECK (pending_owner_next = '' OR identity_kind = 'non_human');
UPDATE users SET identity_kind = 'non_human', owner_next = owner_user_id, pending_owner_next = pending_owner_user_id WHERE kind = 'agent';
ALTER TABLE users DROP COLUMN owner_user_id;
ALTER TABLE users DROP COLUMN pending_owner_user_id;
ALTER TABLE users DROP COLUMN kind;
ALTER TABLE users RENAME COLUMN owner_next TO owner_user_id;
ALTER TABLE users RENAME COLUMN pending_owner_next TO pending_owner_user_id;
CREATE INDEX users_project_owner_idx
    ON users (project_id, owner_user_id)
    WHERE owner_user_id <> '';
CREATE INDEX users_project_pending_owner_idx
    ON users (project_id, pending_owner_user_id)
    WHERE pending_owner_user_id <> '';

-- The sweep of dormant and unowned identities runs every tick for every
-- project and reads exactly the non-human identities, in id order; without
-- this index each tick would scan the project's whole users table for them.
CREATE INDEX users_project_non_human_idx
    ON users (project_id, id)
    WHERE identity_kind = 'non_human';

-- Tables and columns. A rename rewrites the references to the table in the
-- foreign keys of the others.
ALTER TABLE agent_authorizations RENAME TO non_human_identity_authorizations;
ALTER TABLE agent_creation_receipts RENAME TO non_human_identity_creation_receipts;
ALTER TABLE agent_oauth_refresh_tokens RENAME TO non_human_identity_delegation_refresh_tokens;
ALTER TABLE non_human_identity_authorizations RENAME COLUMN agent_id TO non_human_identity_id;
ALTER TABLE non_human_identity_creation_receipts RENAME COLUMN agent_id TO non_human_identity_id;

-- SQLite has no way to rename an index: each is dropped and created again.
DROP INDEX agent_authorizations_code_idx;
DROP INDEX agent_authorizations_owner_idx;
DROP INDEX agent_authorizations_agent_idx;
DROP INDEX agent_authorizations_sid_idx;
DROP INDEX agent_authorizations_client_idx;
DROP INDEX agent_authorizations_expiry_idx;
DROP INDEX agent_creation_receipts_subject_idx;
DROP INDEX agent_creation_receipts_owner_idx;
CREATE UNIQUE INDEX non_human_identity_authorizations_code_idx ON non_human_identity_authorizations(project_id,code_hash) WHERE code_hash <> '';
CREATE INDEX non_human_identity_authorizations_owner_idx ON non_human_identity_authorizations(project_id,owner_id,id);
CREATE INDEX non_human_identity_authorizations_identity_idx ON non_human_identity_authorizations(project_id,non_human_identity_id);
CREATE INDEX non_human_identity_authorizations_sid_idx ON non_human_identity_authorizations(project_id,human_sid);
CREATE INDEX non_human_identity_authorizations_client_idx ON non_human_identity_authorizations(project_id,client_id);
CREATE INDEX non_human_identity_authorizations_expiry_idx ON non_human_identity_authorizations(project_id,expires_at_ms);
CREATE INDEX non_human_identity_creation_receipts_subject_idx ON non_human_identity_creation_receipts(project_id,non_human_identity_id);
CREATE INDEX non_human_identity_creation_receipts_owner_idx ON non_human_identity_creation_receipts(project_id,owner_id);

-- The Go field a grant is stored under.
UPDATE non_human_identity_authorizations
   SET data_json = json_set(json_remove(data_json, '$.AgentID'), '$.NonHumanIdentityID', json_extract(data_json, '$.AgentID'))
 WHERE json_type(data_json, '$.AgentID') IS NOT NULL;

-- The triggers, under their new names; the two that watched kind no longer do.
CREATE TRIGGER non_human_identity_delegation_user_update AFTER UPDATE OF password_hash,password_change_required,owner_user_id,status,is_anonymous,merged_into_user_id,email,email_verified,idv_verified,date_of_birth_ms,date_of_birth_present,market,role ON users WHEN OLD.password_hash IS NOT NEW.password_hash OR OLD.password_change_required IS NOT NEW.password_change_required OR OLD.owner_user_id IS NOT NEW.owner_user_id OR OLD.status IS NOT NEW.status OR OLD.is_anonymous IS NOT NEW.is_anonymous OR OLD.merged_into_user_id IS NOT NEW.merged_into_user_id OR OLD.email IS NOT NEW.email OR OLD.email_verified IS NOT NEW.email_verified OR OLD.idv_verified IS NOT NEW.idv_verified OR OLD.date_of_birth_ms IS NOT NEW.date_of_birth_ms OR OLD.date_of_birth_present IS NOT NEW.date_of_birth_present OR OLD.market IS NOT NEW.market OR OLD.role IS NOT NEW.role BEGIN UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR non_human_identity_id=OLD.id) AND revoked_at_ms=0; END;
CREATE TRIGGER non_human_identity_delegation_user_delete AFTER DELETE ON users BEGIN UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR non_human_identity_id=OLD.id) AND revoked_at_ms=0; END;
CREATE TRIGGER non_human_identity_delegation_session_update AFTER UPDATE OF revoked_at_ms ON sessions WHEN OLD.revoked_at_ms IS NOT NEW.revoked_at_ms BEGIN UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND human_sid=OLD.sid AND revoked_at_ms=0; END;
CREATE TRIGGER non_human_identity_delegation_session_delete AFTER DELETE ON sessions BEGIN UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND human_sid=OLD.sid AND revoked_at_ms=0; END;
CREATE TRIGGER non_human_identity_delegation_refresh_delete AFTER DELETE ON refresh_tokens BEGIN UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND human_sid=OLD.sid AND revoked_at_ms=0; END;
CREATE TRIGGER non_human_identity_delegation_client_update AFTER UPDATE OF revision ON oauth_clients WHEN OLD.revision IS NOT NEW.revision BEGIN UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND client_id=OLD.id AND revoked_at_ms=0; END;
CREATE TRIGGER non_human_identity_delegation_guardian_delete AFTER DELETE ON guardian_edges BEGIN UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0; END;
CREATE TRIGGER non_human_identity_delegation_project_policy AFTER UPDATE OF config_json,status ON projects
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
  SELECT lower(hex(randomblob(16))), OLD.id, revoked.event_type, 'system:non_human_identity_delegation_authority', revoked.id, 1,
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
   SELECT 'non_human_identity_delegation_revoked' AS event_type, a.owner_id, a.id FROM non_human_identity_authorizations a WHERE a.project_id=OLD.id AND a.revoked_at_ms=0
    AND a.owner_id<>''
  ) revoked;
 UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.id AND revoked_at_ms=0;
END;
CREATE TRIGGER users_invalidate_non_human_identity_creation_receipts_update
 AFTER UPDATE OF owner_user_id,status,is_anonymous,merged_into_user_id,role ON users
 WHEN OLD.owner_user_id <> NEW.owner_user_id OR
 (lower(NEW.status) NOT IN ('','active') AND OLD.status <> NEW.status) OR
 (NOT OLD.is_anonymous AND NEW.is_anonymous) OR
 (OLD.merged_into_user_id <> NEW.merged_into_user_id AND NEW.merged_into_user_id <> '') OR
 (lower(OLD.role) = 'admin' AND lower(NEW.role) <> 'admin')
 BEGIN
 UPDATE non_human_identity_creation_receipts SET invalidated=true WHERE project_id=OLD.project_id AND (non_human_identity_id=OLD.id OR owner_id=OLD.id OR caller_id=OLD.id);
 END;
CREATE TRIGGER users_invalidate_non_human_identity_creation_receipts_delete AFTER DELETE ON users
 BEGIN
 UPDATE non_human_identity_creation_receipts SET invalidated=true WHERE project_id=OLD.project_id AND (non_human_identity_id=OLD.id OR owner_id=OLD.id OR caller_id=OLD.id);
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
