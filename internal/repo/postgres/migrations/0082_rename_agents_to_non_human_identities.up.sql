-- 0082_rename_agents_to_non_human_identities.up.sql
--
-- v6.0.0 names the account kinds human and non-human identity, where v5
-- said person and agent, and names the delegated-access feature
-- (ADR-0016) for what it grants. This file renames what the database
-- holds, in one transaction:
--
--   - users.kind becomes users.identity_kind: 'person' becomes 'human' and
--     'agent' becomes 'non_human'. The column is replaced, not updated: a new
--     column whose default is 'human' is a catalog change that writes no row,
--     and only the non-human rows (every row whose kind is 'agent') are written. An
--     in-place UPDATE would rewrite every row of the table, and every index
--     entry with it, for a five-byte change.
--   - the tables, columns, constraints, indexes and policies of delegated
--     access and of creation receipts;
--   - the functions and triggers that revoke a delegated grant when its
--     human's authority changes, and that invalidate a creation receipt,
--     with the table, column, event and actor names their bodies use (a
--     PL/pgSQL body is not tracked, so a renamed table would break a body
--     that still named the old one, at run time);
--   - the JSON key AgentID in non_human_identity_authorizations.data_json,
--     the Go field name the grant is stored under, which is now
--     NonHumanIdentityID; without it every stored grant would read back
--     with no identity.
--
-- A relabel is not a change of authority. The trigger agent_oauth_user_update
-- (0041) revoked a user's delegated grants when users.kind changed, and
-- users_invalidate_agent_creation_receipts (0039) invalidated its creation
-- receipts. Replacing the column would have either fired them for every
-- non-human identity or, as DROP COLUMN refuses a column a trigger watches,
-- failed. Both are re-created here, under their new names, without kind in
-- their column lists and conditions, before the column is replaced, and
-- nothing is dropped with CASCADE. Neither loses anything: the CHECK
-- users_non_human_identity_owner_check ties kind to owner_user_id, so no
-- account can change kind without changing owner_user_id, which both
-- triggers still watch.
--
-- A row v5's rules do not hold for is refused, not relabelled. 0038 added
-- the three checks on kind NOT VALID and no migration ever validated them,
-- so the database never proved them of the rows it holds, and a row edited
-- by hand or restored from elsewhere may break them. The first statement of
-- this file counts, per project, the accounts whose kind is neither 'person'
-- nor 'agent', an agent with no owner, a person with an owner, and a person
-- with a pending owner. If there are any it stops, before any lock is taken,
-- and names the projects, the counts, the query that finds the rows and what
-- to do about them: a relabel that took the column's default for such a row
-- would turn an agent into a human, outside every control of a non-human
-- identity. The repair is the operator's to choose (give the agent its
-- owner, or make it a person), so nothing is guessed.
--
-- Re-created for the new column, all NOT VALID as 0038 left them (0083
-- validates them), under the names they had: users_kind_check, users_non_human_identity_owner_check
-- and users_non_human_identity_pending_owner_check. The partial index
-- users_project_created_id_person_idx, whose predicate names the column and
-- cannot be altered, is dropped here and built again, as
-- users_project_created_id_human_idx, by 0083: its build blocks writes to
-- users and has no business under this file's lock.
--
-- Not renamed: audit_events rows are history and keep the event types and
-- actor they were written with. Only new events carry the new names.
--
-- The upgrade is not rolling, and the column's name is what enforces it. v5
-- reads every account with a SELECT that names users.kind and tells an agent
-- by kind = 'agent' alone, so a v5 replica that read this column under its old
-- name would take a non-human identity for a human, with no agent gate and no
-- owner standing. With the column named identity_kind, each of v5's account
-- reads and writes fails instead, and a replica left running refuses every
-- request that touches an account. Stop every v5 replica before migrating.
--
-- Locks, each held until commit: ACCESS EXCLUSIVE on users and on the three
-- renamed tables. Every statement is a catalog change except the update of
-- the non-human rows and of the grants' JSON, which run one project at a
-- time under FORCE ROW LEVEL SECURITY, with app.current_project_id set for
-- the transaction as 0080 does. lock_timeout bounds the wait to acquire
-- each. On a timeout, or any failure, the file rolls back and version 82 is
-- left dirty: `identity migrate force 81`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

-- Refuse a row the kind rules of v5 do not hold for, one project at a time as
-- users is under FORCE ROW LEVEL SECURITY.
DO $$
DECLARE
    broken CONSTANT TEXT := $broken$kind NOT IN ('person', 'agent')
        OR (kind = 'agent') <> (owner_user_id <> '')
        OR (pending_owner_user_id <> '' AND kind <> 'agent')$broken$;
    project TEXT;
    n BIGINT;
    total BIGINT := 0;
    found TEXT := '';
BEGIN
    FOR project IN SELECT id FROM projects ORDER BY id LOOP
        PERFORM set_config('app.current_project_id', project, true);
        EXECUTE format('SELECT count(*) FROM users WHERE project_id = %L AND (%s)', project, broken) INTO n;
        IF n > 0 THEN
            total := total + n;
            found := found || format(E'\n  project %L: %s account(s)', project, n);
        END IF;
    END LOOP;
    PERFORM set_config('app.current_project_id', '', true);
    IF total > 0 THEN
        RAISE EXCEPTION E'% account(s) break the rules of the v5 account kinds (an agent has an owner, a person has none, and no other kind exists), so the upgrade will not relabel them:%\nFind the rows of a project with\n  SELECT set_config(''app.current_project_id'', ''<project>'', false);\n  SELECT project_id, id, kind, owner_user_id, pending_owner_user_id FROM users WHERE project_id = ''<project>'' AND (%);\nGive each agent its owner (UPDATE users SET owner_user_id = ''<owner id>'' ...) or make it a person (UPDATE users SET kind = ''person'', owner_user_id = '''', pending_owner_user_id = '''' ...), as you intend. Then run `identity migrate force 81` and `identity migrate` again.',
            total, found, broken
        USING ERRCODE = 'check_violation';
    END IF;
END $$;

-- Tables, then the columns, constraints, indexes and policies on them.
ALTER TABLE agent_authorizations RENAME TO non_human_identity_authorizations;
ALTER TABLE agent_creation_receipts RENAME TO non_human_identity_creation_receipts;
ALTER TABLE agent_oauth_refresh_tokens RENAME TO non_human_identity_delegation_refresh_tokens;

ALTER TABLE non_human_identity_authorizations RENAME COLUMN agent_id TO non_human_identity_id;
ALTER TABLE non_human_identity_creation_receipts RENAME COLUMN agent_id TO non_human_identity_id;

ALTER TABLE non_human_identity_authorizations RENAME CONSTRAINT agent_authorizations_pkey TO non_human_identity_authorizations_pkey;
ALTER TABLE non_human_identity_authorizations RENAME CONSTRAINT agent_authorizations_project_id_client_id_fkey TO non_human_identity_authorizations_project_id_client_id_fkey;
ALTER TABLE non_human_identity_authorizations RENAME CONSTRAINT agent_authorizations_project_id_fkey TO non_human_identity_authorizations_project_id_fkey;
ALTER TABLE non_human_identity_authorizations RENAME CONSTRAINT agent_authorizations_revision_check TO non_human_identity_authorizations_revision_check;
ALTER TABLE non_human_identity_creation_receipts RENAME CONSTRAINT agent_creation_receipts_pkey TO non_human_identity_creation_receipts_pkey;
ALTER TABLE non_human_identity_creation_receipts RENAME CONSTRAINT agent_creation_receipts_project_id_fkey TO non_human_identity_creation_receipts_project_id_fkey;
ALTER TABLE non_human_identity_delegation_refresh_tokens RENAME CONSTRAINT agent_oauth_refresh_tokens_pkey TO non_human_identity_delegation_refresh_tokens_pkey;
ALTER TABLE non_human_identity_delegation_refresh_tokens RENAME CONSTRAINT agent_oauth_refresh_tokens_project_id_authorization_id_fkey TO non_human_identity_delegation_refresh_tokens_authorization_fkey;

ALTER INDEX agent_authorizations_agent_idx RENAME TO non_human_identity_authorizations_identity_idx;
ALTER INDEX agent_authorizations_client_idx RENAME TO non_human_identity_authorizations_client_idx;
ALTER INDEX agent_authorizations_code_idx RENAME TO non_human_identity_authorizations_code_idx;
ALTER INDEX agent_authorizations_expiry_idx RENAME TO non_human_identity_authorizations_expiry_idx;
ALTER INDEX agent_authorizations_owner_idx RENAME TO non_human_identity_authorizations_owner_idx;
ALTER INDEX agent_authorizations_sid_idx RENAME TO non_human_identity_authorizations_sid_idx;
ALTER INDEX agent_creation_receipts_owner_idx RENAME TO non_human_identity_creation_receipts_owner_idx;
ALTER INDEX agent_creation_receipts_subject_idx RENAME TO non_human_identity_creation_receipts_subject_idx;

ALTER POLICY agent_authorizations_project_isolation ON non_human_identity_authorizations RENAME TO non_human_identity_authorizations_project_isolation;
ALTER POLICY agent_creation_receipts_project_isolation ON non_human_identity_creation_receipts RENAME TO non_human_identity_creation_receipts_project_isolation;
ALTER POLICY agent_oauth_refresh_project_isolation ON non_human_identity_delegation_refresh_tokens RENAME TO non_human_identity_delegation_refresh_project_isolation;

-- The functions, under their new names and with the new names in their
-- bodies. The two SQL functions come first: a SQL body is checked when it is
-- created, and agent_authority_changes calls agent_authority_settings.
CREATE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','non_human_identities','phone','tenants']
 END
$$;

CREATE FUNCTION non_human_identity_delegation_authority_changes(before JSONB, after JSONB) RETURNS TEXT[] LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE
  WHEN jsonb_typeof(b) = 'object' AND jsonb_typeof(a) = 'object' THEN ARRAY(
   SELECT key FROM (SELECT jsonb_object_keys(b) UNION SELECT jsonb_object_keys(a)) keys(key)
    WHERE b->key IS DISTINCT FROM a->key ORDER BY key)
  WHEN b IS DISTINCT FROM a THEN ARRAY['config_json']
  ELSE ARRAY[]::TEXT[]
 END
 FROM (SELECT non_human_identity_delegation_authority_settings(before), non_human_identity_delegation_authority_settings(after)) settings(b, a)
$$;

CREATE FUNCTION non_human_identity_delegation_domain_users(affected_project TEXT, affected_domains TEXT[])
RETURNS TABLE (user_id TEXT) LANGUAGE sql STABLE AS $$
 SELECT u.id FROM users u
  WHERE u.project_id = affected_project AND u.email_domain = ANY(affected_domains)
$$;

CREATE FUNCTION invalidate_non_human_identity_creation_receipts() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  UPDATE non_human_identity_creation_receipts SET invalidated=true WHERE project_id=OLD.project_id AND (non_human_identity_id=OLD.id OR owner_id=OLD.id OR caller_id=OLD.id);
  RETURN OLD;
 END IF;
 IF OLD.owner_user_id <> NEW.owner_user_id OR
 (lower(NEW.status) NOT IN ('','active') AND OLD.status <> NEW.status) OR
 (NOT OLD.is_anonymous AND NEW.is_anonymous) OR
 (OLD.merged_into_user_id <> NEW.merged_into_user_id AND NEW.merged_into_user_id <> '') OR
 (lower(OLD.role) = 'admin' AND lower(NEW.role) <> 'admin') THEN
  UPDATE non_human_identity_creation_receipts SET invalidated=true WHERE project_id=OLD.project_id AND (non_human_identity_id=OLD.id OR owner_id=OLD.id OR caller_id=OLD.id);
 END IF;
 RETURN NEW;
END;
$$;

CREATE FUNCTION revoke_non_human_identity_delegation_user_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE non_human_identity_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR non_human_identity_id=OLD.id) AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_non_human_identity_delegation_session_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE non_human_identity_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND human_sid=OLD.sid AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_non_human_identity_delegation_client_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE non_human_identity_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND client_id=OLD.id AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_non_human_identity_delegation_guardian_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE non_human_identity_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

CREATE FUNCTION invalidate_non_human_identity_delegation_project(affected_project TEXT, cause JSONB) RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE prior_project TEXT := current_setting('app.current_project_id',true);
BEGIN
 PERFORM set_config('app.current_project_id',affected_project,true);
 WITH revoked AS (
  UPDATE non_human_identity_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
   WHERE project_id=affected_project AND revoked_at_ms=0 RETURNING id,owner_id,revoked_at_ms)
 INSERT INTO audit_events(id,project_id,event_type,actor,target,success,details,occurred_at_ms)
  SELECT replace(gen_random_uuid()::text,'-',''),affected_project,'non_human_identity_delegation_revoked','system:non_human_identity_delegation_authority',id,TRUE,
   cause || jsonb_build_object('owner_id',owner_id),revoked_at_ms FROM revoked WHERE owner_id<>'';
 PERFORM set_config('app.current_project_id',COALESCE(prior_project,''),true);
END; $$;

CREATE FUNCTION invalidate_non_human_identity_delegation_governed(affected_project TEXT, affected_tenants TEXT[], affected_domains TEXT[])
RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE
 prior_project TEXT := current_setting('app.current_project_id',true);
 governed TEXT[];
BEGIN
 PERFORM set_config('app.current_project_id',affected_project,true);
 governed := ARRAY(SELECT m.user_id FROM tenant_memberships m
                    WHERE m.project_id=affected_project AND m.tenant_id = ANY(affected_tenants));
 IF cardinality(affected_domains) > 0 THEN
  governed := governed || ARRAY(SELECT d.user_id FROM non_human_identity_delegation_domain_users(affected_project,affected_domains) d);
 END IF;
 IF cardinality(governed) > 0 THEN
  UPDATE non_human_identity_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
   WHERE project_id=affected_project AND revoked_at_ms=0
     AND (owner_id = ANY(governed) OR non_human_identity_id = ANY(governed));
 END IF;
 PERFORM set_config('app.current_project_id',COALESCE(prior_project,''),true);
END; $$;

CREATE FUNCTION revoke_non_human_identity_delegation_domain_governance() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  PERFORM invalidate_non_human_identity_delegation_governed(NEW.project_id, ARRAY[NEW.tenant_id], ARRAY[lower(NEW.domain)]);
 ELSIF TG_OP='DELETE' THEN
  PERFORM invalidate_non_human_identity_delegation_governed(OLD.project_id, ARRAY[OLD.tenant_id], ARRAY[lower(OLD.domain)]);
 ELSE
  PERFORM invalidate_non_human_identity_delegation_governed(OLD.project_id, ARRAY[OLD.tenant_id, NEW.tenant_id], ARRAY[lower(OLD.domain), lower(NEW.domain)]);
 END IF;
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_non_human_identity_delegation_governance_policy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  PERFORM invalidate_non_human_identity_delegation_project(NEW.project_id, jsonb_build_object('cause','login_policy'));
 ELSE
  PERFORM invalidate_non_human_identity_delegation_project(OLD.project_id, jsonb_build_object('cause','login_policy'));
 END IF;
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_non_human_identity_delegation_project_policy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE changed TEXT[] := non_human_identity_delegation_authority_changes(OLD.config_json, NEW.config_json);
BEGIN
 IF OLD.status IS DISTINCT FROM NEW.status THEN
  changed := array_prepend('status', changed);
 END IF;
 IF cardinality(changed) = 0 THEN
  RETURN NULL;
 END IF;
 PERFORM invalidate_non_human_identity_delegation_project(OLD.id, jsonb_build_object('cause','project_settings','changed',to_jsonb(changed)));
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_non_human_identity_delegation_tenant_governance() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 PERFORM invalidate_non_human_identity_delegation_governed(
  OLD.project_id,
  ARRAY[OLD.id],
  array_remove(
   ARRAY(SELECT lower(d.domain) FROM domains d
         WHERE d.project_id=OLD.project_id AND d.tenant_id=OLD.id AND d.status='verified')
   || ARRAY[lower(OLD.primary_domain), lower(NEW.primary_domain)],
   ''));
 RETURN NULL;
END; $$;

-- The triggers, each dropped and created again on its new function. The two
-- on users that watched kind lose it here, before the column is replaced.
DROP TRIGGER agent_oauth_user_update ON users;
DROP TRIGGER agent_oauth_user_delete ON users;
DROP TRIGGER users_invalidate_agent_creation_receipts ON users;
DROP TRIGGER agent_oauth_client_update ON oauth_clients;
DROP TRIGGER agent_oauth_domain_delete ON domains;
DROP TRIGGER agent_oauth_domain_policy ON domains;
DROP TRIGGER agent_oauth_verified_domain ON domains;
DROP TRIGGER agent_oauth_guardian_delete ON guardian_edges;
DROP TRIGGER agent_oauth_login_policy ON login_policies;
DROP TRIGGER agent_oauth_project_policy ON projects;
DROP TRIGGER agent_oauth_refresh_delete ON refresh_tokens;
DROP TRIGGER agent_oauth_session_delete ON sessions;
DROP TRIGGER agent_oauth_session_update ON sessions;
DROP TRIGGER agent_oauth_tenant_policy ON tenants;

CREATE TRIGGER non_human_identity_delegation_user_update AFTER UPDATE OF password_hash,password_change_required,owner_user_id,status,is_anonymous,merged_into_user_id,email,email_verified,idv_verified,date_of_birth_ms,date_of_birth_present,market,role ON users
 FOR EACH ROW WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash OR OLD.password_change_required IS DISTINCT FROM NEW.password_change_required OR OLD.owner_user_id IS DISTINCT FROM NEW.owner_user_id OR OLD.status IS DISTINCT FROM NEW.status OR OLD.is_anonymous IS DISTINCT FROM NEW.is_anonymous OR OLD.merged_into_user_id IS DISTINCT FROM NEW.merged_into_user_id OR OLD.email IS DISTINCT FROM NEW.email OR OLD.email_verified IS DISTINCT FROM NEW.email_verified OR OLD.idv_verified IS DISTINCT FROM NEW.idv_verified OR OLD.date_of_birth_ms IS DISTINCT FROM NEW.date_of_birth_ms OR OLD.date_of_birth_present IS DISTINCT FROM NEW.date_of_birth_present OR OLD.market IS DISTINCT FROM NEW.market OR OLD.role IS DISTINCT FROM NEW.role) EXECUTE FUNCTION revoke_non_human_identity_delegation_user_authority();
CREATE TRIGGER non_human_identity_delegation_user_delete AFTER DELETE ON users FOR EACH ROW EXECUTE FUNCTION revoke_non_human_identity_delegation_user_authority();
CREATE TRIGGER users_invalidate_non_human_identity_creation_receipts
 AFTER UPDATE OF owner_user_id,status,is_anonymous,merged_into_user_id,role OR DELETE ON users
 FOR EACH ROW EXECUTE FUNCTION invalidate_non_human_identity_creation_receipts();
CREATE TRIGGER non_human_identity_delegation_client_update AFTER UPDATE OF revision ON oauth_clients FOR EACH ROW WHEN (OLD.revision IS DISTINCT FROM NEW.revision) EXECUTE FUNCTION revoke_non_human_identity_delegation_client_authority();
CREATE TRIGGER non_human_identity_delegation_domain_delete AFTER DELETE ON domains FOR EACH ROW
 WHEN (OLD.status='verified')
 EXECUTE FUNCTION revoke_non_human_identity_delegation_domain_governance();
CREATE TRIGGER non_human_identity_delegation_domain_policy AFTER UPDATE OF status,tenant_id,domain ON domains FOR EACH ROW
 WHEN ((OLD.status='verified' OR NEW.status='verified')
   AND (OLD.status IS DISTINCT FROM NEW.status
     OR OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
     OR lower(OLD.domain) IS DISTINCT FROM lower(NEW.domain)))
 EXECUTE FUNCTION revoke_non_human_identity_delegation_domain_governance();
CREATE TRIGGER non_human_identity_delegation_verified_domain AFTER INSERT ON domains FOR EACH ROW
 WHEN (NEW.status='verified')
 EXECUTE FUNCTION revoke_non_human_identity_delegation_domain_governance();
CREATE TRIGGER non_human_identity_delegation_guardian_delete AFTER DELETE ON guardian_edges FOR EACH ROW EXECUTE FUNCTION revoke_non_human_identity_delegation_guardian_authority();
CREATE TRIGGER non_human_identity_delegation_login_policy AFTER INSERT OR UPDATE OF allowed_methods,sso_required,sso_connection_json,require_2fa,password_min_length,session_idle_timeout_seconds,session_absolute_timeout_seconds OR DELETE ON login_policies FOR EACH ROW EXECUTE FUNCTION revoke_non_human_identity_delegation_governance_policy();
CREATE TRIGGER non_human_identity_delegation_project_policy AFTER UPDATE OF config_json,status ON projects FOR EACH ROW
 WHEN (OLD.config_json IS DISTINCT FROM NEW.config_json OR OLD.status IS DISTINCT FROM NEW.status)
 EXECUTE FUNCTION revoke_non_human_identity_delegation_project_policy();
CREATE TRIGGER non_human_identity_delegation_refresh_delete AFTER DELETE ON refresh_tokens FOR EACH ROW EXECUTE FUNCTION revoke_non_human_identity_delegation_session_authority();
CREATE TRIGGER non_human_identity_delegation_session_delete AFTER DELETE ON sessions FOR EACH ROW EXECUTE FUNCTION revoke_non_human_identity_delegation_session_authority();
CREATE TRIGGER non_human_identity_delegation_session_update AFTER UPDATE OF revoked_at_ms ON sessions FOR EACH ROW WHEN (OLD.revoked_at_ms IS DISTINCT FROM NEW.revoked_at_ms) EXECUTE FUNCTION revoke_non_human_identity_delegation_session_authority();
CREATE TRIGGER non_human_identity_delegation_tenant_policy AFTER UPDATE OF status,primary_domain ON tenants FOR EACH ROW
 WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.primary_domain IS DISTINCT FROM NEW.primary_domain)
 EXECUTE FUNCTION revoke_non_human_identity_delegation_tenant_governance();

DROP FUNCTION revoke_agent_oauth_user_authority();
DROP FUNCTION revoke_agent_oauth_session_authority();
DROP FUNCTION revoke_agent_oauth_client_authority();
DROP FUNCTION revoke_agent_oauth_guardian_authority();
DROP FUNCTION revoke_agent_oauth_domain_governance();
DROP FUNCTION revoke_agent_oauth_governance_policy();
DROP FUNCTION revoke_agent_oauth_project_policy();
DROP FUNCTION revoke_agent_oauth_tenant_governance();
DROP FUNCTION invalidate_agent_oauth_project(TEXT, JSONB);
DROP FUNCTION invalidate_agent_oauth_governed(TEXT, TEXT[], TEXT[]);
DROP FUNCTION invalidate_agent_creation_receipts();
DROP FUNCTION agent_oauth_domain_users(TEXT, TEXT[]);
DROP FUNCTION agent_authority_changes(JSONB, JSONB);
DROP FUNCTION agent_authority_settings(JSONB);

-- users.kind. The checks and the index that name the column go first, the
-- new column takes its place under the name identity_kind, and the checks
-- come back for it.
ALTER TABLE users
    DROP CONSTRAINT users_kind_check,
    DROP CONSTRAINT users_agent_owner_check,
    DROP CONSTRAINT users_agent_pending_owner_check;
DROP INDEX users_project_created_id_person_idx;

-- A constant default is stored once in the catalog: no row is written.
ALTER TABLE users ADD COLUMN identity_kind TEXT NOT NULL DEFAULT 'human';

-- Each project in turn, as users and the grants are under FORCE ROW LEVEL
-- SECURITY. Every agent is relabelled, by its kind alone: the check at the top
-- of this file has shown that each has an owner.
DO $$
DECLARE
    project TEXT;
BEGIN
    FOR project IN SELECT id FROM projects LOOP
        PERFORM set_config('app.current_project_id', project, true);
        UPDATE users SET identity_kind = 'non_human'
         WHERE project_id = project AND kind = 'agent';
        UPDATE non_human_identity_authorizations
           SET data_json = (data_json - 'AgentID') || jsonb_build_object('NonHumanIdentityID', data_json->'AgentID')
         WHERE project_id = project AND data_json ? 'AgentID';
    END LOOP;
    PERFORM set_config('app.current_project_id', '', true);
END $$;

ALTER TABLE users DROP COLUMN kind;

ALTER TABLE users
    ADD CONSTRAINT users_kind_check
        CHECK (identity_kind IN ('human', 'non_human')) NOT VALID,
    ADD CONSTRAINT users_non_human_identity_owner_check
        CHECK ((identity_kind = 'non_human') = (owner_user_id <> '')) NOT VALID,
    ADD CONSTRAINT users_non_human_identity_pending_owner_check
        CHECK (pending_owner_user_id = '' OR identity_kind = 'non_human') NOT VALID;
