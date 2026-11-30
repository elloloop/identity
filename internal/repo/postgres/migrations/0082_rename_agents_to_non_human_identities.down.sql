-- 0082_rename_agents_to_non_human_identities.down.sql
--
-- Restores the names and the stored kinds of 0080: users.kind holds 'person'
-- and 'agent' again, the delegated-access and creation-receipt tables, columns,
-- constraints, indexes, policies, functions and triggers carry their v5 names,
-- and the grants' JSON key is AgentID again. Every row is kept, and nothing is
-- dropped with CASCADE.
--
-- The column is replaced as in the up file, and the two triggers that named
-- kind are created again only after it holds the old values, so restoring the
-- labels does not revoke a grant. 0083's down runs first (migrate down walks
-- them in that order). Audit rows written since 0082 keep the event types and
-- the actor the new functions wrote; they are history and are not rewritten.
--
-- Stop every v6 replica before migrating down, as before migrating up.
SET LOCAL lock_timeout = '10s';

-- The new triggers, then the new functions.
DROP TRIGGER non_human_identity_delegation_user_update ON users;
DROP TRIGGER non_human_identity_delegation_user_delete ON users;
DROP TRIGGER users_invalidate_non_human_identity_creation_receipts ON users;
DROP TRIGGER non_human_identity_delegation_client_update ON oauth_clients;
DROP TRIGGER non_human_identity_delegation_domain_delete ON domains;
DROP TRIGGER non_human_identity_delegation_domain_policy ON domains;
DROP TRIGGER non_human_identity_delegation_verified_domain ON domains;
DROP TRIGGER non_human_identity_delegation_guardian_delete ON guardian_edges;
DROP TRIGGER non_human_identity_delegation_login_policy ON login_policies;
DROP TRIGGER non_human_identity_delegation_project_policy ON projects;
DROP TRIGGER non_human_identity_delegation_refresh_delete ON refresh_tokens;
DROP TRIGGER non_human_identity_delegation_session_delete ON sessions;
DROP TRIGGER non_human_identity_delegation_session_update ON sessions;
DROP TRIGGER non_human_identity_delegation_tenant_policy ON tenants;

DROP FUNCTION non_human_identity_delegation_authority_settings(JSONB);
DROP FUNCTION non_human_identity_delegation_authority_changes(JSONB, JSONB);
DROP FUNCTION non_human_identity_delegation_domain_users(TEXT, TEXT[]);
DROP FUNCTION invalidate_non_human_identity_creation_receipts();
DROP FUNCTION revoke_non_human_identity_delegation_user_authority();
DROP FUNCTION revoke_non_human_identity_delegation_session_authority();
DROP FUNCTION revoke_non_human_identity_delegation_client_authority();
DROP FUNCTION revoke_non_human_identity_delegation_guardian_authority();
DROP FUNCTION invalidate_non_human_identity_delegation_project(TEXT, JSONB);
DROP FUNCTION invalidate_non_human_identity_delegation_governed(TEXT, TEXT[], TEXT[]);
DROP FUNCTION revoke_non_human_identity_delegation_domain_governance();
DROP FUNCTION revoke_non_human_identity_delegation_governance_policy();
DROP FUNCTION revoke_non_human_identity_delegation_project_policy();
DROP FUNCTION revoke_non_human_identity_delegation_tenant_governance();

-- users.identity_kind is replaced by users.kind, the new column's checks first.
ALTER TABLE users
    DROP CONSTRAINT users_kind_check,
    DROP CONSTRAINT users_non_human_identity_owner_check,
    DROP CONSTRAINT users_non_human_identity_pending_owner_check;
ALTER TABLE users ADD COLUMN kind_prev TEXT NOT NULL DEFAULT 'person';

DO $$
DECLARE
    project TEXT;
BEGIN
    FOR project IN SELECT id FROM projects LOOP
        PERFORM set_config('app.current_project_id', project, true);
        UPDATE users SET kind_prev = 'agent'
         WHERE project_id = project AND identity_kind = 'non_human';
        UPDATE non_human_identity_authorizations
           SET data_json = (data_json - 'NonHumanIdentityID') || jsonb_build_object('AgentID', data_json->'NonHumanIdentityID')
         WHERE project_id = project AND data_json ? 'NonHumanIdentityID';
    END LOOP;
    PERFORM set_config('app.current_project_id', '', true);
END $$;

ALTER TABLE users DROP COLUMN identity_kind;
ALTER TABLE users RENAME COLUMN kind_prev TO kind;

ALTER TABLE users
    ADD CONSTRAINT users_kind_check
        CHECK (kind IN ('person', 'agent')) NOT VALID,
    ADD CONSTRAINT users_agent_owner_check
        CHECK ((kind = 'agent') = (owner_user_id <> '')) NOT VALID,
    ADD CONSTRAINT users_agent_pending_owner_check
        CHECK (pending_owner_user_id = '' OR kind = 'agent') NOT VALID;

-- The default person-only directory count must remain index-only (0038).
CREATE INDEX users_project_created_id_person_idx
    ON users (project_id, created_at_ms, id)
    WHERE NOT is_anonymous AND kind <> 'agent';

-- Tables, then the columns, constraints, indexes and policies on them.
ALTER TABLE non_human_identity_authorizations RENAME TO agent_authorizations;
ALTER TABLE non_human_identity_creation_receipts RENAME TO agent_creation_receipts;
ALTER TABLE non_human_identity_delegation_refresh_tokens RENAME TO agent_oauth_refresh_tokens;
ALTER TABLE agent_authorizations RENAME COLUMN non_human_identity_id TO agent_id;
ALTER TABLE agent_creation_receipts RENAME COLUMN non_human_identity_id TO agent_id;
ALTER TABLE agent_authorizations RENAME CONSTRAINT non_human_identity_authorizations_pkey TO agent_authorizations_pkey;
ALTER TABLE agent_authorizations RENAME CONSTRAINT non_human_identity_authorizations_project_id_client_id_fkey TO agent_authorizations_project_id_client_id_fkey;
ALTER TABLE agent_authorizations RENAME CONSTRAINT non_human_identity_authorizations_project_id_fkey TO agent_authorizations_project_id_fkey;
ALTER TABLE agent_authorizations RENAME CONSTRAINT non_human_identity_authorizations_revision_check TO agent_authorizations_revision_check;
ALTER TABLE agent_creation_receipts RENAME CONSTRAINT non_human_identity_creation_receipts_pkey TO agent_creation_receipts_pkey;
ALTER TABLE agent_creation_receipts RENAME CONSTRAINT non_human_identity_creation_receipts_project_id_fkey TO agent_creation_receipts_project_id_fkey;
ALTER TABLE agent_oauth_refresh_tokens RENAME CONSTRAINT non_human_identity_delegation_refresh_tokens_pkey TO agent_oauth_refresh_tokens_pkey;
ALTER TABLE agent_oauth_refresh_tokens RENAME CONSTRAINT non_human_identity_delegation_refresh_tokens_authorization_fkey TO agent_oauth_refresh_tokens_project_id_authorization_id_fkey;
ALTER INDEX non_human_identity_authorizations_identity_idx RENAME TO agent_authorizations_agent_idx;
ALTER INDEX non_human_identity_authorizations_client_idx RENAME TO agent_authorizations_client_idx;
ALTER INDEX non_human_identity_authorizations_code_idx RENAME TO agent_authorizations_code_idx;
ALTER INDEX non_human_identity_authorizations_expiry_idx RENAME TO agent_authorizations_expiry_idx;
ALTER INDEX non_human_identity_authorizations_owner_idx RENAME TO agent_authorizations_owner_idx;
ALTER INDEX non_human_identity_authorizations_sid_idx RENAME TO agent_authorizations_sid_idx;
ALTER INDEX non_human_identity_creation_receipts_owner_idx RENAME TO agent_creation_receipts_owner_idx;
ALTER INDEX non_human_identity_creation_receipts_subject_idx RENAME TO agent_creation_receipts_subject_idx;
ALTER POLICY non_human_identity_authorizations_project_isolation ON agent_authorizations RENAME TO agent_authorizations_project_isolation;
ALTER POLICY non_human_identity_creation_receipts_project_isolation ON agent_creation_receipts RENAME TO agent_creation_receipts_project_isolation;
ALTER POLICY non_human_identity_delegation_refresh_project_isolation ON agent_oauth_refresh_tokens RENAME TO agent_oauth_refresh_project_isolation;

-- The v5 functions, as 0080 last defined them: the two SQL functions first,
-- agent_authority_settings before agent_authority_changes, which calls it,
-- as a SQL body is checked when it is created.
CREATE FUNCTION agent_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','non_human_identities','phone','tenants']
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

CREATE FUNCTION agent_oauth_domain_users(affected_project TEXT, affected_domains TEXT[])
RETURNS TABLE (user_id TEXT) LANGUAGE sql STABLE AS $$
 SELECT u.id FROM users u
  WHERE u.project_id = affected_project AND u.email_domain = ANY(affected_domains)
$$;

CREATE FUNCTION invalidate_agent_creation_receipts() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  UPDATE agent_creation_receipts SET invalidated=true WHERE project_id=OLD.project_id AND (agent_id=OLD.id OR owner_id=OLD.id OR caller_id=OLD.id);
  RETURN OLD;
 END IF;
 IF OLD.owner_user_id <> NEW.owner_user_id OR OLD.kind <> NEW.kind OR
 (lower(NEW.status) NOT IN ('','active') AND OLD.status <> NEW.status) OR
 (NOT OLD.is_anonymous AND NEW.is_anonymous) OR
 (OLD.merged_into_user_id <> NEW.merged_into_user_id AND NEW.merged_into_user_id <> '') OR
 (lower(OLD.role) = 'admin' AND lower(NEW.role) <> 'admin') THEN
  UPDATE agent_creation_receipts SET invalidated=true WHERE project_id=OLD.project_id AND (agent_id=OLD.id OR owner_id=OLD.id OR caller_id=OLD.id);
 END IF;
 RETURN NEW;
END;
$$;

CREATE FUNCTION invalidate_agent_oauth_governed(affected_project TEXT, affected_tenants TEXT[], affected_domains TEXT[])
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

CREATE FUNCTION invalidate_agent_oauth_project(affected_project TEXT, cause JSONB) RETURNS VOID LANGUAGE plpgsql AS $$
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

CREATE FUNCTION revoke_agent_oauth_client_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND client_id=OLD.id AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_agent_oauth_domain_governance() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  PERFORM invalidate_agent_oauth_governed(NEW.project_id, ARRAY[NEW.tenant_id], ARRAY[lower(NEW.domain)]);
 ELSIF TG_OP='DELETE' THEN
  PERFORM invalidate_agent_oauth_governed(OLD.project_id, ARRAY[OLD.tenant_id], ARRAY[lower(OLD.domain)]);
 ELSE
  PERFORM invalidate_agent_oauth_governed(OLD.project_id, ARRAY[OLD.tenant_id, NEW.tenant_id], ARRAY[lower(OLD.domain), lower(NEW.domain)]);
 END IF;
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_agent_oauth_governance_policy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  PERFORM invalidate_agent_oauth_project(NEW.project_id, jsonb_build_object('cause','login_policy'));
 ELSE
  PERFORM invalidate_agent_oauth_project(OLD.project_id, jsonb_build_object('cause','login_policy'));
 END IF;
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_agent_oauth_guardian_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1 WHERE project_id=OLD.project_id AND owner_id=OLD.child_user_id AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_agent_oauth_project_policy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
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

CREATE FUNCTION revoke_agent_oauth_session_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND human_sid=OLD.sid AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_agent_oauth_tenant_governance() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 PERFORM invalidate_agent_oauth_governed(
  OLD.project_id,
  ARRAY[OLD.id],
  array_remove(
   ARRAY(SELECT lower(d.domain) FROM domains d
         WHERE d.project_id=OLD.project_id AND d.tenant_id=OLD.id AND d.status='verified')
   || ARRAY[lower(OLD.primary_domain), lower(NEW.primary_domain)],
   ''));
 RETURN NULL;
END; $$;

CREATE FUNCTION revoke_agent_oauth_user_authority() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE agent_authorizations SET revoked_at_ms=GREATEST(1,(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT),revision=revision+1
 WHERE project_id=OLD.project_id AND (owner_id=OLD.id OR agent_id=OLD.id) AND revoked_at_ms=0;
 RETURN NULL;
END; $$;

-- The v5 triggers, the two on users naming kind again.
CREATE TRIGGER agent_oauth_client_update AFTER UPDATE OF revision ON oauth_clients FOR EACH ROW WHEN (OLD.revision IS DISTINCT FROM NEW.revision) EXECUTE FUNCTION revoke_agent_oauth_client_authority();
CREATE TRIGGER agent_oauth_domain_delete AFTER DELETE ON domains FOR EACH ROW
 WHEN (OLD.status='verified')
 EXECUTE FUNCTION revoke_agent_oauth_domain_governance();
CREATE TRIGGER agent_oauth_domain_policy AFTER UPDATE OF status,tenant_id,domain ON domains FOR EACH ROW
 WHEN ((OLD.status='verified' OR NEW.status='verified')
   AND (OLD.status IS DISTINCT FROM NEW.status
     OR OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
     OR lower(OLD.domain) IS DISTINCT FROM lower(NEW.domain)))
 EXECUTE FUNCTION revoke_agent_oauth_domain_governance();
CREATE TRIGGER agent_oauth_guardian_delete AFTER DELETE ON guardian_edges FOR EACH ROW EXECUTE FUNCTION revoke_agent_oauth_guardian_authority();
CREATE TRIGGER agent_oauth_login_policy AFTER INSERT OR UPDATE OF allowed_methods,sso_required,sso_connection_json,require_2fa,password_min_length,session_idle_timeout_seconds,session_absolute_timeout_seconds OR DELETE ON login_policies FOR EACH ROW EXECUTE FUNCTION revoke_agent_oauth_governance_policy();
CREATE TRIGGER agent_oauth_project_policy AFTER UPDATE OF config_json,status ON projects FOR EACH ROW
 WHEN (OLD.config_json IS DISTINCT FROM NEW.config_json OR OLD.status IS DISTINCT FROM NEW.status)
 EXECUTE FUNCTION revoke_agent_oauth_project_policy();
CREATE TRIGGER agent_oauth_refresh_delete AFTER DELETE ON refresh_tokens FOR EACH ROW EXECUTE FUNCTION revoke_agent_oauth_session_authority();
CREATE TRIGGER agent_oauth_session_delete AFTER DELETE ON sessions FOR EACH ROW EXECUTE FUNCTION revoke_agent_oauth_session_authority();
CREATE TRIGGER agent_oauth_session_update AFTER UPDATE OF revoked_at_ms ON sessions FOR EACH ROW WHEN (OLD.revoked_at_ms IS DISTINCT FROM NEW.revoked_at_ms) EXECUTE FUNCTION revoke_agent_oauth_session_authority();
CREATE TRIGGER agent_oauth_tenant_policy AFTER UPDATE OF status,primary_domain ON tenants FOR EACH ROW
 WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.primary_domain IS DISTINCT FROM NEW.primary_domain)
 EXECUTE FUNCTION revoke_agent_oauth_tenant_governance();
CREATE TRIGGER agent_oauth_user_delete AFTER DELETE ON users FOR EACH ROW EXECUTE FUNCTION revoke_agent_oauth_user_authority();
CREATE TRIGGER agent_oauth_user_update AFTER UPDATE OF password_hash,password_change_required,owner_user_id,kind,status,is_anonymous,merged_into_user_id,email,email_verified,idv_verified,date_of_birth_ms,date_of_birth_present,market,role ON users
 FOR EACH ROW WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash OR OLD.password_change_required IS DISTINCT FROM NEW.password_change_required OR OLD.owner_user_id IS DISTINCT FROM NEW.owner_user_id OR OLD.kind IS DISTINCT FROM NEW.kind OR OLD.status IS DISTINCT FROM NEW.status OR OLD.is_anonymous IS DISTINCT FROM NEW.is_anonymous OR OLD.merged_into_user_id IS DISTINCT FROM NEW.merged_into_user_id OR OLD.email IS DISTINCT FROM NEW.email OR OLD.email_verified IS DISTINCT FROM NEW.email_verified OR OLD.idv_verified IS DISTINCT FROM NEW.idv_verified OR OLD.date_of_birth_ms IS DISTINCT FROM NEW.date_of_birth_ms OR OLD.date_of_birth_present IS DISTINCT FROM NEW.date_of_birth_present OR OLD.market IS DISTINCT FROM NEW.market OR OLD.role IS DISTINCT FROM NEW.role) EXECUTE FUNCTION revoke_agent_oauth_user_authority();
CREATE TRIGGER agent_oauth_verified_domain AFTER INSERT ON domains FOR EACH ROW
 WHEN (NEW.status='verified')
 EXECUTE FUNCTION revoke_agent_oauth_domain_governance();
CREATE TRIGGER users_invalidate_agent_creation_receipts
 AFTER UPDATE OF owner_user_id,kind,status,is_anonymous,merged_into_user_id,role OR DELETE ON users
 FOR EACH ROW EXECUTE FUNCTION invalidate_agent_creation_receipts();
