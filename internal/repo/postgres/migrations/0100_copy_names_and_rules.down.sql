-- 0100_copy_names_and_rules.down.sql
--
-- Takes the copy away again: the fence, the triggers on the new tables, the
-- rows that were copied, and the columns that were filled in. The functions
-- that guard delegated grants read the older tables again.
--
-- It is for tests, and for a day on which nobody has signed in yet. It
-- empties the new tables whole, so whatever a newer server wrote to them is
-- gone with the rest. Once somebody has signed in, the way back is the copy
-- of the database that was taken before the upgrade.
--
-- Of what the older tables held, refresh_tokens.sid and the sessions that
-- go with it were changed. Both stay: the server of the release before
-- reads a token that names its session as it does one that names none, and
-- a session it knows can still be ended by it.
--
-- An account that a directory switched off is 'deactivated' again. The
-- server of the release before has that one word for it, and shows a
-- directory an account with any other as one that is in.
--
-- Locks: ACCESS EXCLUSIVE on the tables that lose a trigger and on those
-- that are emptied, all at once and first.
SET LOCAL lock_timeout = '10s';

LOCK TABLE tenants, users, user_recovery_emails, oauth_identities, phone_number_claims, login_policies, tenant_memberships,
    refresh_tokens, non_human_identity_keys, identifiers, session_proofs, credentials_under_tenant, directory_people, apps, app_access,
    tenant_rules, sign_in_connections IN ACCESS EXCLUSIVE MODE;

DROP TRIGGER older_places ON tenant_memberships;
DROP FUNCTION refuse_older_place();
DROP TRIGGER older_rules ON login_policies;
DROP TRIGGER older_phone_claims ON phone_number_claims;
DROP TRIGGER older_provider_links ON oauth_identities;
DROP TRIGGER older_recovery_addresses ON user_recovery_emails;
DROP TRIGGER older_names_of_account ON users;
DROP TRIGGER older_names_of_new_account ON users;
DROP FUNCTION refuse_older_server();

DROP TRIGGER non_human_identity_delegation_identifier_update ON identifiers;
DROP TRIGGER non_human_identity_delegation_identifier_delete ON identifiers;
DROP FUNCTION revoke_non_human_identity_delegation_identifier_authority();
DROP TRIGGER non_human_identity_delegation_tenant_rule ON tenant_rules;
DROP FUNCTION revoke_non_human_identity_delegation_tenant_rule();

DO $$
DECLARE
 project TEXT;
BEGIN
 FOR project IN SELECT p.id FROM projects p ORDER BY p.id LOOP
  PERFORM set_config('app.current_project_id', project, true);
  UPDATE users u SET status = 'deactivated'
   FROM directory_people d
   WHERE u.project_id = project AND u.status = 'suspended' AND d.project_id = project AND d.tenant_id = '' AND d.user_id = u.id;
 END LOOP;
 PERFORM set_config('app.current_project_id', '', true);
END $$;

-- Every project at once: row security does not stand in the way of TRUNCATE.
TRUNCATE identifiers, session_proofs, credentials_under_tenant, directory_people, app_access, apps, tenant_rules, sign_in_connections;
UPDATE tenant_memberships SET identifier_id = '' WHERE identifier_id <> '';
DO $$
DECLARE
 project TEXT;
BEGIN
 FOR project IN SELECT p.id FROM projects p ORDER BY p.id LOOP
  PERFORM set_config('app.current_project_id', project, true);
  UPDATE non_human_identity_keys k SET first_added_by = '', first_added_at_ms = 0
   WHERE k.project_id = project AND (k.first_added_by <> '' OR k.first_added_at_ms <> 0);
 END LOOP;
 PERFORM set_config('app.current_project_id', '', true);
END $$;

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  (SELECT CASE WHEN jsonb_typeof(p->'login') = 'object' THEN
    CASE WHEN (p->'login') - 'source' = '{}'::jsonb THEN p - 'login' ELSE jsonb_set(p, '{login}', (p->'login') - 'source') END
   ELSE p END
   - ARRAY['accounts','anonymous','branding','console','cooldowns','cors','email_delivery','guardian','idv','invitations','lifetimes','links','managed_help','non_human_identities','oidc_provider','phone','rate_limits','retention','return_urls','saml_idp','sessions','tenants']
   FROM (SELECT CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
    (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
    '{}'::jsonb)) ELSE config END AS p) products)
 END
$$;

CREATE OR REPLACE FUNCTION non_human_identity_delegation_domain_users(affected_project text, affected_domains text[]) RETURNS TABLE(user_id text)
    LANGUAGE sql STABLE AS $$
 SELECT u.id FROM users u
  WHERE u.project_id = affected_project AND u.email_domain = ANY(affected_domains)
$$;

ALTER TABLE refresh_tokens ENABLE TRIGGER non_human_identity_delegation_refresh_delete;

CREATE OR REPLACE FUNCTION end_domain_memberships_off_domain() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 UPDATE tenant_memberships m
    SET status = 'inactive',
        updated_at_ms = (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT
  WHERE m.project_id = NEW.project_id AND m.user_id = NEW.id
    AND m.source = 'domain' AND m.status NOT IN ('inactive', 'suspended')
    AND NOT EXISTS (
         SELECT 1 FROM domains d
          WHERE d.project_id = m.project_id AND d.tenant_id = m.tenant_id
            AND lower(d.domain) = NEW.email_domain AND d.status = 'verified');
 RETURN NULL;
END; $$;
CREATE OR REPLACE FUNCTION end_non_human_identity_membership_sessions() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 PERFORM end_non_human_identity_tenant_sessions(OLD.project_id, OLD.tenant_id, OLD.user_id);
 RETURN NULL;
END; $$;
CREATE OR REPLACE FUNCTION end_non_human_identity_tenant_sessions_of_tenant() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 PERFORM end_non_human_identity_tenant_sessions(OLD.project_id, OLD.id, NULL);
 RETURN NULL;
END; $$;
