-- drop.sql
--
-- Takes away what only the older calls read: their tables, the older names on users, and the fence that kept a
-- server of the release before from writing them. With them goes what the programs replaced: the older clients that
-- acted for people, their grants and refresh tokens, and what ended such a grant.
--
-- It waits. Nothing embeds it but the tests until the older calls go; then it becomes the next number in
-- internal/repo/postgres/migrations.
--
-- There is no way down: the data is gone, and the way back is a copy of the database taken before. As a migration,
-- its down file raises an exception that says so.
--
-- Every statement changes the catalog only, so it takes no longer for a million accounts than for one. Nothing is
-- dropped with CASCADE: what still hangs on one of these stops it, and has to be named here.
SET LOCAL lock_timeout = '10s';

-- First it looks. A project whose users have an address and that has no identifier was never copied.
DO $$
DECLARE
 prior_project TEXT := current_setting('app.current_project_id', true);
 project TEXT;
BEGIN
 FOR project IN SELECT p.id FROM projects p ORDER BY p.id LOOP
  PERFORM set_config('app.current_project_id', project, true);
  IF EXISTS (SELECT 1 FROM users u WHERE u.project_id = project AND u.email <> '')
   AND NOT EXISTS (SELECT 1 FROM identifiers i WHERE i.project_id = project) THEN
   RAISE EXCEPTION 'the names of project % were never copied: run the migration that copies them first', project;
  END IF;
 END LOOP;
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
END; $$;

DROP TRIGGER older_places ON tenant_memberships;
DROP FUNCTION refuse_older_place();
DROP TRIGGER older_names_of_new_account ON users;
DROP TRIGGER older_names_of_account ON users;

-- This trigger of the older server reads the columns that go. It has done nothing since the names were copied.
DROP TRIGGER tenant_domain_membership_email ON users;
DROP FUNCTION end_domain_memberships_off_domain();

-- These ended an older grant when what stood behind it changed, and nothing takes such a grant any more.
DROP TRIGGER non_human_identity_delegation_user_update ON users;
DROP TRIGGER non_human_identity_delegation_user_delete ON users;
DROP TRIGGER non_human_identity_delegation_identifier_update ON identifiers;
DROP TRIGGER non_human_identity_delegation_identifier_delete ON identifiers;
DROP TRIGGER non_human_identity_delegation_session_update ON sessions;
DROP TRIGGER non_human_identity_delegation_session_delete ON sessions;
DROP TRIGGER non_human_identity_delegation_refresh_delete ON refresh_tokens;
DROP TRIGGER non_human_identity_delegation_guardian_delete ON guardian_edges;
DROP TRIGGER non_human_identity_delegation_tenant_policy ON tenants;
DROP TRIGGER non_human_identity_delegation_tenant_rule ON tenant_rules;
DROP TRIGGER non_human_identity_delegation_domain_policy ON domains;
DROP TRIGGER non_human_identity_delegation_domain_delete ON domains;
DROP TRIGGER non_human_identity_delegation_verified_domain ON domains;
DROP TRIGGER non_human_identity_delegation_project_policy ON projects;

DROP TABLE oauth_identities, user_recovery_emails, phone_number_claims, login_policies, email_login_codes,
    magic_link_tokens, phone_verification_codes, recovery_email_codes, email_change_tokens, email_verification_tokens,
    login_challenges, oauth_one_time_codes, older_proofs, non_human_identity_delegation_refresh_tokens,
    non_human_identity_authorizations, oauth_clients;

-- The other triggers that called these went with their tables.
DROP FUNCTION refuse_older_server(), revoke_non_human_identity_delegation_user_authority(),
    revoke_non_human_identity_delegation_identifier_authority(), revoke_non_human_identity_delegation_session_authority(),
    revoke_non_human_identity_delegation_client_authority(), revoke_non_human_identity_delegation_guardian_authority(),
    revoke_non_human_identity_delegation_governance_policy(), revoke_non_human_identity_delegation_tenant_governance(),
    revoke_non_human_identity_delegation_tenant_rule(), revoke_non_human_identity_delegation_domain_governance(),
    revoke_non_human_identity_delegation_project_policy();
DROP FUNCTION invalidate_non_human_identity_delegation_governed(TEXT, TEXT[], TEXT[]),
    invalidate_non_human_identity_delegation_project(TEXT, JSONB), non_human_identity_delegation_domain_users(TEXT, TEXT[]),
    non_human_identity_delegation_authority_changes(JSONB, JSONB), non_human_identity_delegation_authority_settings(JSONB);

-- The columns that are made from email go before it. An index on a column goes with it.
ALTER TABLE users
    DROP COLUMN email_fold,
    DROP COLUMN email_domain,
    DROP COLUMN email,
    DROP COLUMN email_verified,
    DROP COLUMN email_verified_at_ms,
    DROP COLUMN phone_number,
    DROP COLUMN phone_verified,
    DROP COLUMN phone_verified_at_ms,
    DROP COLUMN username,
    DROP COLUMN recovery_email;
