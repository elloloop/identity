-- 0099_add_identifiers_doors_and_apps.down.sql
--
-- The tables of 0099 go with what is in them, and the older ones get back
-- the shape of version 98. It is for the hour before anybody signed in on
-- the new tables. After that the way back is the copy of the database.
--
-- Version 98 has no word for a guest, a paused place, a place from a
-- directory or a company's own sign-in, a domain that waits or that staff
-- verified, an identity a company owns, or a key that reads the directory
-- of the whole project or reports for a mail relay, and it lets one
-- invitation wait for one address in a company. So this file refuses to run
-- while a row says any of these, and each is decided first. The refusal
-- rolls the file back and records version 98 dirty: run this release's
-- `identity migrate force 99`, decide the rows, then migrate down again.
--
-- The locks come first, so no such row lands between the check and the
-- constraint, and reads of these tables wait while it counts. The narrower
-- checks on tenant_memberships and users are added back NOT VALID, as the
-- count has just read every row. Row security is lifted for the table's
-- owner while it counts, as in 0098: under FORCE it would see no project's
-- rows. lock_timeout bounds the wait for the locks, as the up migration
-- does.
SET LOCAL lock_timeout = '10s';

LOCK TABLE tenant_memberships, domains, tenant_invitations, users, non_human_identity_states, project_credentials IN ACCESS EXCLUSIVE MODE;

ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_states NO FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
 places BIGINT;
 claims BIGINT;
 guests BIGINT;
 doubles BIGINT;
 identities BIGINT;
 keys BIGINT;
BEGIN
 SELECT count(*) INTO places FROM tenant_memberships
  WHERE role = 'guest' OR status = 'paused' OR source IN ('directory', 'sign_in');
 SELECT count(*) INTO claims FROM domains WHERE status = 'waiting' OR verification_method = 'staff';
 SELECT count(*) INTO guests FROM tenant_invitations WHERE role = 'guest';
 SELECT count(*) INTO doubles FROM (
  SELECT 1 FROM tenant_invitations WHERE status = 'pending'
   GROUP BY project_id, tenant_id, lower(email COLLATE "C") HAVING count(*) > 1) d;
 SELECT count(*) INTO identities FROM users u
   LEFT JOIN non_human_identity_states s ON s.project_id = u.project_id AND s.identity_id = u.id
  WHERE COALESCE(s.owner_tenant_id, '') <> '' OR (u.identity_kind = 'non_human' AND u.owner_user_id = '');
 SELECT count(*) INTO keys FROM project_credentials WHERE kind IN ('project_directory_reader', 'delivery_reporter');
 IF places + claims + guests + doubles + identities + keys > 0 THEN
  RAISE EXCEPTION 'version 98 cannot hold % tenant memberships, % domains, % invitations of guests, % addresses with two open invitations, % non-human identities of a company and % project credentials; change or remove each before migrating below 99', places, claims, guests, doubles, identities, keys;
 END IF;
END $$;

ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_states FORCE ROW LEVEL SECURITY;

-- project_credentials
ALTER TABLE project_credentials DROP CONSTRAINT project_credentials_kind_check;
ALTER TABLE project_credentials ADD CONSTRAINT project_credentials_kind_check
    CHECK (kind IN ('publishable','secret','mtls','directory_reader','tenant_operator','managed_child_reader','account_classifier'));

-- users
DROP TRIGGER account_deleted_with_unfinished ON users;
DROP FUNCTION delete_unfinished_of_account();
DROP INDEX passkey_challenges_by_user;
DROP INDEX qr_login_sessions_by_user;
DROP INDEX user_invitations_by_user;
DROP TRIGGER non_human_identity_reactivated ON users;
CREATE OR REPLACE FUNCTION mark_non_human_identity_reactivated() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE prior_project TEXT := current_setting('app.current_project_id', true);
BEGIN
 PERFORM set_config('app.current_project_id', NEW.project_id, true);
 INSERT INTO non_human_identity_states (project_id, identity_id, last_active_at_ms)
  VALUES (NEW.project_id, NEW.id, (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT)
 ON CONFLICT (project_id, identity_id) DO UPDATE SET last_active_at_ms = GREATEST(non_human_identity_states.last_active_at_ms, EXCLUDED.last_active_at_ms), suspended_authority = 0;
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
 RETURN NULL;
END; $$;
CREATE TRIGGER non_human_identity_reactivated AFTER UPDATE OF status ON users FOR EACH ROW
 WHEN (NEW.owner_user_id <> '' AND lower(NEW.status) IN ('', 'active') AND lower(OLD.status) NOT IN ('', 'active'))
 EXECUTE FUNCTION mark_non_human_identity_reactivated();
DROP TRIGGER non_human_identity_one_owner ON users;
DROP TRIGGER non_human_identity_one_owner ON non_human_identity_states;
DROP FUNCTION require_non_human_identity_owner();
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_non_human_identity_owner_check;
ALTER TABLE users
    ADD CONSTRAINT users_non_human_identity_owner_check
    CHECK ((identity_kind = 'non_human') = (owner_user_id <> '')) NOT VALID;
ALTER TABLE users ALTER COLUMN email DROP DEFAULT;

-- audit_events
DROP INDEX audit_events_by_tenant;
ALTER TABLE audit_events
    DROP COLUMN actor_address,
    DROP COLUMN tenant_id;

-- non-human identities
DROP INDEX non_human_identity_states_by_tenant;
ALTER TABLE non_human_identity_states DROP COLUMN owner_tenant_id;
DROP INDEX non_human_identity_keys_by_adder;
ALTER TABLE non_human_identity_keys
    DROP COLUMN first_added_at_ms,
    DROP COLUMN first_added_by;

-- requests of apps, codes to scan, groups
DROP INDEX oidc_authorizations_by_user;
DROP INDEX oidc_authorizations_app_session_idx;
ALTER TABLE oidc_authorizations
    DROP COLUMN refused_to,
    DROP COLUMN saml,
    DROP COLUMN app_session_id;
ALTER TABLE qr_login_sessions
    DROP COLUMN approved_by_sid,
    DROP COLUMN number;
DROP INDEX groups_by_tenant;
ALTER TABLE groups DROP COLUMN tenant_id;

-- tenant_invitations
CREATE UNIQUE INDEX tenant_invitations_open_email_fold_uidx ON tenant_invitations (project_id, tenant_id, lower(email COLLATE "C")) WHERE status = 'pending';
DROP INDEX tenant_invitations_by_mailbox;
DROP INDEX tenant_invitations_open_by_delivery;
DROP INDEX tenant_invitations_open_by_address;
DROP INDEX tenant_invitations_one_open_account;
DROP INDEX tenant_invitations_one_open_address;
ALTER TABLE tenant_invitations DROP CONSTRAINT IF EXISTS tenant_invitations_role_check;
ALTER TABLE tenant_invitations
    ADD CONSTRAINT tenant_invitations_role_check
    CHECK (role IN ('member', 'admin', 'owner'));
ALTER TABLE tenant_invitations
    DROP COLUMN wrong_codes,
    DROP COLUMN handed_over,
    DROP COLUMN language,
    DROP COLUMN ends_at_ms;

-- domains
DROP INDEX domains_aliases;
ALTER INDEX domains_one_verified RENAME TO domains_project_verified_domain_uidx;
ALTER INDEX domains_one_per_company RENAME TO domains_project_tenant_domain_uidx;
ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_verification_method_check;
ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_status_check;
ALTER TABLE domains
    ADD CONSTRAINT domains_status_check
    CHECK (status IN ('pending', 'verified', 'failed')),
    ADD CONSTRAINT domains_verification_method_check
    CHECK (verification_method IN ('dns_txt', 'email'));
ALTER TABLE domains DROP COLUMN alias_of_domain_id;

-- The tables, each after the ones that refer to it.
DROP TABLE older_proofs;
DROP TABLE app_access;
DROP TABLE apps;
DROP TABLE attached_logins;
DROP TABLE app_renewals;
DROP TABLE app_sessions;
DROP TABLE account_languages;
DROP TABLE invitation_reports;
DROP TABLE sender_domains;
DROP TABLE undeliverable_addresses;
DROP TABLE outgoing_messages;
DROP TABLE message_words;
DROP TABLE tenant_saml_keys;
DROP TABLE tenant_looks;
DROP TABLE client_requests;
DROP TABLE event_deliveries;
DROP TABLE app_passwords;
DROP TABLE credentials_under_tenant;
DROP TABLE directory_people;
DROP TABLE directory_tokens;
DROP TABLE sign_in_connections;
DROP TABLE tenant_rules;
DROP TABLE tenant_visits;
DROP TABLE session_proofs;
DROP TABLE proof_attempts;
DROP TABLE identifiers;

-- tenant_memberships
DROP INDEX tenant_memberships_ending;
DROP INDEX tenant_memberships_by_identifier;
ALTER TABLE tenant_memberships DROP CONSTRAINT IF EXISTS tenant_memberships_paused_reason_check;
ALTER TABLE tenant_memberships DROP CONSTRAINT IF EXISTS tenant_memberships_duties_check;
ALTER TABLE tenant_memberships DROP CONSTRAINT IF EXISTS tenant_memberships_status_check;
ALTER TABLE tenant_memberships DROP CONSTRAINT IF EXISTS tenant_memberships_role_check;
ALTER TABLE tenant_memberships DROP CONSTRAINT IF EXISTS tenant_memberships_source_check;
ALTER TABLE tenant_memberships
    ADD CONSTRAINT tenant_memberships_source_check
    CHECK (source IN ('domain', 'invited', 'added', 'created')) NOT VALID,
    ADD CONSTRAINT tenant_memberships_role_check
    CHECK (role IN ('member', 'admin', 'owner')) NOT VALID,
    ADD CONSTRAINT tenant_memberships_status_check
    CHECK (status IN ('active', 'pending', 'inactive', 'suspended')) NOT VALID;
ALTER TABLE tenant_memberships
    DROP COLUMN end_counts_from_ms,
    DROP COLUMN ends_at_ms,
    DROP COLUMN paused_reason,
    DROP COLUMN duties,
    DROP COLUMN asked_identifier_id,
    DROP COLUMN identifier_id;

-- sessions and refresh_tokens
DROP INDEX sessions_project_ended_idx;
DROP INDEX sessions_project_live_idx;
ALTER TABLE sessions DROP CONSTRAINT IF EXISTS sessions_ended_why_check;
ALTER TABLE sessions DROP COLUMN ended_why;
DROP INDEX refresh_tokens_project_expires_idx;
DROP INDEX refresh_tokens_project_sid_idx;

-- What 0099 said of the older tables. Version 98 says nothing of its own.
DO $$
DECLARE
 said RECORD;
BEGIN
 FOR said IN
  SELECT c.relname, a.attname FROM pg_description d
    JOIN pg_class c ON c.oid = d.objoid AND d.classoid = 'pg_class'::regclass
    LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = d.objsubid AND d.objsubid > 0
   WHERE c.oid IN ('tenant_memberships'::regclass, 'domains'::regclass, 'audit_events'::regclass,
                   'non_human_identity_keys'::regclass, 'non_human_identity_states'::regclass)
 LOOP
  IF said.attname IS NULL THEN
   EXECUTE format('COMMENT ON TABLE %I IS NULL', said.relname);
  ELSE
   EXECUTE format('COMMENT ON COLUMN %I.%I IS NULL', said.relname, said.attname);
  END IF;
 END LOOP;
END $$;
