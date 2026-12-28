-- 0102_add_shared_mail_and_group_rules.down.sql
--
-- The way back takes with it what the older release has no word for: the names
-- of non-human identities, the keys of a mail service, and the domains that the
-- product gave to companies. Whoever signed in with an address on such a domain
-- keeps it, as a domain's row says nothing of the addresses on it.
SET LOCAL lock_timeout = '10s';

-- The same order as on the way up, so that two of them never wait for each other.
LOCK TABLE projects, users, tenants IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE domains, tenant_rules, tenant_memberships, tenant_member_removals, identifiers, project_credentials
    IN ACCESS EXCLUSIVE MODE;

DROP TABLE guardian_invitations;
DROP TABLE kept_addresses;

-- Under FORCE the table's owner sees no project's rows, so it is lifted while
-- they go.
ALTER TABLE identifiers NO FORCE ROW LEVEL SECURITY;
DELETE FROM identifiers WHERE use = 'name';
ALTER TABLE identifiers FORCE ROW LEVEL SECURITY;
DROP INDEX identifiers_one_name_a_domain;
ALTER TABLE identifiers
    DROP CONSTRAINT identifiers_name_check,
    DROP CONSTRAINT identifiers_use_check;
ALTER TABLE identifiers ADD CONSTRAINT identifiers_use_check CHECK (use IN ('sign_in', 'recovery'));
COMMENT ON COLUMN identifiers.use IS 'Signs in, or only gets the account back.';

ALTER TABLE tenant_member_removals DROP COLUMN needs_admin;
ALTER TABLE tenant_memberships DROP COLUMN ends_told_at_ms, DROP COLUMN suspended_by;
ALTER TABLE tenant_rules DROP COLUMN groups;

DELETE FROM domains WHERE verification_method = 'product';
ALTER TABLE domains
    DROP CONSTRAINT domains_verification_method_check,
    DROP COLUMN mailboxes_said_by,
    DROP COLUMN mailboxes_here;
ALTER TABLE domains ADD CONSTRAINT domains_verification_method_check
    CHECK (verification_method IN ('dns_txt', 'email', 'staff'));
COMMENT ON COLUMN domains.verification_method IS 'How it is checked: dns_txt, a DNS record; staff, the project''s own staff saying so; or email, for a company that was made of the people who signed up with its addresses.';

ALTER TABLE project_credentials DROP CONSTRAINT project_credentials_kind_check;
DELETE FROM project_credentials WHERE kind = 'mail_host';
ALTER TABLE project_credentials ADD CONSTRAINT project_credentials_kind_check
    CHECK (kind IN ('publishable', 'secret', 'mtls', 'directory_reader', 'project_directory_reader', 'tenant_operator', 'managed_child_reader', 'account_classifier', 'delivery_reporter'));
