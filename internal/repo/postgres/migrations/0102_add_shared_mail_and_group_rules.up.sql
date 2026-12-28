-- 0102_add_shared_mail_and_group_rules.up.sql
--
-- For companies whose mail the product runs, and for more than one of things.
--
-- domains.mailboxes_here says that the mailboxes on a domain open with this
-- login, so a code sent there would prove nothing. The product's mail service
-- says so with a credential of its own, and gives a company without a domain
-- one under a domain of the product's.
--
-- An identifier may be only a name, for a non-human identity that people write
-- to. An address may be kept for nobody (kept_addresses). A company may have a
-- rule for one group, and a child more than one guardian, each asked by mail
-- (guardian_invitations).
--
-- A place says who suspended it. Every place that is suspended now was
-- suspended by a person, as no company had a directory of its own before 0099.
-- Whoever leaves while a person has them suspended, or from a group that the
-- company's rule names, comes back only when an admin lets them in anew, so
-- what is kept of a place that ended says so.
--
-- It only adds, or loosens a check. The release before this one runs on the
-- database after it.
--
-- Locks: ACCESS EXCLUSIVE on domains, tenant_rules, tenant_memberships,
-- tenant_member_removals, identifiers and project_credentials, each for a new
-- column with a constant default or for a check that takes one word more. Such a check is looked at
-- for every row of identifiers, which is the one large table here: a second
-- for a few million rows. SHARE ROW EXCLUSIVE on projects, tenants and users,
-- which the new tables point to. All of them are taken first, as in 0100.
--
-- It waits at most ten seconds for a lock, and begins no new try after ten.
-- Then the file rolls back whole and version 102 is left dirty:
-- `identity migrate force 101`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

-- As in 0100: it waits long only while it holds nothing, and for the others
-- less, all together, than the second after which the database looks for two
-- that wait for each other.
DO $$
DECLARE
 wanted TEXT[] := ARRAY['projects', 'users', 'tenants', 'domains', 'tenant_rules', 'tenant_memberships',
     'tenant_member_removals', 'identifiers', 'project_credentials'];
 give_up TIMESTAMPTZ := clock_timestamp() + interval '10 seconds';
 first_wanted TEXT := wanted[1];
 wants TEXT;
BEGIN
 LOOP
  BEGIN
   FOREACH wants IN ARRAY array_prepend(first_wanted, wanted) LOOP
    EXECUTE format('LOCK TABLE %I IN %s MODE', wants, CASE
      WHEN wants IN ('projects', 'users', 'tenants') THEN 'SHARE ROW EXCLUSIVE'
      ELSE 'ACCESS EXCLUSIVE' END);
    PERFORM set_config('lock_timeout', '50ms', true);
   END LOOP;
   RETURN;
  EXCEPTION WHEN lock_not_available THEN
   IF clock_timestamp() > give_up THEN
    RAISE;
   END IF;
   first_wanted := wants;
  END;
 END LOOP;
END $$;

-- domains: whether the mailboxes on it open with this login, and who said so.
ALTER TABLE domains
    ADD COLUMN mailboxes_here BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN mailboxes_said_by TEXT NOT NULL DEFAULT '',
    ADD CONSTRAINT domains_mailboxes_said_by_check
    CHECK (mailboxes_said_by IN ('', 'product', 'tenant') AND mailboxes_here = (mailboxes_said_by <> '')),
    DROP CONSTRAINT domains_verification_method_check;
ALTER TABLE domains
    ADD CONSTRAINT domains_verification_method_check
    CHECK (verification_method IN ('dns_txt', 'email', 'staff', 'product'));
COMMENT ON COLUMN domains.mailboxes_here IS 'Whoever signs in to an account opens its mailbox on this domain with it, so a code sent there would prove nothing and none is sent.';
COMMENT ON COLUMN domains.mailboxes_said_by IS 'Who said so: the product, by its mail service or its staff, or the company itself, which takes back only what it said. Empty while it is off.';
COMMENT ON COLUMN domains.verification_method IS 'How it was shown to be the company''s: a DNS record, a mail to the domain, the product''s staff, or that it is under a domain of the product''s own, whose mail service gave it.';

-- tenant_rules: a rule for whoever is in one group.
ALTER TABLE tenant_rules ADD COLUMN groups JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(groups) = 'array');
COMMENT ON COLUMN tenant_rules.groups IS 'A list of GroupRule, in order: the first whose group somebody is in holds for them, before the rule for members, for guests and for the company''s own accounts.';

-- tenant_memberships: who suspended a place, and whether its end was told.
ALTER TABLE tenant_memberships
    ADD COLUMN suspended_by TEXT NOT NULL DEFAULT '' CHECK (suspended_by IN ('', 'person', 'directory')),
    ADD COLUMN ends_told_at_ms BIGINT NOT NULL DEFAULT 0;
UPDATE tenant_memberships SET suspended_by = 'person' WHERE status = 'suspended';
COMMENT ON COLUMN tenant_memberships.suspended_by IS 'Who suspended it: a person, or the company''s directory, which brings back only what it suspended itself. Empty while it is not suspended. A suspended one without a word was suspended by the release before this one, and counts as a person''s.';
COMMENT ON COLUMN tenant_memberships.ends_told_at_ms IS 'When its holder was told that it ends soon. 0: not yet.';

-- tenant_member_removals: who comes back only by an admin's word.
ALTER TABLE tenant_member_removals ADD COLUMN needs_admin BOOLEAN NOT NULL DEFAULT false;
COMMENT ON COLUMN tenant_member_removals.needs_admin IS 'They come back only when an admin adds or invites them anew, and neither by the company''s directory or sign-in, nor by an invitation from before, nor by their address. So it is when a person had them suspended as the place ended, or when they were in a group, made by hand, that the company''s rule names.';

-- identifiers: one that is only a name. Nothing signs in with it, it is never
-- where mail with a code goes, and nobody proves it. A non-human identity has
-- one on each domain.
ALTER TABLE identifiers DROP CONSTRAINT identifiers_use_check;
ALTER TABLE identifiers
    ADD CONSTRAINT identifiers_use_check CHECK (use IN ('sign_in', 'recovery', 'name')),
    ADD CONSTRAINT identifiers_name_check
    CHECK (use <> 'name' OR kind = 'email' AND NOT is_main AND proved_at_ms = 0 AND offered_by_tenant_id <> '');
CREATE UNIQUE INDEX identifiers_one_name_a_domain ON identifiers (project_id, user_id, domain)
    WHERE use = 'name' AND state <> 'taken_back';
COMMENT ON COLUMN identifiers.use IS 'Signs in, only gets the account back, or is only the name of a non-human identity that people write to.';

CREATE TABLE kept_addresses (
  project_id         TEXT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
  tenant_id          TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  value              TEXT NOT NULL CHECK (value <> ''),
  value_key_version  INTEGER NOT NULL DEFAULT 0,
  address            TEXT NOT NULL CHECK (address <> '' AND address = lower(address)),
  domain             TEXT NOT NULL CHECK (domain <> '' AND domain = lower(domain)),
  note               TEXT NOT NULL DEFAULT '',
  kept_by            TEXT NOT NULL DEFAULT '',
  created_at_ms      BIGINT NOT NULL,
  updated_at_ms      BIGINT NOT NULL,
  PRIMARY KEY (project_id, value)
);
CREATE INDEX kept_addresses_by_tenant ON kept_addresses (project_id, tenant_id, domain, address);
-- An address is kept once, whichever key its digest was made with. A username is compared with it as it is written.
CREATE UNIQUE INDEX kept_addresses_one_address ON kept_addresses (project_id, address);
COMMENT ON TABLE kept_addresses IS 'An address on a company''s domain that it keeps for nobody, such as its help desk''s. No account gets it, at no company.';
COMMENT ON COLUMN kept_addresses.project_id IS 'The project. Nothing is shared between two.';
COMMENT ON COLUMN kept_addresses.tenant_id IS 'The company that keeps it.';
COMMENT ON COLUMN kept_addresses.value IS 'The form an identifier would have it in: the address as sign-in compares it, or its keyed digest where the project keeps digests.';
COMMENT ON COLUMN kept_addresses.value_key_version IS 'Which key the digest was made with. 0: it is the address itself.';
COMMENT ON COLUMN kept_addresses.address IS 'The address, which can always be read, as it is no person''s.';
COMMENT ON COLUMN kept_addresses.domain IS 'Its domain. The row goes when the company gives the domain up.';
COMMENT ON COLUMN kept_addresses.note IS 'What it is for, in the words of whoever kept it. Only the company''s admins read it.';
COMMENT ON COLUMN kept_addresses.kept_by IS 'The account that kept it. Empty: the product''s mail service or its staff.';
COMMENT ON COLUMN kept_addresses.created_at_ms IS 'Since when.';
COMMENT ON COLUMN kept_addresses.updated_at_ms IS 'When its note last changed.';
ALTER TABLE kept_addresses ENABLE ROW LEVEL SECURITY;
ALTER TABLE kept_addresses FORCE ROW LEVEL SECURITY;
CREATE POLICY kept_addresses_project_isolation ON kept_addresses
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE guardian_invitations (
  id                   TEXT PRIMARY KEY,
  project_id           TEXT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
  child_user_id        TEXT NOT NULL,
  email                TEXT NOT NULL CHECK (email <> ''),
  invited_by_user_id   TEXT NOT NULL,
  token_sha256         BYTEA NOT NULL CHECK (length(token_sha256) = 32),
  language             TEXT NOT NULL DEFAULT '',
  status               TEXT NOT NULL CHECK (status IN ('open', 'accepted', 'cancelled')),
  accepted_by_user_id  TEXT NOT NULL DEFAULT '',
  created_at_ms        BIGINT NOT NULL,
  expires_at_ms        BIGINT NOT NULL CHECK (expires_at_ms > created_at_ms),
  ended_at_ms          BIGINT NOT NULL DEFAULT 0,
  FOREIGN KEY (project_id, child_user_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
  FOREIGN KEY (project_id, invited_by_user_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
  CHECK ((status = 'open') = (ended_at_ms = 0) AND (status = 'accepted') = (accepted_by_user_id <> ''))
);
CREATE UNIQUE INDEX guardian_invitations_one_token ON guardian_invitations (token_sha256);
CREATE UNIQUE INDEX guardian_invitations_one_open ON guardian_invitations (project_id, child_user_id, lower(email)) WHERE status = 'open';
CREATE INDEX guardian_invitations_by_inviter ON guardian_invitations (project_id, invited_by_user_id);
CREATE INDEX guardian_invitations_expired ON guardian_invitations (expires_at_ms);
COMMENT ON TABLE guardian_invitations IS 'A guardian of a child asked another adult by mail to look after the child too.';
COMMENT ON COLUMN guardian_invitations.id IS 'The invitation.';
COMMENT ON COLUMN guardian_invitations.project_id IS 'The project. Nothing is shared between two.';
COMMENT ON COLUMN guardian_invitations.child_user_id IS 'The child. The row goes with the account.';
COMMENT ON COLUMN guardian_invitations.email IS 'The address it was sent to. Only an account that has proved it may accept.';
COMMENT ON COLUMN guardian_invitations.invited_by_user_id IS 'The guardian who asked. The row goes with the account, so nobody comes in by the word of somebody who is gone.';
COMMENT ON COLUMN guardian_invitations.token_sha256 IS 'The digest of the token in the link. The token itself is kept nowhere.';
COMMENT ON COLUMN guardian_invitations.language IS 'The language it was sent in. Empty: the project''s.';
COMMENT ON COLUMN guardian_invitations.status IS 'Open, accepted, or cancelled by a guardian or by a newer one to the same address. An open one is over at expires_at_ms too.';
COMMENT ON COLUMN guardian_invitations.accepted_by_user_id IS 'Who accepted it.';
COMMENT ON COLUMN guardian_invitations.created_at_ms IS 'When it was made.';
COMMENT ON COLUMN guardian_invitations.expires_at_ms IS 'When the link stops working, 7 days later.';
COMMENT ON COLUMN guardian_invitations.ended_at_ms IS 'When it was accepted or cancelled. 0: it is open.';
ALTER TABLE guardian_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE guardian_invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY guardian_invitations_project_isolation ON guardian_invitations
    USING (project_id = current_setting('app.current_project_id', true));

-- project_credentials: what the product's own mail service holds. It comes
-- last because every call made with a key reads the table and waits from here
-- to the end.
ALTER TABLE project_credentials DROP CONSTRAINT project_credentials_kind_check;
ALTER TABLE project_credentials ADD CONSTRAINT project_credentials_kind_check
    CHECK (kind IN ('publishable', 'secret', 'mtls', 'directory_reader', 'project_directory_reader', 'tenant_operator', 'managed_child_reader', 'account_classifier', 'delivery_reporter', 'mail_host'));
