-- 0099_add_identifiers_doors_and_apps.up.sql
--
-- The tables of a sign-in where an account has many names and each company
-- on it has its own rule. A name (identifiers) is a row of its own, so one
-- person may hold several and each is proved, suspended or taken back on
-- its own. A proof (proof_attempts) is one row whichever way it is made,
-- and a session keeps what it proved (session_proofs) and which companies
-- let it in (tenant_visits, tenant_rules). The rest are what a company
-- brings (its identity provider, its directory, its look), the apps that
-- are opened with a login, and the queues of what is told and sent.
--
-- It only adds, or loosens a check that would refuse a row of these tables.
-- The release before this one runs on the database after it: no column or
-- table it reads is gone, every new column of a table it writes has a
-- default, and no row is written here but one: a domain kept with capitals
-- is put in lower case, as every read of it already compares it. The rows
-- of the new tables come with the next migration.
--
-- A company's id has no foreign key where a cascade would lose something:
-- a way in that a company looks after stays its holder's, a visit that was
-- ended has to be remembered, and an app is still told that a session
-- ended. An id is never given twice, so such a row points to nothing else.
--
-- Checks hold the words a column may have. A word that grows with the code,
-- such as the kind of a message or the type of an event, has none, so a
-- release that adds one needs no migration.
--
-- Locks: SHARE on sessions and refresh_tokens while their indexes are
-- built, then ACCESS EXCLUSIVE on sessions, tenant_memberships, domains,
-- tenant_invitations, users, audit_events and a few small tables, and
-- SHARE ROW EXCLUSIVE on projects, tenants and oidc_clients, which the new
-- tables point to, all held to the end. No table is rewritten: a column is
-- added with a constant default, and a check on a large table is added NOT
-- VALID, which holds every later write and reads no row now. What does
-- read a whole table is the building of the indexes on sessions,
-- refresh_tokens, tenant_memberships and audit_events, and writes to the
-- table wait for it. Each says IF NOT EXISTS, and so do the columns it
-- needs: on a large table add them and build the index with CREATE INDEX
-- CONCURRENTLY before upgrading, as docs/UPGRADE.md shows, and this file
-- does nothing there.
--
-- lock_timeout bounds each wait for a lock, as in 0096. On a timeout, or a
-- deadlock with a server that is still at work, the file rolls back and
-- version 99 is left dirty: `identity migrate force 98`, then `identity
-- migrate` again.
SET LOCAL lock_timeout = '10s';

-- What the large tables need. The indexes come before the columns that lock
-- reads out too.
--
-- refresh_tokens: the tokens of one session, and those that ran out.
CREATE INDEX IF NOT EXISTS refresh_tokens_project_sid_idx ON refresh_tokens (project_id, sid);
CREATE INDEX IF NOT EXISTS refresh_tokens_project_expires_idx ON refresh_tokens (project_id, expires_at_ms);

-- sessions: the live ones by age, for the sweep that ends an idle one, and
-- the ended ones by when, for the sweep that forgets them.
CREATE INDEX IF NOT EXISTS sessions_project_live_idx ON sessions (project_id, created_at_ms) WHERE revoked_at_ms = 0;
CREATE INDEX IF NOT EXISTS sessions_project_ended_idx ON sessions (project_id, revoked_at_ms) WHERE revoked_at_ms > 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ended_why TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions
    ADD CONSTRAINT sessions_ended_why_check
    CHECK (ended_why IN ('', 'signed_out', 'signed_out_elsewhere', 'signed_out_everywhere', 'expired', 'idle', 'renewal_reused', 'password_changed', 'ways_changed', 'account_recovered', 'account_reset', 'account_released', 'account_merged', 'account_closed', 'account_suspended', 'way_taken_back', 'attached_removed', 'by_staff', 'rule_changed', 'tenant_suspended', 'access_changed', 'key_stopped', 'way_unknown')) NOT VALID;
COMMENT ON COLUMN sessions.ended_why IS 'Why it ended. Empty while it is live, and for one that ended before the reason was kept.';

-- tenant_memberships: the address a place is held by, an admin's part of
-- the work, and a place that is paused or ends by itself. A guest is a role
-- of its own.
ALTER TABLE tenant_memberships
    ADD COLUMN IF NOT EXISTS identifier_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS asked_identifier_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS duties TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS paused_reason TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ends_at_ms BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS end_counts_from_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tenant_memberships DROP CONSTRAINT IF EXISTS tenant_memberships_source_check;
ALTER TABLE tenant_memberships DROP CONSTRAINT IF EXISTS tenant_memberships_role_check;
ALTER TABLE tenant_memberships DROP CONSTRAINT IF EXISTS tenant_memberships_status_check;
ALTER TABLE tenant_memberships
    ADD CONSTRAINT tenant_memberships_source_check
    CHECK (source IN ('domain', 'invited', 'added', 'created', 'directory', 'sign_in')) NOT VALID,
    ADD CONSTRAINT tenant_memberships_role_check
    CHECK (role IN ('guest', 'member', 'admin', 'owner')) NOT VALID,
    ADD CONSTRAINT tenant_memberships_status_check
    CHECK (status IN ('active', 'pending', 'inactive', 'suspended', 'paused')) NOT VALID,
    ADD CONSTRAINT tenant_memberships_duties_check
    CHECK (duties <@ ARRAY['people', 'domains', 'security', 'non_human']) NOT VALID,
    ADD CONSTRAINT tenant_memberships_paused_reason_check
    CHECK (paused_reason IN ('', 'address_taken_back', 'address_suspended', 'address_not_taken', 'ended')) NOT VALID;
CREATE INDEX IF NOT EXISTS tenant_memberships_by_identifier ON tenant_memberships (project_id, identifier_id) WHERE identifier_id <> '';
CREATE INDEX IF NOT EXISTS tenant_memberships_ending ON tenant_memberships (project_id, ends_at_ms) WHERE ends_at_ms > 0 AND status = 'active';
COMMENT ON TABLE tenant_memberships IS 'One account in one company.';
COMMENT ON COLUMN tenant_memberships.id IS 'The membership.';
COMMENT ON COLUMN tenant_memberships.project_id IS 'The project.';
COMMENT ON COLUMN tenant_memberships.tenant_id IS 'The company.';
COMMENT ON COLUMN tenant_memberships.user_id IS 'The account.';
COMMENT ON COLUMN tenant_memberships.identifier_id IS 'The address they belong by. It is the only one this company is shown. A child belongs by a name. Empty for a non-human identity. The identifier cannot be removed while a place hangs on it.';
COMMENT ON COLUMN tenant_memberships.asked_identifier_id IS 'The address a paused member asked to come back by. An owner or admin says yes.';
COMMENT ON COLUMN tenant_memberships.source IS 'How they came in: by an address on one of the company''s domains, by an invitation, added by an admin, by making the company, from the company''s directory, or by its own sign-in.';
COMMENT ON COLUMN tenant_memberships.role IS 'What they may do there. A guest sees only what is shared with them.';
COMMENT ON COLUMN tenant_memberships.status IS 'Only an active place lets its holder in. A paused one keeps everything it had, and paused_reason says why it is. A company''s last active owner is never paused.';
COMMENT ON COLUMN tenant_memberships.role_granted_by IS 'Who gave the role.';
COMMENT ON COLUMN tenant_memberships.duties IS 'The parts of an admin''s work this admin has. Empty: all of them. Only an owner sets them. An invitation gives none: an admin who has only some invites no admin.';
COMMENT ON COLUMN tenant_memberships.paused_reason IS 'Why it is paused: the company that controls the address took it back, switched it off, or no longer lets it be used here, or the place reached its end.';
COMMENT ON COLUMN tenant_memberships.ends_at_ms IS 'When the place ends by itself. 0: never. A guest gets one from the company''s rule.';
COMMENT ON COLUMN tenant_memberships.end_counts_from_ms IS 'Since when the days of the company''s rule count for a guest: when the place began or was renewed. ends_at_ms follows from it when the rule changes. 0: the end was set by hand, or there is none.';
COMMENT ON COLUMN tenant_memberships.created_at_ms IS 'Since when.';
COMMENT ON COLUMN tenant_memberships.updated_at_ms IS 'When it last changed.';

-- The new tables. Each is of one project, and row security holds that in the
-- database too.

CREATE TABLE identifiers (
  id                       TEXT PRIMARY KEY,
  project_id               TEXT NOT NULL,
  user_id                  TEXT NOT NULL,
  kind                     TEXT NOT NULL CHECK (kind IN ('email', 'phone', 'username', 'provider', 'company')),
  value                    TEXT NOT NULL,
  source                   TEXT NOT NULL DEFAULT '',
  address                  TEXT NOT NULL DEFAULT '' CHECK (address = lower(address) OR value_key_version > 0),
  domain                   TEXT NOT NULL DEFAULT '' CHECK (domain = lower(domain) AND (address = '' OR value_key_version > 0 OR domain = substring(address from '[^@]*$'))),
  use                      TEXT NOT NULL DEFAULT 'sign_in' CHECK (use IN ('sign_in', 'recovery')),
  is_main                  BOOLEAN NOT NULL DEFAULT false,
  state                    TEXT NOT NULL CHECK (state IN ('unproved', 'active', 'offered', 'suspended', 'taken_back')),
  added_at_ms              BIGINT NOT NULL,
  proved_at_ms             BIGINT NOT NULL DEFAULT 0,
  last_used_at_ms          BIGINT NOT NULL DEFAULT 0,
  hold_started_at_ms       BIGINT NOT NULL DEFAULT 0,
  taken_back_at_ms         BIGINT NOT NULL DEFAULT 0,
  taken_back_by_tenant_id  TEXT NOT NULL DEFAULT '',
  taken_back_reason        TEXT NOT NULL DEFAULT '' CHECK (taken_back_reason IN ('', 'removed', 'address', 'directory', 'domain', 'holder_from_before')),
  findable                 BOOLEAN NOT NULL DEFAULT false,
  offered_by_tenant_id     TEXT NOT NULL DEFAULT '',
  offer_moves_place        BOOLEAN NOT NULL DEFAULT false,
  suspended_at_ms          BIGINT NOT NULL DEFAULT 0,
  value_key_version        INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE
);
COMMENT ON TABLE identifiers IS 'One thing that names an account: an address, a phone, a username, or an account at a provider.';
COMMENT ON COLUMN identifiers.id IS 'The identifier.';
COMMENT ON COLUMN identifiers.project_id IS 'The project. Nothing is shared between two.';
COMMENT ON COLUMN identifiers.user_id IS 'The account it signs in to. The row goes with the account.';
COMMENT ON COLUMN identifiers.kind IS 'What it is.';
COMMENT ON COLUMN identifiers.value IS 'The address in the form sign-in compares, the number, the username, or the provider''s own id for the person. A name on an alias domain is kept under the domain it is an alias of, so both are one row. Where the project keeps no work addresses, the keyed digest of that form: the key is a secret of the project, kept encrypted with the server''s key as a connection''s secret is, and never in this database in the clear.';
COMMENT ON COLUMN identifiers.source IS 'Which provider, or which company connection, the value is from.';
COMMENT ON COLUMN identifiers.address IS 'The email address as the person gave it, in lower case and with its domain as punycode. Only an email identifier holds its address. A provider''s or a company sign-in''s row remembers the address it last named, so the company that controls it can take it back. Ending an alias puts value back from it. Where the project keeps no work addresses and this is one, it is empty for an email identifier, as the person types it each time it is proved, and the keyed digest of the address, made as value is, for a provider''s or a company sign-in''s row. Nothing can mail either or read it back.';
COMMENT ON COLUMN identifiers.domain IS 'The address''s domain. Who verified that domain now is looked up each time, never copied here. It is kept where the project keeps no work addresses, so the company on it is still known.';
COMMENT ON COLUMN identifiers.use IS 'Signs in, or only gets the account back.';
COMMENT ON COLUMN identifiers.is_main IS 'Where the account''s mail goes.';
COMMENT ON COLUMN identifiers.state IS 'An unproved one signs in with a password only. When somebody proves it, or its company''s directory names it, it leaves this account. This account keeps its own password and gets nothing of theirs. An offered one was given by its company and signs nothing in until the person takes it. A suspended one is switched off by its company''s directory: nothing was freed, and it comes back as it was. One that was taken back still finds the account for a password, for the project''s new_address_days.';
COMMENT ON COLUMN identifiers.added_at_ms IS 'When it was added.';
COMMENT ON COLUMN identifiers.proved_at_ms IS 'When it was last proved, in a way the company that controls it takes for its addresses. A place in that company needs one newer than its domain. One that is older is held from before: it enters nothing of that company, its directory makes no place by it, and its holder confirms it by proving it again together with a way of their own. A proof older than the last time it was taken back proves nothing.';
COMMENT ON COLUMN identifiers.last_used_at_ms IS 'When it last signed in.';
COMMENT ON COLUMN identifiers.hold_started_at_ms IS 'When it got the account back. Its sessions then change nothing for a while, a week unless the project says otherwise.';
COMMENT ON COLUMN identifiers.taken_back_at_ms IS 'When the company that controls the address took it back.';
COMMENT ON COLUMN identifiers.taken_back_by_tenant_id IS 'Which company did.';
COMMENT ON COLUMN identifiers.taken_back_reason IS 'Why: the member was removed, the address alone was taken, the company''s directory deleted the person, the company gave up the domain, or somebody the company now gives the address to proved it while its holder was from before.';
COMMENT ON COLUMN identifiers.findable IS 'A phone that colleagues who already have the number may find its owner by. The person sets it.';
COMMENT ON COLUMN identifiers.offered_by_tenant_id IS 'The company that offered it. The person takes it from their own space, or declines it.';
COMMENT ON COLUMN identifiers.offer_moves_place IS 'Taking it moves their place in that company to it.';
COMMENT ON COLUMN identifiers.suspended_at_ms IS 'When the directory switched it off.';
COMMENT ON COLUMN identifiers.value_key_version IS 'Which of the project''s digest keys made the digest in value or, for a provider''s or a company sign-in''s row, in address. 0: the row has no digest. A project has two live keys at most, the new one and the one before. Every lookup, and the check that nobody else holds an address, digests the typed address under both in one query, and a holder is written under a transaction lock on the older digest, so two people never hold one address under two keys. A row moves to the new key the next time its address is typed. The older key is retired the project''s digest_key_days after the new one came. A row still on it then is taken back as TakeBackAddress takes an address: a place that hangs on it is paused with address_taken_back, and its holder proves the address again to come back.';
CREATE UNIQUE INDEX identifiers_one_holder ON identifiers (project_id, kind, source, value) WHERE state <> 'taken_back';
CREATE UNIQUE INDEX identifiers_one_main ON identifiers (project_id, user_id) WHERE is_main;
CREATE INDEX identifiers_by_user ON identifiers (project_id, user_id);
CREATE INDEX identifiers_by_domain ON identifiers (project_id, domain, id) WHERE domain <> '';
CREATE INDEX identifiers_by_address ON identifiers (project_id, address) WHERE address <> '';
CREATE INDEX identifiers_taken_back ON identifiers (project_id, kind, source, value, taken_back_at_ms) WHERE state = 'taken_back';
ALTER TABLE identifiers ENABLE ROW LEVEL SECURITY;
ALTER TABLE identifiers FORCE ROW LEVEL SECURITY;
CREATE POLICY identifiers_project_isolation ON identifiers
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE proof_attempts (
  id                TEXT PRIMARY KEY,
  project_id        TEXT NOT NULL,
  use               TEXT NOT NULL CHECK (use IN ('sign_in', 'session', 'one_call')),
  way               TEXT NOT NULL CHECK (way IN ('email_code', 'phone_code', 'password', 'passkey', 'provider', 'company', 'authenticator', 'recovery_code', 'anonymous')),
  user_id           TEXT NOT NULL DEFAULT '',
  sid               TEXT NOT NULL DEFAULT '',
  tenant_id         TEXT NOT NULL DEFAULT '',
  kind              TEXT NOT NULL DEFAULT '' CHECK (kind IN ('', 'email', 'phone', 'username', 'provider', 'company')),
  value             TEXT NOT NULL DEFAULT '',
  source            TEXT NOT NULL DEFAULT '',
  after_attempt_id  TEXT NOT NULL DEFAULT '',
  secret_sha256     BYTEA,
  challenge         JSONB NOT NULL DEFAULT '{}',
  wrong_answers     INTEGER NOT NULL DEFAULT 0,
  two_steps         BOOLEAN NOT NULL DEFAULT false,
  created_at_ms     BIGINT NOT NULL,
  expires_at_ms     BIGINT NOT NULL,
  proved_at_ms      BIGINT NOT NULL DEFAULT 0,
  used_at_ms        BIGINT NOT NULL DEFAULT 0,
  language          TEXT NOT NULL DEFAULT '',
  code_step         BIGINT NOT NULL DEFAULT 0,
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE proof_attempts IS 'One proof somebody started. Deleted the project''s proof_kept_seconds after it ends, a day unless it says otherwise.';
COMMENT ON COLUMN proof_attempts.id IS 'The proof_id the app holds.';
COMMENT ON COLUMN proof_attempts.project_id IS 'The project.';
COMMENT ON COLUMN proof_attempts.use IS 'A sign-in, the session they have, or one call.';
COMMENT ON COLUMN proof_attempts.way IS 'How: a code, a passkey, a provider and so on. anonymous for the one an account without a name begins with.';
COMMENT ON COLUMN proof_attempts.user_id IS 'Whose account, once known.';
COMMENT ON COLUMN proof_attempts.sid IS 'The session it adds to, or the one a sign-in opened.';
COMMENT ON COLUMN proof_attempts.tenant_id IS 'The company the app said it is going to. The answer then carries that company''s token.';
COMMENT ON COLUMN proof_attempts.kind IS 'The kind of identifier being proved. Empty for a password, a passkey or a second step, which prove an account.';
COMMENT ON COLUMN proof_attempts.value IS 'The identifier being proved. Where the project keeps no work addresses and this is one, its keyed digest: the address itself goes to the mail that carries the code and is kept nowhere.';
COMMENT ON COLUMN proof_attempts.source IS 'Which provider or company connection.';
COMMENT ON COLUMN proof_attempts.after_attempt_id IS 'The first step this one follows.';
COMMENT ON COLUMN proof_attempts.secret_sha256 IS 'The digest of the code or link that was sent. Never the secret. A link finishes the proof only with the id the app holds, which no mail carries.';
COMMENT ON COLUMN proof_attempts.challenge IS 'What the answer must match: the passkey challenge, or the state and nonce of a redirect.';
COMMENT ON COLUMN proof_attempts.wrong_answers IS 'Too many end it.';
COMMENT ON COLUMN proof_attempts.two_steps IS 'This proof counts as two steps.';
COMMENT ON COLUMN proof_attempts.created_at_ms IS 'When it began.';
COMMENT ON COLUMN proof_attempts.expires_at_ms IS 'When it stops working.';
COMMENT ON COLUMN proof_attempts.proved_at_ms IS 'When the right answer came.';
COMMENT ON COLUMN proof_attempts.used_at_ms IS 'When a session or a call took it. It serves once. The same account asking again with it is answered as the first time.';
COMMENT ON COLUMN proof_attempts.language IS 'The language the asking app was in. It becomes the account''s only when the proof finishes: whoever merely types an address changes nobody''s language.';
COMMENT ON COLUMN proof_attempts.code_step IS 'For an authenticator code: the 30-second step the right answer was for. 0 for every other way. No second proof of the account finishes on the same step, so a code that somebody read off a screen works once.';
CREATE INDEX proof_attempts_old ON proof_attempts (project_id, expires_at_ms);
CREATE UNIQUE INDEX proof_attempts_code_step ON proof_attempts (project_id, user_id, code_step) WHERE code_step > 0;
CREATE INDEX proof_attempts_user ON proof_attempts (project_id, user_id, created_at_ms);
CREATE INDEX proof_attempts_name ON proof_attempts (project_id, kind, source, value, created_at_ms);
CREATE INDEX proof_attempts_secret ON proof_attempts (project_id, secret_sha256) WHERE secret_sha256 IS NOT NULL;
CREATE INDEX proof_attempts_after ON proof_attempts (project_id, after_attempt_id) WHERE after_attempt_id <> '';
ALTER TABLE proof_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE proof_attempts FORCE ROW LEVEL SECURITY;
CREATE POLICY proof_attempts_project_isolation ON proof_attempts
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE session_proofs (
  project_id     TEXT NOT NULL,
  sid            TEXT NOT NULL,
  attempt_id     TEXT NOT NULL,
  identifier_id  TEXT NOT NULL DEFAULT '',
  credential_id  TEXT NOT NULL DEFAULT '',
  way            TEXT NOT NULL CHECK (way IN ('email_code', 'phone_code', 'password', 'passkey', 'provider', 'company', 'authenticator', 'recovery_code', 'anonymous', 'earlier')),
  source         TEXT NOT NULL DEFAULT '',
  two_steps      BOOLEAN NOT NULL DEFAULT false,
  proved_at_ms   BIGINT NOT NULL,
  PRIMARY KEY (project_id, sid, attempt_id, identifier_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (project_id, sid) REFERENCES sessions (project_id, sid) ON DELETE CASCADE
);
COMMENT ON TABLE session_proofs IS 'What one session has proved. Every door is decided from these.';
COMMENT ON COLUMN session_proofs.project_id IS 'The project.';
COMMENT ON COLUMN session_proofs.sid IS 'The session. The row goes with the session.';
COMMENT ON COLUMN session_proofs.attempt_id IS 'The proof it came from. A sign-up writes one too, and scanning a code copies those of the phone. Where no proof stands behind it, the session''s own id. A session whose proofs were not kept has one row marked as an earlier way, as old as the session: it counts as one step, never as two and never as recent.';
COMMENT ON COLUMN session_proofs.identifier_id IS 'What it proved. Empty for a password or a passkey, which prove the account. A provider writes one for its own account, and one for the address it names only where that address is nobody''s, or its company takes that provider and the provider says the company runs the account.';
COMMENT ON COLUMN session_proofs.credential_id IS 'Which passkey it was, so the door can tell one that counts as a company''s. Empty for anything else.';
COMMENT ON COLUMN session_proofs.way IS 'How. anonymous: it began an account nobody has given a name to, which proves nobody to anyone. earlier: in some way that was not kept.';
COMMENT ON COLUMN session_proofs.source IS 'Which provider or company connection.';
COMMENT ON COLUMN session_proofs.two_steps IS 'It counts as two steps.';
COMMENT ON COLUMN session_proofs.proved_at_ms IS 'When. A rule may ask for a recent one.';
CREATE INDEX session_proofs_by_identifier ON session_proofs (project_id, identifier_id) WHERE identifier_id <> '';
CREATE INDEX session_proofs_by_credential ON session_proofs (project_id, credential_id) WHERE credential_id <> '';
ALTER TABLE session_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE session_proofs FORCE ROW LEVEL SECURITY;
CREATE POLICY session_proofs_project_isolation ON session_proofs
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE tenant_visits (
  project_id         TEXT NOT NULL,
  sid                TEXT NOT NULL,
  tenant_id          TEXT NOT NULL,
  membership_id      TEXT NOT NULL,
  entered_at_ms      BIGINT NOT NULL,
  last_used_at_ms    BIGINT NOT NULL,
  break_glass_at_ms  BIGINT NOT NULL DEFAULT 0,
  ended_at_ms        BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (project_id, sid, tenant_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE tenant_visits IS 'One session inside one company. It is what a company''s idle limit is measured from. An ended visit keeps its row, so the same proofs cannot open the company a second time.';
COMMENT ON COLUMN tenant_visits.project_id IS 'The project.';
COMMENT ON COLUMN tenant_visits.sid IS 'The session.';
COMMENT ON COLUMN tenant_visits.tenant_id IS 'The company.';
COMMENT ON COLUMN tenant_visits.membership_id IS 'The membership it entered by.';
COMMENT ON COLUMN tenant_visits.entered_at_ms IS 'When its rule last let the session in. 0: the visit was ended.';
COMMENT ON COLUMN tenant_visits.last_used_at_ms IS 'When it last took a token for this company. 0: never.';
COMMENT ON COLUMN tenant_visits.break_glass_at_ms IS 'When a named owner came in past the rule. Every owner and admin was told. 0: they came in by the rule, or the visit was ended.';
COMMENT ON COLUMN tenant_visits.ended_at_ms IS 'When the visit was ended: by an admin, by a changed rule, or because the place ended. What the session had proved by then does not open the company again. 0: never.';
CREATE INDEX tenant_visits_by_place ON tenant_visits (project_id, membership_id);
ALTER TABLE tenant_visits ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_visits FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_visits_project_isolation ON tenant_visits
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE tenant_rules (
  project_id                   TEXT NOT NULL,
  tenant_id                    TEXT NOT NULL,
  members                      JSONB NOT NULL,
  guests                       JSONB NOT NULL,
  guests_allowed               BOOLEAN NOT NULL DEFAULT true,
  guests_elsewhere             TEXT NOT NULL DEFAULT 'anywhere' CHECK (guests_elsewhere IN ('anywhere', 'named', 'nowhere')),
  guests_elsewhere_tenant_ids  TEXT[] NOT NULL DEFAULT '{}',
  guests_end_after_days        INTEGER NOT NULL DEFAULT 0,
  children                     JSONB,
  break_glass_user_ids         TEXT[] NOT NULL DEFAULT '{}',
  app_passwords_allowed        BOOLEAN NOT NULL DEFAULT false,
  password_min_length          INTEGER NOT NULL DEFAULT 0,
  ours                         JSONB,
  address_ways                 TEXT[] NOT NULL DEFAULT '{}' CHECK (address_ways <@ ARRAY['email_code', 'provider', 'company']),
  address_providers            TEXT[] NOT NULL DEFAULT '{}',
  non_human                    JSONB NOT NULL DEFAULT '{}',
  admins_may_change            TEXT[] NOT NULL DEFAULT '{}',
  attached_phones_allowed      BOOLEAN NOT NULL DEFAULT false,
  attached_addresses_allowed   BOOLEAN NOT NULL DEFAULT false,
  version                      BIGINT NOT NULL,
  updated_by                   TEXT NOT NULL,
  updated_at_ms                BIGINT NOT NULL,
  PRIMARY KEY (project_id, tenant_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
);
COMMENT ON TABLE tenant_rules IS 'How one company lets people in. No row: the project''s own ways.';
COMMENT ON COLUMN tenant_rules.project_id IS 'The project.';
COMMENT ON COLUMN tenant_rules.tenant_id IS 'The company. The row goes with the company.';
COMMENT ON COLUMN tenant_rules.members IS 'The DoorRule for members.';
COMMENT ON COLUMN tenant_rules.guests IS 'The DoorRule for guests.';
COMMENT ON COLUMN tenant_rules.guests_allowed IS 'Guests may be invited.';
COMMENT ON COLUMN tenant_rules.guests_elsewhere IS 'Whether addresses on its domains may be used to belong to other companies: anywhere, only in those it names, or nowhere.';
COMMENT ON COLUMN tenant_rules.guests_elsewhere_tenant_ids IS 'The companies it names. Empty unless guests_elsewhere is named.';
COMMENT ON COLUMN tenant_rules.guests_end_after_days IS 'A guest''s place ends this many days after it began or was renewed. 0: never.';
COMMENT ON COLUMN tenant_rules.children IS 'The DoorRule for a child a member manages, when it wants a different one for them.';
COMMENT ON COLUMN tenant_rules.break_glass_user_ids IS 'The owners who may come in past the rule when it cannot be met. Only owners change the list. Whoever stops being an active owner is taken off it in the same transaction, and where that would empty it, every active owner is put on it. A new company starts with its maker.';
COMMENT ON COLUMN tenant_rules.app_passwords_allowed IS 'Its addresses may have app passwords.';
COMMENT ON COLUMN tenant_rules.password_min_length IS 'It may only raise the project''s.';
COMMENT ON COLUMN tenant_rules.ours IS 'The DoorRule for anybody who belongs by one of the company''s own addresses, when it wants a different one for them.';
COMMENT ON COLUMN tenant_rules.address_ways IS 'How an address on the company''s domains is proved, here and in any other company: a code, a provider, its own sign-in. Never empty once set.';
COMMENT ON COLUMN tenant_rules.address_providers IS 'The providers it takes for its addresses. Empty unless address_ways has provider.';
COMMENT ON COLUMN tenant_rules.non_human IS 'The NonHumanRule: who may bring a non-human identity in, how old its key may be, from which networks.';
COMMENT ON COLUMN tenant_rules.admins_may_change IS 'The fields the company''s own admins may change. The project''s staff set the list. A field not named is fixed.';
COMMENT ON COLUMN tenant_rules.attached_phones_allowed IS 'The holder of an account the company made may attach a phone to it. Off until the company turns it on.';
COMMENT ON COLUMN tenant_rules.attached_addresses_allowed IS 'The same for an email address of their own.';
COMMENT ON COLUMN tenant_rules.version IS 'Rises with each save. A save names the version it changes, so two people cannot overwrite each other.';
COMMENT ON COLUMN tenant_rules.updated_by IS 'Who saved it. The audit log keeps every earlier one.';
COMMENT ON COLUMN tenant_rules.updated_at_ms IS 'When.';
ALTER TABLE tenant_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_rules_project_isolation ON tenant_rules
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE sign_in_connections (
  id                TEXT PRIMARY KEY,
  project_id        TEXT NOT NULL,
  tenant_id         TEXT NOT NULL,
  name              TEXT NOT NULL,
  protocol          TEXT NOT NULL CHECK (protocol IN ('oidc', 'saml')),
  settings          JSONB NOT NULL,
  secret_encrypted  BYTEA,
  state             TEXT NOT NULL CHECK (state IN ('draft', 'on', 'off')),
  makes_accounts    BOOLEAN NOT NULL DEFAULT false,
  domain_id         TEXT NOT NULL DEFAULT '',
  replaces_id       TEXT NOT NULL DEFAULT '',
  tried_at_ms       BIGINT NOT NULL DEFAULT 0,
  tried_by          TEXT NOT NULL DEFAULT '',
  trier_user_id     TEXT NOT NULL DEFAULT '',
  version           BIGINT NOT NULL,
  created_by        TEXT NOT NULL,
  created_at_ms     BIGINT NOT NULL,
  last_used_at_ms   BIGINT NOT NULL DEFAULT 0,
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
);
COMMENT ON TABLE sign_in_connections IS 'A company''s own identity provider, which its people sign in through.';
COMMENT ON COLUMN sign_in_connections.id IS 'The connection.';
COMMENT ON COLUMN sign_in_connections.project_id IS 'The project.';
COMMENT ON COLUMN sign_in_connections.tenant_id IS 'The company. What its provider says counts only on that company''s verified domains.';
COMMENT ON COLUMN sign_in_connections.name IS 'What the button says.';
COMMENT ON COLUMN sign_in_connections.protocol IS 'OpenID Connect or SAML.';
COMMENT ON COLUMN sign_in_connections.settings IS 'The issuer, the client id, the claim that carries the address and the claims that tie it to one organisation, or the provider''s SAML metadata.';
COMMENT ON COLUMN sign_in_connections.secret_encrypted IS 'The client secret, encrypted with the server''s key.';
COMMENT ON COLUMN sign_in_connections.state IS 'A draft signs nobody in. It is on once an owner, or the member an owner named, has tried it from their own session, and it named an address they hold on the domain it speaks for.';
COMMENT ON COLUMN sign_in_connections.makes_accounts IS 'Somebody with no account gets one, which is the company''s.';
COMMENT ON COLUMN sign_in_connections.domain_id IS 'The one domain of the company it speaks for, with its aliases. Empty: every domain no other connection names.';
COMMENT ON COLUMN sign_in_connections.replaces_id IS 'On a draft: the connection that is on, whose place it takes once tried. That one works as it did until then.';
COMMENT ON COLUMN sign_in_connections.tried_at_ms IS 'When it was last tried.';
COMMENT ON COLUMN sign_in_connections.tried_by IS 'By whom.';
COMMENT ON COLUMN sign_in_connections.trier_user_id IS 'A member an owner named to try it, where no owner has an address on its domain.';
COMMENT ON COLUMN sign_in_connections.version IS 'Rises with each save. A save names the version it changes.';
COMMENT ON COLUMN sign_in_connections.created_by IS 'Who connected it.';
COMMENT ON COLUMN sign_in_connections.created_at_ms IS 'When.';
COMMENT ON COLUMN sign_in_connections.last_used_at_ms IS 'When somebody last signed in through it.';
CREATE UNIQUE INDEX sign_in_connections_one_on ON sign_in_connections (project_id, tenant_id, domain_id) WHERE state = 'on';
CREATE UNIQUE INDEX sign_in_connections_one_draft ON sign_in_connections (project_id, tenant_id, domain_id) WHERE state = 'draft';
ALTER TABLE sign_in_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE sign_in_connections FORCE ROW LEVEL SECURITY;
CREATE POLICY sign_in_connections_project_isolation ON sign_in_connections
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE directory_tokens (
  project_id        TEXT NOT NULL,
  tenant_id         TEXT NOT NULL,
  token_sha256      BYTEA UNIQUE,
  before_sha256     BYTEA,
  before_until_ms   BIGINT NOT NULL DEFAULT 0,
  set_by            TEXT NOT NULL,
  set_at_ms         BIGINT NOT NULL,
  last_heard_at_ms  BIGINT NOT NULL DEFAULT 0,
  hold_above        INTEGER NOT NULL DEFAULT 0 CHECK (hold_above >= 0),
  PRIMARY KEY (project_id, tenant_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
);
COMMENT ON TABLE directory_tokens IS 'The token one company''s directory sends its joiners and leavers with. The row stays when the token is revoked, as hold_above is the company''s own.';
COMMENT ON COLUMN directory_tokens.project_id IS 'The project.';
COMMENT ON COLUMN directory_tokens.tenant_id IS 'The company. The token reaches only its own people, and the row goes with the company.';
COMMENT ON COLUMN directory_tokens.token_sha256 IS 'The token''s digest. The token itself is shown once. NULL: there is none, as it was revoked or none was made yet.';
COMMENT ON COLUMN directory_tokens.before_sha256 IS 'The digest of the token this one replaced, which is still taken for a while, so a directory can be given the new one without a gap. NULL: there is none.';
COMMENT ON COLUMN directory_tokens.before_until_ms IS 'Until when the one before is taken.';
COMMENT ON COLUMN directory_tokens.set_by IS 'Who made it. Before there is one: who set hold_above.';
COMMENT ON COLUMN directory_tokens.set_at_ms IS 'When.';
COMMENT ON COLUMN directory_tokens.last_heard_at_ms IS 'When the directory last called. Silence is shown to the admin.';
COMMENT ON COLUMN directory_tokens.hold_above IS 'How many people it may switch off, delete or move to another address within the project''s directory_hold_seconds. The rest wait for an owner or admin. 0: the project''s own number.';
CREATE UNIQUE INDEX directory_tokens_before ON directory_tokens (before_sha256) WHERE before_sha256 IS NOT NULL;
ALTER TABLE directory_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE directory_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY directory_tokens_project_isolation ON directory_tokens
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE directory_people (
  project_id     TEXT NOT NULL,
  id             TEXT NOT NULL,
  tenant_id      TEXT NOT NULL DEFAULT '',
  external_id    TEXT NOT NULL DEFAULT '',
  user_id        TEXT NOT NULL DEFAULT '',
  identifier_id  TEXT NOT NULL DEFAULT '',
  user_name      TEXT NOT NULL DEFAULT '',
  given_name     TEXT NOT NULL DEFAULT '',
  family_name    TEXT NOT NULL DEFAULT '',
  address        TEXT NOT NULL DEFAULT '' CHECK (address = lower(address) OR strpos(address, '@') = 0),
  domain         TEXT NOT NULL DEFAULT '' CHECK (domain = lower(domain)),
  asked_address  TEXT NOT NULL DEFAULT '' CHECK (asked_address = lower(asked_address) OR strpos(asked_address, '@') = 0),
  asked_domain   TEXT NOT NULL DEFAULT '' CHECK (asked_domain = lower(asked_domain)),
  active         BOOLEAN NOT NULL,
  waiting        TEXT NOT NULL DEFAULT '' CHECK (waiting IN ('', 'off', 'delete', 'address', 'holder')),
  asked_at_ms    BIGINT NOT NULL DEFAULT 0,
  updated_at_ms  BIGINT NOT NULL,
  removed_at_ms  BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (project_id, id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE directory_people IS 'One person as a company''s directory knows them. The directory changes their place in the company and their addresses on its domains, and nothing else of an account a person made.';
COMMENT ON COLUMN directory_people.project_id IS 'The project.';
COMMENT ON COLUMN directory_people.id IS 'The id the directory is answered with. It is this row''s own and no account''s id, which would tell the directory whose account it is.';
COMMENT ON COLUMN directory_people.tenant_id IS 'The company. Empty: the project''s own directory.';
COMMENT ON COLUMN directory_people.external_id IS 'The directory''s own id. It stays when their address changes. Empty where the directory sends none.';
COMMENT ON COLUMN directory_people.user_id IS 'The account. Empty while the joiner waits for the holder of their address.';
COMMENT ON COLUMN directory_people.identifier_id IS 'Their company address. Empty while they wait.';
COMMENT ON COLUMN directory_people.user_name IS 'The user name the directory sent, answered as it came.';
COMMENT ON COLUMN directory_people.given_name IS 'The first name the directory sent.';
COMMENT ON COLUMN directory_people.family_name IS 'The last name the directory sent.';
COMMENT ON COLUMN directory_people.address IS 'The address the directory named. Where the project keeps no work addresses, its keyed digest, as in identifiers.value.';
COMMENT ON COLUMN directory_people.domain IS 'The domain of that address. It is kept where the project keeps no work addresses, so the company on it is still known.';
COMMENT ON COLUMN directory_people.asked_address IS 'The address the directory asked to move them to, while that waits. Kept as address is.';
COMMENT ON COLUMN directory_people.asked_domain IS 'The domain of the asked address.';
COMMENT ON COLUMN directory_people.active IS 'What the directory last said. Saying it twice changes nothing. Keeping the people who waited sets it back to true, so the directory has to say so again.';
COMMENT ON COLUMN directory_people.waiting IS 'What waits: switching them off, deleting them or changing their address, asked with too many others at once, which an owner or admin lets through or drops. Or their place, which waits for the holder of the address from before to confirm it or for the address to be taken back.';
COMMENT ON COLUMN directory_people.asked_at_ms IS 'When the directory asked for what waits. The hold counts these.';
COMMENT ON COLUMN directory_people.updated_at_ms IS 'When the row last changed.';
COMMENT ON COLUMN directory_people.removed_at_ms IS 'When the directory deleted them. The row then says nothing of who they were, and stays while it counts for the hold. 0: they are there.';
CREATE UNIQUE INDEX directory_people_one_account ON directory_people (project_id, tenant_id, user_id) WHERE user_id <> '' AND removed_at_ms = 0;
CREATE INDEX directory_people_asked ON directory_people (project_id, tenant_id, asked_at_ms) WHERE asked_at_ms > 0;
CREATE UNIQUE INDEX directory_people_one_external_id ON directory_people (project_id, tenant_id, external_id) WHERE external_id <> '' AND removed_at_ms = 0;
CREATE UNIQUE INDEX directory_people_one_address ON directory_people (project_id, tenant_id, address) WHERE address <> '' AND removed_at_ms = 0;
CREATE INDEX directory_people_listed ON directory_people (project_id, tenant_id, id) WHERE removed_at_ms = 0;
CREATE INDEX directory_people_by_name ON directory_people (project_id, tenant_id, lower(user_name)) WHERE user_name <> '' AND removed_at_ms = 0;
CREATE INDEX directory_people_by_user ON directory_people (project_id, user_id) WHERE user_id <> '';
CREATE INDEX directory_people_wait_for_holder ON directory_people (project_id, address) WHERE waiting = 'holder';
CREATE INDEX directory_people_removed ON directory_people (project_id, removed_at_ms) WHERE removed_at_ms > 0;
ALTER TABLE directory_people ENABLE ROW LEVEL SECURITY;
ALTER TABLE directory_people FORCE ROW LEVEL SECURITY;
CREATE POLICY directory_people_project_isolation ON directory_people
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE credentials_under_tenant (
  project_id           TEXT NOT NULL,
  user_id              TEXT NOT NULL,
  kind                 TEXT NOT NULL CHECK (kind IN ('password', 'passkey', 'authenticator', 'recovery_codes', 'identifier')),
  credential_id        TEXT NOT NULL DEFAULT '',
  tenant_id            TEXT NOT NULL,
  added_at_ms          BIGINT NOT NULL,
  release_asked_at_ms  BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (project_id, user_id, kind, credential_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE
);
COMMENT ON TABLE credentials_under_tenant IS 'A password, passkey, authenticator, address or number that was added while only one company''s ways could open the account. It counts as that company''s way, not the person''s own, so such an account gains no way of its own by itself. No row: it is their own.';
COMMENT ON COLUMN credentials_under_tenant.project_id IS 'The project.';
COMMENT ON COLUMN credentials_under_tenant.user_id IS 'The account. The row goes with the account.';
COMMENT ON COLUMN credentials_under_tenant.kind IS 'What it is.';
COMMENT ON COLUMN credentials_under_tenant.credential_id IS 'Which passkey, or which identifier. Empty for the others, of which an account has one.';
COMMENT ON COLUMN credentials_under_tenant.tenant_id IS 'The company whose ways were the only ones then. The row goes when the person adds the credential again from a way of their own, or, for the one address they asked by, when that company lets the account go. When the company takes its addresses back, the credential or identifier itself is deleted with the row: it never becomes the person''s own by itself.';
COMMENT ON COLUMN credentials_under_tenant.added_at_ms IS 'When.';
COMMENT ON COLUMN credentials_under_tenant.release_asked_at_ms IS 'When its holder asked the company to let the account go by this address. 0: not asked. Set and cleared only by a session that proved this address a moment ago, so whoever opens the account by the company''s ways withdraws nobody else''s ask. Several rows of one account may ask, and an owner or admin names the one that is the person''s.';
CREATE INDEX credentials_under_tenant_by_tenant ON credentials_under_tenant (project_id, tenant_id);
ALTER TABLE credentials_under_tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE credentials_under_tenant FORCE ROW LEVEL SECURITY;
CREATE POLICY credentials_under_tenant_project_isolation ON credentials_under_tenant
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE app_passwords (
  id               TEXT PRIMARY KEY,
  project_id       TEXT NOT NULL,
  user_id          TEXT NOT NULL,
  identifier_id    TEXT NOT NULL DEFAULT '',
  name             TEXT NOT NULL,
  resource         TEXT NOT NULL,
  secret_sha256    BYTEA NOT NULL,
  created_at_ms    BIGINT NOT NULL,
  last_used_at_ms  BIGINT NOT NULL DEFAULT 0,
  ended_at_ms      BIGINT NOT NULL DEFAULT 0,
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE
);
COMMENT ON TABLE app_passwords IS 'A password for one app that knows only an address and a password.';
COMMENT ON COLUMN app_passwords.id IS 'The app password.';
COMMENT ON COLUMN app_passwords.project_id IS 'The project.';
COMMENT ON COLUMN app_passwords.user_id IS 'Whose. The row goes with the account.';
COMMENT ON COLUMN app_passwords.identifier_id IS 'The address it goes with. It ends when the address does. Empty: the address the project issued the account.';
COMMENT ON COLUMN app_passwords.name IS 'What they called it.';
COMMENT ON COLUMN app_passwords.resource IS 'The one service it works for.';
COMMENT ON COLUMN app_passwords.secret_sha256 IS 'Its digest. It is made here, long and random, so a fast digest is safe.';
COMMENT ON COLUMN app_passwords.created_at_ms IS 'When.';
COMMENT ON COLUMN app_passwords.last_used_at_ms IS 'When it last worked.';
COMMENT ON COLUMN app_passwords.ended_at_ms IS 'When it was revoked.';
CREATE INDEX app_passwords_live ON app_passwords (project_id, identifier_id) WHERE ended_at_ms = 0;
CREATE INDEX app_passwords_by_user ON app_passwords (project_id, user_id);
ALTER TABLE app_passwords ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_passwords FORCE ROW LEVEL SECURITY;
CREATE POLICY app_passwords_project_isolation ON app_passwords
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE event_deliveries (
  event_id         TEXT NOT NULL,
  subscription_id  TEXT NOT NULL,
  project_id       TEXT NOT NULL,
  payload          JSONB NOT NULL,
  created_at_ms    BIGINT NOT NULL,
  next_try_at_ms   BIGINT NOT NULL,
  tries            INTEGER NOT NULL DEFAULT 0,
  delivered_at_ms  BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (event_id, subscription_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE event_deliveries IS 'One event for one listener, written in the same transaction as the change it tells of.';
COMMENT ON COLUMN event_deliveries.event_id IS 'The event. A listener that sees it twice skips the second.';
COMMENT ON COLUMN event_deliveries.subscription_id IS 'The webhook it goes to.';
COMMENT ON COLUMN event_deliveries.project_id IS 'The project.';
COMMENT ON COLUMN event_deliveries.payload IS 'The Event, as sent. It carries no secret.';
COMMENT ON COLUMN event_deliveries.created_at_ms IS 'When it happened.';
COMMENT ON COLUMN event_deliveries.next_try_at_ms IS 'When to send it next. The wait doubles, to an hour at most.';
COMMENT ON COLUMN event_deliveries.tries IS 'How often it was sent.';
COMMENT ON COLUMN event_deliveries.delivered_at_ms IS 'When the listener took it. Kept the project''s events_kept_days after, 30 unless it says otherwise.';
CREATE INDEX event_deliveries_due ON event_deliveries (project_id, next_try_at_ms) WHERE delivered_at_ms = 0;
CREATE INDEX event_deliveries_taken ON event_deliveries (project_id, delivered_at_ms) WHERE delivered_at_ms > 0;
ALTER TABLE event_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE event_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY event_deliveries_project_isolation ON event_deliveries
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE client_requests (
  project_id         TEXT NOT NULL,
  user_id            TEXT NOT NULL,
  procedure          TEXT NOT NULL,
  client_request_id  TEXT NOT NULL,
  result_id          TEXT NOT NULL,
  result             JSONB NOT NULL DEFAULT '{}',
  request_digest     TEXT NOT NULL,
  created_at_ms      BIGINT NOT NULL,
  PRIMARY KEY (project_id, user_id, procedure, client_request_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE client_requests IS 'What a call did, by the id its caller gave, so the same call sent again does nothing twice. Written in the same transaction. Kept the project''s request_kept_seconds, a day unless it says otherwise.';
COMMENT ON COLUMN client_requests.project_id IS 'The project.';
COMMENT ON COLUMN client_requests.user_id IS 'The caller: an account, or the credential staff called with.';
COMMENT ON COLUMN client_requests.procedure IS 'The call, by its name, such as CreateTenant or TakeBackAddress.';
COMMENT ON COLUMN client_requests.client_request_id IS 'The id the caller made up for this one request.';
COMMENT ON COLUMN client_requests.result_id IS 'The company, the child, the invitation or the app it made. Empty for a call that makes nothing.';
COMMENT ON COLUMN client_requests.result IS 'The answer, where it is more than an id: what taking an address back counted. A repeat is answered from here and takes nothing more.';
COMMENT ON COLUMN client_requests.request_digest IS 'A digest of what the request asks to be made or done: its id, every step-up and every password or other secret are left out. So a repeat that carries a new step-up is the same request, and no digest of a password is kept. The same id with another request is refused, and answers nothing of the first.';
COMMENT ON COLUMN client_requests.created_at_ms IS 'When.';
CREATE INDEX client_requests_old ON client_requests (project_id, created_at_ms);
ALTER TABLE client_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY client_requests_project_isolation ON client_requests
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE tenant_looks (
  project_id     TEXT NOT NULL,
  tenant_id      TEXT NOT NULL,
  logo_url       TEXT NOT NULL DEFAULT '',
  help           TEXT NOT NULL DEFAULT '',
  language       TEXT NOT NULL DEFAULT '',
  version        BIGINT NOT NULL DEFAULT 1,
  updated_by     TEXT NOT NULL,
  updated_at_ms  BIGINT NOT NULL,
  PRIMARY KEY (project_id, tenant_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
);
COMMENT ON TABLE tenant_looks IS 'What a company adds to its product''s look: a mark, who to ask, and a language. Its name stays with the company, and it sets no sender and no words.';
COMMENT ON COLUMN tenant_looks.project_id IS 'The project.';
COMMENT ON COLUMN tenant_looks.tenant_id IS 'The company. The row goes with the company.';
COMMENT ON COLUMN tenant_looks.logo_url IS 'The https address of its mark, on a host the project names for marks: nobody''s own server learns who opens a page or a mail. Empty: its name alone.';
COMMENT ON COLUMN tenant_looks.help IS 'Who its people ask, in at most 200 characters. Shown as text, and holds no address of a page.';
COMMENT ON COLUMN tenant_looks.language IS 'The language its invitations go out in, where the invited person has none yet.';
COMMENT ON COLUMN tenant_looks.version IS 'Rises with each save. A save names the version it read, and is refused when somebody saved first.';
COMMENT ON COLUMN tenant_looks.updated_by IS 'Who saved it last.';
COMMENT ON COLUMN tenant_looks.updated_at_ms IS 'When.';
ALTER TABLE tenant_looks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_looks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_looks_project_isolation ON tenant_looks
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE message_words (
  project_id     TEXT NOT NULL,
  kind           TEXT NOT NULL,
  language       TEXT NOT NULL,
  subject        TEXT NOT NULL DEFAULT '',
  body           TEXT NOT NULL,
  button         TEXT NOT NULL DEFAULT '',
  version        BIGINT NOT NULL,
  updated_by     TEXT NOT NULL,
  updated_at_ms  BIGINT NOT NULL,
  PRIMARY KEY (project_id, kind, language),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE message_words IS 'A product''s own words for one kind of message in one language. Where there is no row, the built-in words serve.';
COMMENT ON COLUMN message_words.project_id IS 'The project.';
COMMENT ON COLUMN message_words.kind IS 'The kind of message, one of the fixed list.';
COMMENT ON COLUMN message_words.language IS 'A BCP 47 tag, such as en or pt-BR.';
COMMENT ON COLUMN message_words.subject IS 'One line, for mail. At most 120 characters.';
COMMENT ON COLUMN message_words.body IS 'Text with {name} where a value goes. No address of a page, and every required value of its kind. At most 2000 characters, 300 for a text.';
COMMENT ON COLUMN message_words.button IS 'What the one button says, for a kind that has a link.';
COMMENT ON COLUMN message_words.version IS 'Rises with each save, and is never the one of an earlier row of the same words: it is the time of the save, or one more than the last. A save names the version it read.';
COMMENT ON COLUMN message_words.updated_by IS 'Who saved it last.';
COMMENT ON COLUMN message_words.updated_at_ms IS 'When.';
ALTER TABLE message_words ENABLE ROW LEVEL SECURITY;
ALTER TABLE message_words FORCE ROW LEVEL SECURITY;
CREATE POLICY message_words_project_isolation ON message_words
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE outgoing_messages (
  id              TEXT PRIMARY KEY,
  project_id      TEXT NOT NULL,
  kind            TEXT NOT NULL,
  channel         TEXT NOT NULL CHECK (channel IN ('mail', 'text')),
  event_id        TEXT NOT NULL DEFAULT '',
  user_id         TEXT NOT NULL DEFAULT '',
  tenant_id       TEXT NOT NULL DEFAULT '',
  to_address      TEXT NOT NULL DEFAULT '',
  to_digest       BYTEA NOT NULL,
  to_domain       TEXT NOT NULL DEFAULT '',
  language        TEXT NOT NULL,
  fields          JSONB NOT NULL DEFAULT '{}',
  sent_from       TEXT NOT NULL DEFAULT '',
  created_at_ms   BIGINT NOT NULL,
  next_try_at_ms  BIGINT NOT NULL DEFAULT 0,
  tries           INTEGER NOT NULL DEFAULT 0,
  sent_at_ms      BIGINT NOT NULL DEFAULT 0,
  outcome         TEXT NOT NULL DEFAULT '' CHECK (outcome IN ('', 'bounced', 'complained')),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE outgoing_messages IS 'Every message to a person. News is written here in the transaction of the change it tells of, and sent until the relay takes it. A crash between the relay taking one and this row saying so sends it again, under the same id. A code or a link is sent at once, and its row holds neither. Kept 30 days after it was sent.';
COMMENT ON COLUMN outgoing_messages.id IS 'The id put on the message, by which a bounce finds this row.';
COMMENT ON COLUMN outgoing_messages.project_id IS 'The project whose name it goes out under.';
COMMENT ON COLUMN outgoing_messages.kind IS 'The kind of message, one of the fixed list.';
COMMENT ON COLUMN outgoing_messages.channel IS 'mail or text.';
COMMENT ON COLUMN outgoing_messages.event_id IS 'The event it tells of. Empty for a code or a link.';
COMMENT ON COLUMN outgoing_messages.user_id IS 'Whose message it is, where an account is known.';
COMMENT ON COLUMN outgoing_messages.tenant_id IS 'The company it is about, where it is about one.';
COMMENT ON COLUMN outgoing_messages.to_address IS 'Where it goes, while it waits. Emptied when it is sent. Never written for an address the project keeps only a digest of.';
COMMENT ON COLUMN outgoing_messages.to_digest IS 'A keyed digest of that address: under the key the project''s identifiers use where it keeps digests, and under the server''s own otherwise.';
COMMENT ON COLUMN outgoing_messages.to_domain IS 'The domain of that address, so a mailbox that refuses is counted under it after the address is gone. Empty for a text.';
COMMENT ON COLUMN outgoing_messages.language IS 'The language it goes out in.';
COMMENT ON COLUMN outgoing_messages.fields IS 'The values its words use. No code, no link and no secret: those are sent at once and never written.';
COMMENT ON COLUMN outgoing_messages.sent_from IS 'The From line it left under.';
COMMENT ON COLUMN outgoing_messages.created_at_ms IS 'When it was written.';
COMMENT ON COLUMN outgoing_messages.next_try_at_ms IS 'When to send it next. The wait doubles, to an hour at most.';
COMMENT ON COLUMN outgoing_messages.tries IS 'How often it was tried.';
COMMENT ON COLUMN outgoing_messages.sent_at_ms IS 'When the relay took it. 0 while it waits.';
COMMENT ON COLUMN outgoing_messages.outcome IS 'Empty, bounced or complained, as the relay reported.';
CREATE UNIQUE INDEX outgoing_messages_once ON outgoing_messages (project_id, event_id, kind, to_digest) WHERE event_id <> '';
CREATE INDEX outgoing_messages_due ON outgoing_messages (project_id, next_try_at_ms) WHERE sent_at_ms = 0;
CREATE INDEX outgoing_messages_tenant ON outgoing_messages (project_id, tenant_id, kind, sent_at_ms) WHERE tenant_id <> '';
CREATE INDEX outgoing_messages_sent ON outgoing_messages (project_id, sent_at_ms) WHERE sent_at_ms > 0;
ALTER TABLE outgoing_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE outgoing_messages FORCE ROW LEVEL SECURITY;
CREATE POLICY outgoing_messages_project_isolation ON outgoing_messages
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE undeliverable_addresses (
  project_id     TEXT NOT NULL,
  to_digest      BYTEA NOT NULL,
  domain         TEXT NOT NULL,
  reason         TEXT NOT NULL CHECK (reason IN ('bounced', 'complained')),
  times          INTEGER NOT NULL DEFAULT 1,
  until_ms       BIGINT NOT NULL,
  detail         TEXT NOT NULL DEFAULT '',
  updated_at_ms  BIGINT NOT NULL,
  PRIMARY KEY (project_id, to_digest),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE undeliverable_addresses IS 'An address whose mailbox refused a message, or whose reader marked one as unwanted. No address is kept: only its digest and its domain.';
COMMENT ON COLUMN undeliverable_addresses.project_id IS 'The project.';
COMMENT ON COLUMN undeliverable_addresses.to_digest IS 'The digest of the address, as outgoing_messages keeps it.';
COMMENT ON COLUMN undeliverable_addresses.domain IS 'Its domain, so a product''s owner sees where mail fails.';
COMMENT ON COLUMN undeliverable_addresses.reason IS 'bounced or complained.';
COMMENT ON COLUMN undeliverable_addresses.times IS 'How often in the last 30 days.';
COMMENT ON COLUMN undeliverable_addresses.until_ms IS 'Until when. bounced: no code goes there, a day at first and 30 days from the third. complained: 0, as no kind a project may stop goes there until the person signs in again.';
COMMENT ON COLUMN undeliverable_addresses.detail IS 'What the mail server said, at most 500 characters.';
COMMENT ON COLUMN undeliverable_addresses.updated_at_ms IS 'When it was last reported.';
ALTER TABLE undeliverable_addresses ENABLE ROW LEVEL SECURITY;
ALTER TABLE undeliverable_addresses FORCE ROW LEVEL SECURITY;
CREATE POLICY undeliverable_addresses_project_isolation ON undeliverable_addresses
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE sender_domains (
  project_id      TEXT NOT NULL,
  domain          TEXT NOT NULL,
  state           TEXT NOT NULL CHECK (state IN ('ready', 'not_ready')),
  findings        JSONB NOT NULL DEFAULT '[]',
  checked_at_ms   BIGINT NOT NULL,
  ready_since_ms  BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (project_id, domain),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE sender_domains IS 'Whether mailboxes will take mail from a product''s own address. The address is used only while its domain is ready here. What passes is what the relay in use signs with: the server''s settings name its SPF and DKIM records. For a product''s own mail server only ownership and DMARC are looked up.';
COMMENT ON COLUMN sender_domains.project_id IS 'The project.';
COMMENT ON COLUMN sender_domains.domain IS 'The domain its sender address is on. One the project has verified.';
COMMENT ON COLUMN sender_domains.state IS 'ready or not_ready.';
COMMENT ON COLUMN sender_domains.findings IS 'What was looked up for each record, and what would pass.';
COMMENT ON COLUMN sender_domains.checked_at_ms IS 'When it was last looked up. Again each day, and when a product''s owner asks.';
COMMENT ON COLUMN sender_domains.ready_since_ms IS 'Since when it has been ready without a break. 0 while it is not.';
ALTER TABLE sender_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE sender_domains FORCE ROW LEVEL SECURITY;
CREATE POLICY sender_domains_project_isolation ON sender_domains
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE invitation_reports (
  project_id      TEXT NOT NULL,
  tenant_id       TEXT NOT NULL,
  invitation_id   TEXT NOT NULL,
  to_digest       BYTEA NOT NULL,
  reported_at_ms  BIGINT NOT NULL,
  PRIMARY KEY (project_id, invitation_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
);
COMMENT ON TABLE invitation_reports IS 'An invitation somebody did not expect. It ends the invitation, stops that company inviting that address for 30 days, and is counted against the company.';
COMMENT ON COLUMN invitation_reports.project_id IS 'The project.';
COMMENT ON COLUMN invitation_reports.tenant_id IS 'The company that invited. The row goes with the company.';
COMMENT ON COLUMN invitation_reports.invitation_id IS 'The invitation. Reported twice, it is one row.';
COMMENT ON COLUMN invitation_reports.to_digest IS 'The digest of the invited address, as outgoing_messages keeps it.';
COMMENT ON COLUMN invitation_reports.reported_at_ms IS 'When. A company sends no invitation while the reports of the project''s report_days are at least its reports_before_hold, and more than its reports_per_hundred of what the company sent in those days. Nobody has to lift it: it ends as the reports grow old.';
CREATE INDEX invitation_reports_tenant ON invitation_reports (project_id, tenant_id, reported_at_ms);
ALTER TABLE invitation_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitation_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY invitation_reports_project_isolation ON invitation_reports
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE account_languages (
  project_id     TEXT NOT NULL,
  user_id        TEXT NOT NULL,
  language       TEXT NOT NULL,
  chosen         BOOLEAN NOT NULL DEFAULT false,
  updated_at_ms  BIGINT NOT NULL,
  PRIMARY KEY (project_id, user_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE
);
COMMENT ON TABLE account_languages IS 'The language an account''s messages go out in.';
COMMENT ON COLUMN account_languages.project_id IS 'The project.';
COMMENT ON COLUMN account_languages.user_id IS 'The account. The row goes with the account.';
COMMENT ON COLUMN account_languages.language IS 'A BCP 47 tag.';
COMMENT ON COLUMN account_languages.chosen IS 'True when the person chose it. Then no app''s language replaces it.';
COMMENT ON COLUMN account_languages.updated_at_ms IS 'When it was last set.';
ALTER TABLE account_languages ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_languages FORCE ROW LEVEL SECURITY;
CREATE POLICY account_languages_project_isolation ON account_languages
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE apps (
  project_id              TEXT NOT NULL,
  client_id               TEXT COLLATE "C" NOT NULL,
  tenant_id               TEXT NOT NULL DEFAULT '',
  kind                    TEXT NOT NULL DEFAULT 'oidc' CHECK (kind IN ('oidc', 'saml', 'gate')),
  launch_url              TEXT NOT NULL DEFAULT '',
  logo_url                TEXT NOT NULL DEFAULT '',
  sign_out_url            TEXT NOT NULL DEFAULT '',
  two_steps               BOOLEAN NOT NULL DEFAULT false,
  fresh_seconds           INTEGER NOT NULL DEFAULT 0 CHECK (fresh_seconds >= 0),
  session_seconds         INTEGER NOT NULL DEFAULT 3600 CHECK (session_seconds BETWEEN 300 AND 43200),
  saml                    JSONB NOT NULL DEFAULT '{}',
  last_asked_at_ms        BIGINT NOT NULL DEFAULT 0,
  last_renewed_at_ms      BIGINT NOT NULL DEFAULT 0,
  last_told_at_ms         BIGINT NOT NULL DEFAULT 0,
  telling_fails_since_ms  BIGINT NOT NULL DEFAULT 0,
  updated_by              TEXT NOT NULL,
  updated_at_ms           BIGINT NOT NULL,
  PRIMARY KEY (project_id, client_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (project_id, client_id) REFERENCES oidc_clients (project_id, id) ON DELETE CASCADE
);
COMMENT ON TABLE apps IS 'What is kept of another app that people open with their login, beside its registration as a client. The registration keeps its name, where answers may go and the digest of its secret. A registration with no row here opens for nobody.';
COMMENT ON COLUMN apps.project_id IS 'The project.';
COMMENT ON COLUMN apps.client_id IS 'The registration it goes with. The row goes with the registration.';
COMMENT ON COLUMN apps.tenant_id IS 'The company whose app it is: only that company''s door opens it, and only its admins change it. Empty: the product''s, opened by a person''s own space. Never changed once written.';
COMMENT ON COLUMN apps.kind IS 'How the app is told who somebody is: oidc, saml, or gate for a tool with no sign-in that stands behind a gate.';
COMMENT ON COLUMN apps.launch_url IS 'Where the app starts, for the list of what a login opens. Empty: not listed.';
COMMENT ON COLUMN apps.logo_url IS 'Its mark, on a host the project names for marks.';
COMMENT ON COLUMN apps.sign_out_url IS 'Where the app is told that a session ended. On a host the registration already names. Empty: it is not told, and renews or asks.';
COMMENT ON COLUMN apps.two_steps IS 'The app asks for a passkey or two steps, on top of what its owner''s door asks.';
COMMENT ON COLUMN apps.fresh_seconds IS 'How new the proof that opened the door must be when the app opens. 0: whatever the door takes.';
COMMENT ON COLUMN apps.session_seconds IS 'How long one opening lasts before the app must come back. 3600 unless its owner says otherwise.';
COMMENT ON COLUMN apps.saml IS 'For a saml app: its entity id, where answers may go, what it knows a person by, and its certificate. Empty for the others.';
COMMENT ON COLUMN apps.last_asked_at_ms IS 'When the app, or its gate, last asked whether a session is open.';
COMMENT ON COLUMN apps.last_renewed_at_ms IS 'When it last renewed a session.';
COMMENT ON COLUMN apps.last_told_at_ms IS 'When it last took word of an ended session.';
COMMENT ON COLUMN apps.telling_fails_since_ms IS 'Since when it has taken no word though sent one. 0: it takes them, or was sent none.';
COMMENT ON COLUMN apps.updated_by IS 'Who saved it last.';
COMMENT ON COLUMN apps.updated_at_ms IS 'When.';
CREATE INDEX apps_by_tenant ON apps (project_id, tenant_id) WHERE tenant_id <> '';
-- A SAML app's entity id is one among its owner's apps. Two companies may use one product that calls itself the same
-- at both: each app answers under an issuer of its own.
CREATE UNIQUE INDEX apps_saml_entity ON apps (project_id, (saml ->> 'entity_id')) WHERE kind = 'saml' AND tenant_id = '';
CREATE UNIQUE INDEX apps_saml_tenant_entity ON apps (project_id, tenant_id, (saml ->> 'entity_id'))
  WHERE kind = 'saml' AND tenant_id <> '';
ALTER TABLE apps ENABLE ROW LEVEL SECURITY;
ALTER TABLE apps FORCE ROW LEVEL SECURITY;
CREATE POLICY apps_project_isolation ON apps
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE tenant_saml_keys (
  project_id           TEXT   NOT NULL,
  tenant_id            TEXT   NOT NULL,
  sealed_key           TEXT   NOT NULL,
  certificate          BYTEA  NOT NULL,
  retiring_certificate BYTEA  NULL,
  retiring_until_ms    BIGINT NOT NULL DEFAULT 0,
  made_at_ms           BIGINT NOT NULL,
  made_by              TEXT   NOT NULL,
  PRIMARY KEY (project_id, tenant_id),
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);
COMMENT ON TABLE tenant_saml_keys IS 'The key that answers to a company''s SAML apps are signed with. No two companies share one, so an app that checks the certificate alone takes no answer of another company''s. The apps of the project itself are signed with the project''s key, which is not here.';
COMMENT ON COLUMN tenant_saml_keys.project_id IS 'The project.';
COMMENT ON COLUMN tenant_saml_keys.tenant_id IS 'The company. The row goes with the company.';
COMMENT ON COLUMN tenant_saml_keys.sealed_key IS 'The private key in PKCS #8, sealed by the host''s secret for this project and company.';
COMMENT ON COLUMN tenant_saml_keys.certificate IS 'Its certificate in DER, which the company''s apps are shown.';
COMMENT ON COLUMN tenant_saml_keys.retiring_certificate IS 'The certificate of the key before, in DER, or NULL where there is none. It signs nothing.';
COMMENT ON COLUMN tenant_saml_keys.retiring_until_ms IS 'Until when the certificate before is published; 0 where there is none.';
COMMENT ON COLUMN tenant_saml_keys.made_at_ms IS 'When the key that signs now was made.';
COMMENT ON COLUMN tenant_saml_keys.made_by IS 'Who made it: whoever added the first SAML app, or renewed the key.';
ALTER TABLE tenant_saml_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_saml_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_saml_keys_project_isolation ON tenant_saml_keys
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE app_access (
  project_id  TEXT NOT NULL,
  client_id   TEXT COLLATE "C" NOT NULL,
  position    INTEGER NOT NULL,
  who_kind    TEXT NOT NULL CHECK (who_kind IN ('everyone', 'group', 'role', 'person')),
  who         TEXT NOT NULL DEFAULT '',
  app_role    TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (project_id, client_id, position),
  CHECK ((who_kind = 'everyone') = (who = '')),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (project_id, client_id) REFERENCES apps (project_id, client_id) ON DELETE CASCADE
);
COMMENT ON TABLE app_access IS 'One line of who may open an app, and as what. The first line that fits a person decides. An app with no line opens for nobody. Replaced as a whole, in the transaction that saves the app.';
COMMENT ON COLUMN app_access.project_id IS 'The project.';
COMMENT ON COLUMN app_access.client_id IS 'The app. The row goes with the app.';
COMMENT ON COLUMN app_access.position IS 'Its place in the list, from 0. A lower one is tried first.';
COMMENT ON COLUMN app_access.who_kind IS 'everyone: every account of the product, or for a company''s app everybody with a place there. group: the members of a group. role: whoever holds that role or a higher one in the app''s owner. person: one account.';
COMMENT ON COLUMN app_access.who IS 'The group, the role or the account. A company''s app names only that company''s groups and people, and a line that names a person is deleted when their place there is removed.';
COMMENT ON COLUMN app_access.app_role IS 'The app''s own word for what such a person is there, sent as it is. Empty: the app is told no role.';
CREATE INDEX app_access_by_who ON app_access (project_id, who_kind, who);
ALTER TABLE app_access ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_access FORCE ROW LEVEL SECURITY;
CREATE POLICY app_access_project_isolation ON app_access
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE app_sessions (
  id                 TEXT PRIMARY KEY,
  project_id         TEXT NOT NULL,
  client_id          TEXT COLLATE "C" NOT NULL,
  user_id            TEXT NOT NULL,
  sid                TEXT NOT NULL,
  tenant_id          TEXT NOT NULL DEFAULT '',
  app_role           TEXT NOT NULL DEFAULT '',
  began_at_ms        BIGINT NOT NULL,
  expires_at_ms      BIGINT NOT NULL,
  renewed_at_ms      BIGINT NOT NULL DEFAULT 0,
  ended_at_ms        BIGINT NOT NULL DEFAULT 0,
  ended_why          TEXT NOT NULL DEFAULT '',
  tell               JSONB,
  next_tell_at_ms    BIGINT NOT NULL DEFAULT 0,
  tell_tries         INTEGER NOT NULL DEFAULT 0,
  told_at_ms         BIGINT NOT NULL DEFAULT 0,
  CHECK (ended_why IN ('', 'signed_out', 'signed_out_elsewhere', 'signed_out_everywhere', 'expired', 'idle', 'renewal_reused', 'password_changed', 'ways_changed', 'account_recovered', 'account_reset', 'account_released', 'account_merged', 'account_closed', 'account_suspended', 'way_taken_back', 'attached_removed', 'by_staff', 'rule_changed', 'tenant_suspended', 'access_changed', 'key_stopped', 'way_unknown', 'session_ended', 'left', 'paused', 'suspended', 'visits_ended', 'app_changed', 'app_removed', 'replaced')),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE app_sessions IS 'One person inside one app, from one session of theirs. It is marked ended in the transaction of whatever ends it, and the app is then told until it takes the word. Nothing an ended one carries is answered: no renewal, no ask, no profile.';
COMMENT ON COLUMN app_sessions.id IS 'The app session. The app is given it as sid, or as the SessionIndex of a SAML answer.';
COMMENT ON COLUMN app_sessions.project_id IS 'The project.';
COMMENT ON COLUMN app_sessions.client_id IS 'The app.';
COMMENT ON COLUMN app_sessions.user_id IS 'Who.';
COMMENT ON COLUMN app_sessions.sid IS 'The session of theirs that opened it. It ends when that session does.';
COMMENT ON COLUMN app_sessions.tenant_id IS 'The company whose app it is, copied from the app, so that leaving a company finds every app session it opened. Empty for a product''s app.';
COMMENT ON COLUMN app_sessions.app_role IS 'The role the app was told. A change of role ends the session, and the next opening carries the new one.';
COMMENT ON COLUMN app_sessions.began_at_ms IS 'When it was opened, or last opened again from the same session.';
COMMENT ON COLUMN app_sessions.expires_at_ms IS 'When it ends by itself: the app''s session_seconds after it began, and no later than the person''s place in the company ends or the company''s rule lets a visit last. One that ran out is marked ended, and its app is told as for any other.';
COMMENT ON COLUMN app_sessions.renewed_at_ms IS 'When it was last renewed.';
COMMENT ON COLUMN app_sessions.ended_at_ms IS 'When it was ended. 0: live.';
COMMENT ON COLUMN app_sessions.ended_why IS 'Why it ended. Of the app: signed_out, session_ended, left, paused, suspended, visits_ended, rule_changed, access_changed, app_changed, app_removed, tenant_suspended, account_closed, renewal_reused, expired, or replaced by a newer one of the same session. Of the session: the word in sessions.ended_why. Empty while it is live.';
COMMENT ON COLUMN app_sessions.tell IS 'How its app is told that it ended, copied when it began, so an app that was changed or removed since is still told. NULL for an app that is told nothing, and once it took the word or a day has passed.';
COMMENT ON COLUMN app_sessions.next_tell_at_ms IS 'When to tell the app next. 0: nothing to tell, as the app names no place to be told at, or took the word, or a day has passed. The wait doubles from 5 seconds to 10 minutes.';
COMMENT ON COLUMN app_sessions.tell_tries IS 'How often it was told.';
COMMENT ON COLUMN app_sessions.told_at_ms IS 'When the app took the word.';
CREATE UNIQUE INDEX app_sessions_live ON app_sessions (project_id, client_id, sid) WHERE ended_at_ms = 0;
CREATE INDEX app_sessions_by_user ON app_sessions (project_id, user_id, tenant_id) WHERE ended_at_ms = 0;
CREATE INDEX app_sessions_by_tenant ON app_sessions (project_id, tenant_id) WHERE ended_at_ms = 0 AND tenant_id <> '';
CREATE INDEX app_sessions_to_tell ON app_sessions (project_id, next_tell_at_ms) WHERE next_tell_at_ms > 0;
CREATE INDEX app_sessions_by_session ON app_sessions (project_id, sid) WHERE ended_at_ms = 0;
CREATE INDEX app_sessions_running_out ON app_sessions (project_id, expires_at_ms) WHERE ended_at_ms = 0;
CREATE INDEX app_sessions_ended ON app_sessions (project_id, ended_at_ms) WHERE ended_at_ms > 0;
ALTER TABLE app_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY app_sessions_project_isolation ON app_sessions
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE app_renewals (
  sha256                BYTEA PRIMARY KEY CHECK (octet_length(sha256) = 32),
  project_id            TEXT NOT NULL,
  app_session_id        TEXT NOT NULL REFERENCES app_sessions (id) ON DELETE CASCADE,
  made_at_ms            BIGINT NOT NULL,
  used_at_ms            BIGINT NOT NULL DEFAULT 0,
  access_sha256         BYTEA CHECK (octet_length(access_sha256) = 32),
  access_expires_at_ms  BIGINT NOT NULL DEFAULT 0,
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE app_renewals IS 'The digest of a token that an app renews an app session with. Two tabs that renew at the same moment each go on with a token of their own, so a session may have more than one. They go when the session ends.';
COMMENT ON COLUMN app_renewals.sha256 IS 'The digest of the token. The token itself is kept nowhere.';
COMMENT ON COLUMN app_renewals.project_id IS 'The project.';
COMMENT ON COLUMN app_renewals.app_session_id IS 'The app session it renews.';
COMMENT ON COLUMN app_renewals.made_at_ms IS 'When it was given out.';
COMMENT ON COLUMN app_renewals.used_at_ms IS 'When it was first traded. The same one again within the project''s replay_seconds is answered with a token of its own, and later it is a copy and ends the app session. 0: not yet.';
COMMENT ON COLUMN app_renewals.access_sha256 IS 'The digest of the access token given out with it. NULL once this one was traded, as that access token stops then.';
COMMENT ON COLUMN app_renewals.access_expires_at_ms IS 'When that access token runs out. 0: there is none.';
CREATE INDEX app_renewals_by_session ON app_renewals (app_session_id);
CREATE UNIQUE INDEX app_renewals_access ON app_renewals (project_id, access_sha256) WHERE access_sha256 IS NOT NULL;
ALTER TABLE app_renewals ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_renewals FORCE ROW LEVEL SECURITY;
CREATE POLICY app_renewals_project_isolation ON app_renewals
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE attached_logins (
  id               TEXT PRIMARY KEY,
  project_id       TEXT NOT NULL,
  tenant_id        TEXT NOT NULL,
  user_id          TEXT NOT NULL,
  kind             TEXT NOT NULL CHECK (kind IN ('phone', 'email')),
  value            TEXT NOT NULL,
  added_at_ms      BIGINT NOT NULL,
  last_used_at_ms  BIGINT NOT NULL,
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (project_id, user_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
);
COMMENT ON TABLE attached_logins IS 'A phone or an address of a person''s own that signs in to an account a company made, because that company''s rule allows it. It opens that account and nothing else, and is never the person''s own way. It is apart from identifiers, so the same phone can also be theirs on their own account.';
COMMENT ON COLUMN attached_logins.id IS 'The attached login. A session proof made with it carries this as its identifier.';
COMMENT ON COLUMN attached_logins.project_id IS 'The project.';
COMMENT ON COLUMN attached_logins.tenant_id IS 'The company that made the account. Its rule is read each time one is used.';
COMMENT ON COLUMN attached_logins.user_id IS 'The account it signs in to. The row goes with the account.';
COMMENT ON COLUMN attached_logins.kind IS 'A phone or an address.';
COMMENT ON COLUMN attached_logins.value IS 'The number, or the address in the form sign-in compares. Never on a domain a company verified: verifying one deletes the rows on it.';
COMMENT ON COLUMN attached_logins.added_at_ms IS 'When it was proved and attached.';
COMMENT ON COLUMN attached_logins.last_used_at_ms IS 'When it last signed in, or was attached. Unused for longer than the project says, it signs nothing in and is deleted: the number may be somebody else''s by then.';
CREATE UNIQUE INDEX attached_logins_one_account ON attached_logins (project_id, tenant_id, kind, value);
CREATE INDEX attached_logins_by_value ON attached_logins (project_id, kind, value);
CREATE INDEX attached_logins_by_user ON attached_logins (project_id, user_id);
ALTER TABLE attached_logins ENABLE ROW LEVEL SECURITY;
ALTER TABLE attached_logins FORCE ROW LEVEL SECURITY;
CREATE POLICY attached_logins_project_isolation ON attached_logins
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE older_proofs (
  project_id     TEXT NOT NULL,
  attempt_id     TEXT NOT NULL,
  call           TEXT NOT NULL,
  created_at_ms  BIGINT NOT NULL,
  PRIMARY KEY (project_id, attempt_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (attempt_id) REFERENCES proof_attempts (id) ON DELETE CASCADE
);
COMMENT ON TABLE older_proofs IS 'Which of the calls that are kept for older apps began a proof, so that the answer comes back in that call''s own form. The table goes when those calls do.';
COMMENT ON COLUMN older_proofs.project_id IS 'The project.';
COMMENT ON COLUMN older_proofs.attempt_id IS 'The proof. The row goes with it.';
COMMENT ON COLUMN older_proofs.call IS 'The call, by its name.';
COMMENT ON COLUMN older_proofs.created_at_ms IS 'When the proof began.';
ALTER TABLE older_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE older_proofs FORCE ROW LEVEL SECURITY;
CREATE POLICY older_proofs_project_isolation ON older_proofs
    USING (project_id = current_setting('app.current_project_id', true));

-- The small tables that are there today.

-- domains: one that waits for the project's staff, one the staff verified,
-- and one that is another name for a main one. It is kept in lower case.
UPDATE domains SET domain = lower(domain) WHERE domain <> lower(domain);
ALTER TABLE domains ADD COLUMN alias_of_domain_id TEXT NOT NULL DEFAULT '';
ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_status_check;
ALTER TABLE domains DROP CONSTRAINT IF EXISTS domains_verification_method_check;
ALTER TABLE domains
    ADD CONSTRAINT domains_status_check
    CHECK (status IN ('pending', 'verified', 'failed', 'waiting')),
    ADD CONSTRAINT domains_verification_method_check
    CHECK (verification_method IN ('dns_txt', 'email', 'staff'));
ALTER INDEX domains_project_tenant_domain_uidx RENAME TO domains_one_per_company;
ALTER INDEX domains_project_verified_domain_uidx RENAME TO domains_one_verified;
CREATE INDEX domains_aliases ON domains (project_id, alias_of_domain_id) WHERE alias_of_domain_id <> '';
COMMENT ON TABLE domains IS 'A domain a company says is its own. A company may have none.';
COMMENT ON COLUMN domains.id IS 'The domain''s row.';
COMMENT ON COLUMN domains.project_id IS 'The project.';
COMMENT ON COLUMN domains.tenant_id IS 'The company.';
COMMENT ON COLUMN domains.domain IS 'The name, such as example.com, in lower case and as punycode. A subdomain is a domain of its own. A public mail domain is refused.';
COMMENT ON COLUMN domains.verification_method IS 'How it is checked: dns_txt, a DNS record; staff, the project''s own staff saying so; or email, for a company that was made of the people who signed up with its addresses.';
COMMENT ON COLUMN domains.status IS 'Only a verified one makes its addresses the company''s. Waiting: many people outside the company already use its addresses, so the project''s staff decide.';
COMMENT ON COLUMN domains.verified_at_ms IS 'Since when. A place in the company needs its address proved after this.';
COMMENT ON COLUMN domains.allow_join IS 'People on it may join the company themselves.';
COMMENT ON COLUMN domains.alias_of_domain_id IS 'Another verified domain of the same company: a name on this one is the same address as on that one. Empty: it is no alias.';
COMMENT ON COLUMN domains.legacy_txt_challenge IS 'An older form of the DNS record is still accepted.';
COMMENT ON COLUMN domains.created_at_ms IS 'When it was added.';
COMMENT ON COLUMN domains.updated_at_ms IS 'When it last changed.';

-- tenant_invitations: a guest, the end their place gets, the language it goes
-- out in, and a set-up code that was handed over and is typed in. An
-- account that is set up by such a link may have one waiting, whatever
-- address it was sent to, so the address alone no longer holds those apart.
ALTER TABLE tenant_invitations
    ADD COLUMN ends_at_ms BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN language TEXT NOT NULL DEFAULT '',
    ADD COLUMN handed_over BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN wrong_codes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tenant_invitations DROP CONSTRAINT IF EXISTS tenant_invitations_role_check;
ALTER TABLE tenant_invitations
    ADD CONSTRAINT tenant_invitations_role_check
    CHECK (role IN ('guest', 'member', 'admin', 'owner'));
-- An account that is set up by a link has one open at a time. Where older
-- rows have more, the newest stays and the others are taken back.
UPDATE tenant_invitations t SET status = 'revoked'
 WHERE t.status = 'pending' AND t.user_id <> '' AND EXISTS (
    SELECT 1 FROM tenant_invitations n
     WHERE n.project_id = t.project_id AND n.user_id = t.user_id AND n.status = 'pending'
       AND (n.created_at_ms, n.id) > (t.created_at_ms, t.id));
CREATE UNIQUE INDEX tenant_invitations_one_open_address ON tenant_invitations (project_id, tenant_id, lower(email COLLATE "C")) WHERE status = 'pending' AND user_id = '';
CREATE UNIQUE INDEX tenant_invitations_one_open_account ON tenant_invitations (project_id, user_id) WHERE status = 'pending' AND user_id <> '';
DROP INDEX tenant_invitations_open_email_fold_uidx;
CREATE INDEX tenant_invitations_open_by_address ON tenant_invitations (project_id, lower(email)) WHERE status = 'pending';
CREATE INDEX tenant_invitations_open_by_delivery ON tenant_invitations (project_id, lower(delivery_email)) WHERE status = 'pending' AND delivery_email <> '';
CREATE INDEX tenant_invitations_by_mailbox ON tenant_invitations (project_id, lower(coalesce(nullif(delivery_email, ''), email)), created_at_ms);
COMMENT ON COLUMN tenant_invitations.ends_at_ms IS 'When the place it gives ends by itself. 0: never, or as the company''s rule says.';
COMMENT ON COLUMN tenant_invitations.language IS 'The language it goes out in. Empty: the project''s own.';
COMMENT ON COLUMN tenant_invitations.handed_over IS 'The code was given by hand and is typed in. No link reaches it.';
COMMENT ON COLUMN tenant_invitations.wrong_codes IS 'How many wrong codes were typed for it. After too many it is revoked.';

-- groups: one a company made for its own people.
ALTER TABLE groups ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '';
CREATE INDEX groups_by_tenant ON groups (project_id, tenant_id) WHERE tenant_id <> '';
COMMENT ON COLUMN groups.tenant_id IS 'The company whose own group it is. Empty: the project''s.';

-- qr_login_sessions: the number the new device shows, which is typed on the
-- phone, and the session that approved it, whose proofs the new one copies.
ALTER TABLE qr_login_sessions
    ADD COLUMN number TEXT NOT NULL DEFAULT '',
    ADD COLUMN approved_by_sid TEXT NOT NULL DEFAULT '';
COMMENT ON COLUMN qr_login_sessions.number IS 'What the new device shows and the person types on the phone, so nobody approves a device they do not have before them.';
COMMENT ON COLUMN qr_login_sessions.approved_by_sid IS 'The session that approved it. The new one copies its proofs. Empty until it is approved.';

-- oidc_authorizations: the session of its app that a request became, what an
-- answer to an app that speaks SAML has to repeat, and whom it refused.
ALTER TABLE oidc_authorizations
    ADD COLUMN app_session_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN saml JSONB,
    ADD COLUMN refused_to TEXT NOT NULL DEFAULT '';
CREATE INDEX oidc_authorizations_app_session_idx ON oidc_authorizations (project_id, app_session_id) WHERE app_session_id <> '';
CREATE INDEX oidc_authorizations_by_user ON oidc_authorizations (project_id, user_id) WHERE user_id <> '';
COMMENT ON COLUMN oidc_authorizations.app_session_id IS 'The session of the app it opened. Empty until it does.';
COMMENT ON COLUMN oidc_authorizations.saml IS 'What the answer to an app that speaks SAML has to repeat, such as the id of its request. NULL for an app that does not.';
COMMENT ON COLUMN oidc_authorizations.refused_to IS 'The account it was last refused to, so a page that is read again writes no second line. Empty: nobody.';

-- non_human_identity_keys: whose key it is by descent. The next migration
-- fills it for the keys that are there.
ALTER TABLE non_human_identity_keys
    ADD COLUMN first_added_by TEXT NOT NULL DEFAULT '',
    ADD COLUMN first_added_at_ms BIGINT NOT NULL DEFAULT 0;
CREATE INDEX non_human_identity_keys_by_adder ON non_human_identity_keys (project_id, first_added_by) WHERE revoked_at_ms = 0;
COMMENT ON TABLE non_human_identity_keys IS 'A key a non-human identity signs in with.';
COMMENT ON COLUMN non_human_identity_keys.project_id IS 'The project.';
COMMENT ON COLUMN non_human_identity_keys.id IS 'The key.';
COMMENT ON COLUMN non_human_identity_keys.identity_id IS 'The identity.';
COMMENT ON COLUMN non_human_identity_keys.name IS 'What it is called.';
COMMENT ON COLUMN non_human_identity_keys.algorithm IS 'The kind of key.';
COMMENT ON COLUMN non_human_identity_keys.public_key IS 'The public half. The private half never comes here.';
COMMENT ON COLUMN non_human_identity_keys.created_by IS 'Who added it: a person, staff, or the identity itself for one it rotated to.';
COMMENT ON COLUMN non_human_identity_keys.first_added_by IS 'The person who added the key this one descends from by rotation, or this one. A rotated key copies it. A key of a company''s own identity enters only while this person holds an active place there, as an owner or an admin with the non_human duty. When they leave the company, every live key with their id here is revoked.';
COMMENT ON COLUMN non_human_identity_keys.first_added_at_ms IS 'When that first key was added. A rotated key copies it, and a key''s age is counted from it, so rotating never makes a key younger.';
COMMENT ON COLUMN non_human_identity_keys.created_at_ms IS 'When.';
COMMENT ON COLUMN non_human_identity_keys.expires_at_ms IS 'When it stops working. A company''s own must have one, within the limit its project sets.';
COMMENT ON COLUMN non_human_identity_keys.last_used_at_ms IS 'When it last signed in.';
COMMENT ON COLUMN non_human_identity_keys.revoked_at_ms IS 'When it was revoked.';
COMMENT ON COLUMN non_human_identity_keys.revocation_reason IS 'Why, such as the person who added it leaving.';

-- non_human_identity_states: a company may own an identity, not only a
-- person.
ALTER TABLE non_human_identity_states ADD COLUMN owner_tenant_id TEXT NOT NULL DEFAULT '';
CREATE INDEX non_human_identity_states_by_tenant ON non_human_identity_states (project_id, owner_tenant_id) WHERE owner_tenant_id <> '';
COMMENT ON TABLE non_human_identity_states IS 'What is kept beside a non-human identity''s account.';
COMMENT ON COLUMN non_human_identity_states.project_id IS 'The project.';
COMMENT ON COLUMN non_human_identity_states.identity_id IS 'The identity.';
COMMENT ON COLUMN non_human_identity_states.owner_tenant_id IS 'The company it is the own of. It lives only there, and only that company''s admins manage it, from inside. Empty: it is a person''s, whom its account names. It is always one of the two.';
COMMENT ON COLUMN non_human_identity_states.allowed_networks IS 'The networks it may sign in from.';
COMMENT ON COLUMN non_human_identity_states.unowned_since_ms IS 'Since when it has had no owner.';
COMMENT ON COLUMN non_human_identity_states.last_active_at_ms IS 'When it last did anything.';
COMMENT ON COLUMN non_human_identity_states.last_rotated_at_ms IS 'When its key was last rotated.';
COMMENT ON COLUMN non_human_identity_states.suspended_authority IS 'Who suspended it, so only they or somebody above them bring it back.';

-- users: an account with no address has none, now that its names are rows of
-- their own.
ALTER TABLE users ALTER COLUMN email SET DEFAULT '';

-- A non-human identity has exactly one owner: a person, named in users, or a
-- company, named in its state. Two rows make up the rule, so a check of
-- either table cannot hold it. The check in users keeps its half, that
-- nothing but such an identity has an owner. The other half is asked at the
-- commit, when both rows are written.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_non_human_identity_owner_check;
ALTER TABLE users
    ADD CONSTRAINT users_non_human_identity_owner_check
    CHECK (identity_kind = 'non_human' OR owner_user_id = '') NOT VALID;

CREATE FUNCTION require_non_human_identity_owner() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
 prior_project TEXT := current_setting('app.current_project_id', true);
 in_project TEXT;
 identity TEXT;
 owners INTEGER;
BEGIN
 IF TG_TABLE_NAME = 'users' THEN
  IF NEW.identity_kind <> 'non_human' THEN
   RETURN NULL;
  END IF;
  in_project := NEW.project_id;
  identity := NEW.id;
 ELSIF TG_OP = 'DELETE' THEN
  in_project := OLD.project_id;
  identity := OLD.identity_id;
 ELSE
  in_project := NEW.project_id;
  identity := NEW.identity_id;
 END IF;
 PERFORM set_config('app.current_project_id', in_project, true);
 SELECT (u.owner_user_id <> '')::INTEGER + (COALESCE(s.owner_tenant_id, '') <> '')::INTEGER INTO owners
   FROM users u
   LEFT JOIN non_human_identity_states s ON s.project_id = u.project_id AND s.identity_id = u.id
  WHERE u.project_id = in_project AND u.id = identity AND u.identity_kind = 'non_human';
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
 IF owners <> 1 THEN
  RAISE EXCEPTION 'a non-human identity has one owner, a person or a company, and % has %', identity, owners
   USING ERRCODE = 'check_violation', CONSTRAINT = 'non_human_identity_one_owner';
 END IF;
 RETURN NULL;
END; $$;
COMMENT ON FUNCTION require_non_human_identity_owner() IS 'Refuses a non-human identity without an owner, or with both a person and a company. It is asked at the commit.';

-- The functions ask what the account is, and no trigger of users names that
-- column, so that a change of the column can never take a trigger with it.
CREATE CONSTRAINT TRIGGER non_human_identity_one_owner AFTER INSERT OR UPDATE OF owner_user_id ON users
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 EXECUTE FUNCTION require_non_human_identity_owner();
CREATE CONSTRAINT TRIGGER non_human_identity_one_owner AFTER INSERT OR DELETE OR UPDATE OF owner_tenant_id ON non_human_identity_states
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 EXECUTE FUNCTION require_non_human_identity_owner();

-- A company's own identity is marked when it is brought back too, so what is
-- asked is what the account is and no longer whether a person owns it.
DROP TRIGGER non_human_identity_reactivated ON users;
CREATE OR REPLACE FUNCTION mark_non_human_identity_reactivated() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE prior_project TEXT := current_setting('app.current_project_id', true);
BEGIN
 IF NEW.identity_kind <> 'non_human' THEN
  RETURN NULL;
 END IF;
 PERFORM set_config('app.current_project_id', NEW.project_id, true);
 INSERT INTO non_human_identity_states (project_id, identity_id, last_active_at_ms)
  VALUES (NEW.project_id, NEW.id, (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT)
 ON CONFLICT (project_id, identity_id) DO UPDATE SET last_active_at_ms = GREATEST(non_human_identity_states.last_active_at_ms, EXCLUDED.last_active_at_ms), suspended_authority = 0;
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
 RETURN NULL;
END; $$;
CREATE TRIGGER non_human_identity_reactivated AFTER UPDATE OF status ON users FOR EACH ROW
 WHEN (lower(NEW.status) IN ('', 'active') AND lower(OLD.status) NOT IN ('', 'active'))
 EXECUTE FUNCTION mark_non_human_identity_reactivated();

-- Deleting an account is one statement, and what hangs on it goes by itself.
-- In these three tables the account's id may be empty, before anybody is
-- known, so a foreign key cannot do it.
CREATE INDEX passkey_challenges_by_user ON passkey_challenges (project_id, user_id) WHERE user_id <> '';
CREATE INDEX qr_login_sessions_by_user ON qr_login_sessions (project_id, user_id) WHERE user_id <> '';
CREATE INDEX user_invitations_by_user ON user_invitations (project_id, user_id) WHERE user_id <> '';
CREATE FUNCTION delete_unfinished_of_account() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE prior_project TEXT := current_setting('app.current_project_id', true);
BEGIN
 PERFORM set_config('app.current_project_id', OLD.project_id, true);
 DELETE FROM passkey_challenges WHERE project_id = OLD.project_id AND user_id = OLD.id AND user_id <> '';
 DELETE FROM qr_login_sessions WHERE project_id = OLD.project_id AND user_id = OLD.id AND user_id <> '';
 DELETE FROM user_invitations WHERE project_id = OLD.project_id AND user_id = OLD.id AND user_id <> '';
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
 RETURN NULL;
END; $$;
COMMENT ON FUNCTION delete_unfinished_of_account() IS 'Deletes the sign-ins by passkey and by scanning that a deleted account had begun, and the invitation it came by.';
CREATE TRIGGER account_deleted_with_unfinished AFTER DELETE ON users FOR EACH ROW
 EXECUTE FUNCTION delete_unfinished_of_account();

-- audit_events: the company it happened at, which lists only its own, and
-- the address the actor belongs to it by. Late, as it is the largest: with
-- its index built beforehand no row of it is read here.
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS actor_address TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS audit_events_by_tenant ON audit_events (project_id, tenant_id, occurred_at_ms DESC) WHERE tenant_id <> '';
COMMENT ON TABLE audit_events IS 'What happened, for the project and for each company. Kept the project''s audit_kept_days.';
COMMENT ON COLUMN audit_events.id IS 'The event.';
COMMENT ON COLUMN audit_events.project_id IS 'The project.';
COMMENT ON COLUMN audit_events.tenant_id IS 'The company at whose door, or to whose settings, it happened. Only these are listed for that company. Empty: nothing of a company''s.';
COMMENT ON COLUMN audit_events.event_type IS 'What: one of AuditEventTypes, which the project''s settings list. A test fails for a type written that is not in it.';
COMMENT ON COLUMN audit_events.actor IS 'Who did it: an account, a credential, or staff.';
COMMENT ON COLUMN audit_events.actor_address IS 'The address the actor belongs to that company by, which is all it is shown of them. Empty where the project keeps no work addresses.';
COMMENT ON COLUMN audit_events.target IS 'Whom or what it was done to.';
COMMENT ON COLUMN audit_events.ip_address IS 'Where the call came from.';
COMMENT ON COLUMN audit_events.user_agent IS 'What sent it.';
COMMENT ON COLUMN audit_events.success IS 'Whether it was let through.';
COMMENT ON COLUMN audit_events.details IS 'The rest, such as why somebody was refused, why a session ended, or a rule before and after. Never a secret.';
COMMENT ON COLUMN audit_events.occurred_at_ms IS 'When.';

-- project_credentials: a key that reads the directory of the whole project,
-- where the directory reader's reads one company's, and the key a mail relay
-- reports with. A small table, and it comes last because every call made
-- with a key reads it and waits from here to the end.
ALTER TABLE project_credentials DROP CONSTRAINT project_credentials_kind_check;
ALTER TABLE project_credentials ADD CONSTRAINT project_credentials_kind_check
    CHECK (kind IN ('publishable', 'secret', 'mtls', 'directory_reader', 'project_directory_reader', 'tenant_operator', 'managed_child_reader', 'account_classifier', 'delivery_reporter'));
