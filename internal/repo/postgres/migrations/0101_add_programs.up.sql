-- 0101_add_programs.up.sql
--
-- Programs that act for a person, and a company's own groups.
--
-- A program is a client that acts for somebody in a service of the project: a
-- coding agent, an assistant, a script. What it asked for is a row until it is
-- answered (program_requests). A yes is a row of its own (program_grants) and
-- no session: signing out of a browser leaves it alone, and whatever ends all
-- of a person's sessions ends it too. Only digests of its tokens are kept
-- (program_tokens).
--
-- A company's groups are in the table of the project's groups, whose names were
-- unique in the project. Two companies may each have a Finance now.
--
-- A client that acted for people before is an app from now on, of the type
-- public, and there is one list of what a project registered. Each row of
-- oauth_clients is copied: its name, where answers may go, and the services
-- and scopes it could ask for, which are the most the app may ask for. It
-- signs nobody in, as it never did, and whom it acts for is asked again. One
-- that says no scope, or never asked a person, gets no service and so acts
-- for nobody. The older rows stay for the release before this one.
--
-- Beside that it only adds, or loosens a check. The release before this one
-- runs on the database after it.
--
-- Locks: ACCESS EXCLUSIVE on groups, project_resource_servers, apps and
-- tenant_rules, each for a new column with a constant default or for an index
-- on a small table. SHARE ROW EXCLUSIVE on projects, users and
-- directory_people, which the new tables point to. EXCLUSIVE on oauth_clients,
-- oidc_clients and app_access, so no client is registered or changed that was
-- not copied. All of them are taken first, as in 0100, and held for as long
-- as one row for each registered client takes to write.
--
-- It waits at most ten seconds for a lock, and begins no new try after ten.
-- Then, or when a count is wrong, the file rolls back whole and version 101 is
-- left dirty: `identity migrate force 100`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

-- As in 0100: it waits long only while it holds nothing, and for the others
-- less, all together, than the second after which the database looks for two
-- that wait for each other.
DO $$
DECLARE
 wanted TEXT[] := ARRAY['projects', 'users', 'groups', 'project_resource_servers', 'oauth_clients', 'oidc_clients',
     'directory_people', 'apps', 'app_access', 'tenant_rules'];
 give_up TIMESTAMPTZ := clock_timestamp() + interval '10 seconds';
 first_wanted TEXT := wanted[1];
 wants TEXT;
BEGIN
 LOOP
  BEGIN
   FOREACH wants IN ARRAY array_prepend(first_wanted, wanted) LOOP
    EXECUTE format('LOCK TABLE %I IN %s MODE', wants, CASE
      WHEN wants IN ('projects', 'users', 'directory_people') THEN 'SHARE ROW EXCLUSIVE'
      WHEN wants IN ('oauth_clients', 'oidc_clients', 'app_access') THEN 'EXCLUSIVE'
      ELSE 'ACCESS EXCLUSIVE' END);
    PERFORM set_config('lock_timeout', '50ms', true);
   END LOOP;
   PERFORM id FROM projects FOR KEY SHARE;
   RETURN;
  EXCEPTION WHEN lock_not_available THEN
   IF clock_timestamp() > give_up THEN
    RAISE;
   END IF;
   first_wanted := wants;
  END;
 END LOOP;
END $$;
SET LOCAL lock_timeout = '10s';

CREATE TABLE programs (
  project_id        TEXT NOT NULL,
  client_id         TEXT COLLATE "C" NOT NULL CHECK (length(client_id) BETWEEN 1 AND 512),
  known_by          TEXT NOT NULL CHECK (known_by IN ('address', 'registration')),
  name              TEXT NOT NULL,
  host              TEXT COLLATE "C" NOT NULL DEFAULT '',
  redirect_uris     TEXT[] NOT NULL,
  auth_method       TEXT NOT NULL DEFAULT 'none' CHECK (auth_method IN ('none', 'private_key_jwt')),
  keys              JSONB,
  keys_url          TEXT NOT NULL DEFAULT '',
  shows_codes       BOOLEAN NOT NULL DEFAULT false,
  read_at_ms        BIGINT NOT NULL,
  good_until_ms     BIGINT NOT NULL DEFAULT 0,
  silent_since_ms   BIGINT NOT NULL DEFAULT 0,
  first_seen_at_ms  BIGINT NOT NULL,
  first_seen_from   TEXT NOT NULL DEFAULT '',
  last_used_at_ms   BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (project_id, client_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  CHECK ((known_by = 'address') = (host <> '')),
  CHECK (known_by = 'address' OR auth_method = 'none')
);
COMMENT ON TABLE programs IS 'A program that made itself known, by a web address or by registering itself. An app is no row here: it is in oidc_clients and apps. One that nobody used is dropped after a day, and any other 90 days after its last use, but never while it acts for somebody.';
COMMENT ON COLUMN programs.project_id IS 'The project.';
COMMENT ON COLUMN programs.client_id IS 'What names it: its web address, or the random id it was given when it registered itself.';
COMMENT ON COLUMN programs.known_by IS 'address: its address serves a document about it, and the host of that address is proved. registration: it registered itself, and nothing it says is proved.';
COMMENT ON COLUMN programs.name IS 'What it calls itself. It is its own word, and is shown as text.';
COMMENT ON COLUMN programs.host IS 'The host of its address, which is what a person is shown first. Empty for one that registered itself.';
COMMENT ON COLUMN programs.redirect_uris IS 'Where its answers may go. Compared as they are written, but for the port on this computer.';
COMMENT ON COLUMN programs.auth_method IS 'How it proves itself when it trades a code: none, or private_key_jwt with a key its document names.';
COMMENT ON COLUMN programs.keys IS 'The public keys its document holds, as a JWK set. Null where it holds none.';
COMMENT ON COLUMN programs.keys_url IS 'Where its document says the keys are, on the same host. Empty where it says nothing.';
COMMENT ON COLUMN programs.shows_codes IS 'It said that it shows a code to type on another screen.';
COMMENT ON COLUMN programs.read_at_ms IS 'When its document was last read, or when it registered.';
COMMENT ON COLUMN programs.good_until_ms IS 'Until when the copy here is used without reading the document again. 0 for one that registered itself.';
COMMENT ON COLUMN programs.silent_since_ms IS 'Since when its host has not answered with a sound document. After a day the copy is used no more. 0: it answers.';
COMMENT ON COLUMN programs.first_seen_at_ms IS 'When it was first seen here.';
COMMENT ON COLUMN programs.first_seen_from IS 'The network address it registered from, or that first asked with its address.';
COMMENT ON COLUMN programs.last_used_at_ms IS 'When it last got or renewed a token. 0: never.';
CREATE INDEX programs_unused ON programs (project_id, last_used_at_ms, first_seen_at_ms);
ALTER TABLE programs ENABLE ROW LEVEL SECURITY;
ALTER TABLE programs FORCE ROW LEVEL SECURITY;
CREATE POLICY programs_project_isolation ON programs
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE program_words (
  project_id  TEXT NOT NULL,
  tenant_id   TEXT NOT NULL DEFAULT '',
  client_id   TEXT COLLATE "C" NOT NULL,
  word        TEXT NOT NULL CHECK (word IN ('allowed', 'refused', 'vouched')),
  reach       JSONB NOT NULL DEFAULT '[]',
  name        TEXT NOT NULL DEFAULT '',
  logo_url    TEXT NOT NULL DEFAULT '',
  note        TEXT NOT NULL DEFAULT '',
  revision    BIGINT NOT NULL DEFAULT 1,
  set_by      TEXT NOT NULL,
  set_at_ms   BIGINT NOT NULL,
  PRIMARY KEY (project_id, tenant_id, client_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  CHECK (word = 'refused' OR (word = 'vouched') = (tenant_id = '')),
  CHECK (word = 'vouched' OR (name = '' AND logo_url = '')),
  CHECK (word = 'allowed' OR reach = '[]')
);
COMMENT ON TABLE program_words IS 'What a company or the product''s staff say of one program. No row: nothing, and the company''s rule decides.';
COMMENT ON COLUMN program_words.project_id IS 'The project.';
COMMENT ON COLUMN program_words.tenant_id IS 'The company that says it. Empty: the product''s staff.';
COMMENT ON COLUMN program_words.client_id IS 'The program. Never one that registered itself, whose id is another every time.';
COMMENT ON COLUMN program_words.word IS 'allowed: a company lets its people use it. refused: nobody may, whatever any rule says. vouched: the staff stand for it.';
COMMENT ON COLUMN program_words.reach IS 'The most an allowed one may have, as a list of {"resource", "scopes"}. Empty: everything its services have.';
COMMENT ON COLUMN program_words.name IS 'What the staff call a program they stand for.';
COMMENT ON COLUMN program_words.logo_url IS 'The mark the staff give it, on a host the project names for marks.';
COMMENT ON COLUMN program_words.note IS 'Why. Whoever asked for the program reads it.';
COMMENT ON COLUMN program_words.revision IS 'Goes up with every change, so two people do not change it over each other.';
COMMENT ON COLUMN program_words.set_by IS 'Who said it last.';
COMMENT ON COLUMN program_words.set_at_ms IS 'When.';
CREATE INDEX program_words_by_client ON program_words (project_id, client_id);
ALTER TABLE program_words ENABLE ROW LEVEL SECURITY;
ALTER TABLE program_words FORCE ROW LEVEL SECURITY;
CREATE POLICY program_words_project_isolation ON program_words
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE program_asks (
  project_id   TEXT NOT NULL,
  tenant_id    TEXT NOT NULL CHECK (tenant_id <> ''),
  client_id    TEXT COLLATE "C" NOT NULL,
  user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  note         TEXT NOT NULL DEFAULT '',
  asked_at_ms  BIGINT NOT NULL,
  PRIMARY KEY (project_id, tenant_id, client_id, user_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE program_asks IS 'One person who asked their company to allow a program, and has no answer yet. The answer deletes it, and so does leaving the company.';
COMMENT ON COLUMN program_asks.project_id IS 'The project.';
COMMENT ON COLUMN program_asks.tenant_id IS 'The company.';
COMMENT ON COLUMN program_asks.client_id IS 'The program.';
COMMENT ON COLUMN program_asks.user_id IS 'Who asked.';
COMMENT ON COLUMN program_asks.note IS 'What they wrote to the admins.';
COMMENT ON COLUMN program_asks.asked_at_ms IS 'When they asked. Asking again changes nothing.';
CREATE INDEX program_asks_by_user ON program_asks (project_id, user_id);
ALTER TABLE program_asks ENABLE ROW LEVEL SECURITY;
ALTER TABLE program_asks FORCE ROW LEVEL SECURITY;
CREATE POLICY program_asks_project_isolation ON program_asks
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE program_grants (
  id                 TEXT PRIMARY KEY,
  project_id         TEXT NOT NULL,
  user_id            TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  tenant_id          TEXT NOT NULL DEFAULT '',
  acts_as_user_id    TEXT NOT NULL DEFAULT '',
  client_id          TEXT COLLATE "C" NOT NULL DEFAULT '',
  name               TEXT NOT NULL DEFAULT '',
  resource           TEXT COLLATE "C" NOT NULL,
  scopes             TEXT[] NOT NULL CHECK (cardinality(scopes) > 0),
  by_code            BOOLEAN NOT NULL DEFAULT false,
  proofs             JSONB NOT NULL,
  made_at_ms         BIGINT NOT NULL,
  made_from          TEXT NOT NULL DEFAULT '',
  client_request_id  TEXT NOT NULL DEFAULT '',
  last_used_at_ms    BIGINT NOT NULL DEFAULT 0,
  ends_at_ms         BIGINT NOT NULL DEFAULT 0,
  ended_at_ms        BIGINT NOT NULL DEFAULT 0,
  ended_why          TEXT NOT NULL DEFAULT '',
  ended_by           TEXT NOT NULL DEFAULT '',
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  CHECK ((client_id = '') = (name <> '')),
  CHECK (client_id <> '' OR ends_at_ms > 0),
  CHECK ((ended_at_ms = 0) = (ended_why = ''))
);
COMMENT ON TABLE program_grants IS 'One yes: one person lets one program act in one service and one place. It is no session. Whether it still holds is asked at every use, of today''s rule. An ended one stays 30 days, so a token of it that turns up is known for what it is.';
COMMENT ON COLUMN program_grants.id IS 'The grant. Its tokens carry it.';
COMMENT ON COLUMN program_grants.project_id IS 'The project.';
COMMENT ON COLUMN program_grants.user_id IS 'Whose yes it is.';
COMMENT ON COLUMN program_grants.tenant_id IS 'The company it acts in. Empty: the person''s own space.';
COMMENT ON COLUMN program_grants.acts_as_user_id IS 'The non-human identity of theirs it acts as. Empty: it acts as the person.';
COMMENT ON COLUMN program_grants.client_id IS 'The program. Empty for a token made by hand.';
COMMENT ON COLUMN program_grants.name IS 'What the person called a token made by hand. Empty for any other.';
COMMENT ON COLUMN program_grants.resource IS 'The service it acts in, as project_resource_servers.resource.';
COMMENT ON COLUMN program_grants.scopes IS 'What the person let it do. A rule that got stricter may leave it less, and never more.';
COMMENT ON COLUMN program_grants.by_code IS 'It asked by showing a code, so a rule that takes no codes ends it.';
COMMENT ON COLUMN program_grants.proofs IS 'What the session of the yes had proved, as a list like session_proofs. The door of the place is asked with these, as of the moment of the yes.';
COMMENT ON COLUMN program_grants.made_at_ms IS 'When the person said yes.';
COMMENT ON COLUMN program_grants.made_from IS 'The network address the yes came from. Only the person is told it.';
COMMENT ON COLUMN program_grants.client_request_id IS 'The caller''s own id for making a token by hand, so that sending it twice makes one.';
COMMENT ON COLUMN program_grants.last_used_at_ms IS 'When a service last asked about it or it was last renewed, right to within five minutes. 0: never.';
COMMENT ON COLUMN program_grants.ends_at_ms IS 'When it ends by itself. 0: when somebody ends it, or after the project''s days without use.';
COMMENT ON COLUMN program_grants.ended_at_ms IS 'When it was ended. 0: live.';
COMMENT ON COLUMN program_grants.ended_why IS 'Why it ended, in the words of sessions, and in those of its own: ended_by_person, ended_by_company, ended_by_project, ended_by_program, program_refused, shut_out, unused, code_reused, service_removed, app_removed.';
COMMENT ON COLUMN program_grants.ended_by IS 'The account that ended it. Empty where nobody did: a time that ran out, or the server.';
CREATE INDEX program_grants_by_user ON program_grants (project_id, user_id, made_at_ms DESC) WHERE ended_at_ms = 0;
CREATE INDEX program_grants_by_actor ON program_grants (project_id, acts_as_user_id) WHERE acts_as_user_id <> '' AND ended_at_ms = 0;
CREATE INDEX program_grants_by_tenant ON program_grants (project_id, tenant_id, client_id, made_at_ms DESC) WHERE tenant_id <> '' AND ended_at_ms = 0;
CREATE INDEX program_grants_by_client ON program_grants (project_id, client_id) WHERE ended_at_ms = 0;
CREATE INDEX program_grants_by_resource ON program_grants (project_id, resource) WHERE ended_at_ms = 0;
CREATE INDEX program_grants_by_proof ON program_grants USING gin (proofs jsonb_path_ops) WHERE ended_at_ms = 0;
CREATE INDEX program_grants_live ON program_grants (project_id, id) WHERE ended_at_ms = 0;
CREATE INDEX program_grants_ended ON program_grants (project_id, ended_at_ms) WHERE ended_at_ms > 0;
CREATE UNIQUE INDEX program_grants_one_request ON program_grants (project_id, user_id, client_request_id) WHERE client_request_id <> '';
ALTER TABLE program_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE program_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY program_grants_project_isolation ON program_grants
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE program_requests (
  id               TEXT PRIMARY KEY,
  project_id       TEXT NOT NULL,
  client_id        TEXT COLLATE "C" NOT NULL,
  resource         TEXT COLLATE "C" NOT NULL,
  scopes           TEXT[] NOT NULL CHECK (cardinality(scopes) > 0),
  redirect_uri     TEXT NOT NULL DEFAULT '',
  state            TEXT NOT NULL DEFAULT '',
  challenge        TEXT NOT NULL DEFAULT '',
  shown_sha256     BYTEA CHECK (octet_length(shown_sha256) = 32),
  poll_sha256      BYTEA CHECK (octet_length(poll_sha256) = 32),
  poll_seconds     INTEGER NOT NULL DEFAULT 0,
  polled_at_ms     BIGINT NOT NULL DEFAULT 0,
  asked_from       TEXT NOT NULL DEFAULT '',
  asked_at_ms      BIGINT NOT NULL,
  expires_at_ms    BIGINT NOT NULL,
  user_id          TEXT NOT NULL DEFAULT '',
  answer           TEXT NOT NULL DEFAULT '' CHECK (answer IN ('', 'yes', 'no')),
  tenant_id        TEXT NOT NULL DEFAULT '',
  acts_as_user_id  TEXT NOT NULL DEFAULT '',
  given            TEXT[] NOT NULL DEFAULT '{}',
  ends_at_ms       BIGINT NOT NULL DEFAULT 0,
  proofs           JSONB,
  answered_from    TEXT NOT NULL DEFAULT '',
  answered_at_ms   BIGINT NOT NULL DEFAULT 0,
  trade_sha256     BYTEA CHECK (octet_length(trade_sha256) = 32),
  traded_at_ms     BIGINT NOT NULL DEFAULT 0,
  grant_id         TEXT NOT NULL DEFAULT '',
  revision         BIGINT NOT NULL DEFAULT 1,
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  CHECK ((redirect_uri = '') = (poll_sha256 IS NOT NULL)),
  CHECK ((redirect_uri = '') = (shown_sha256 IS NOT NULL)),
  CHECK ((redirect_uri = '') = (challenge = '')),
  CHECK (answer <> 'yes' OR (user_id <> '' AND proofs IS NOT NULL AND cardinality(given) > 0))
);
COMMENT ON TABLE program_requests IS 'What a program asked for, and what the person answered. It is good for ten minutes, and dropped a day later.';
COMMENT ON COLUMN program_requests.id IS 'The request, as it stands in the address of the page.';
COMMENT ON COLUMN program_requests.project_id IS 'The project.';
COMMENT ON COLUMN program_requests.client_id IS 'The program or the app that asks.';
COMMENT ON COLUMN program_requests.resource IS 'The service it wants to act in.';
COMMENT ON COLUMN program_requests.scopes IS 'What it asked for, without the ones the service does not know.';
COMMENT ON COLUMN program_requests.redirect_uri IS 'Where the answer goes, as the program sent it. Empty for one that shows a code.';
COMMENT ON COLUMN program_requests.state IS 'What the program sent to get back.';
COMMENT ON COLUMN program_requests.challenge IS 'The S256 challenge that whoever trades the answer has to solve. Empty for one that shows a code.';
COMMENT ON COLUMN program_requests.shown_sha256 IS 'The digest of the code it shows and the person types.';
COMMENT ON COLUMN program_requests.poll_sha256 IS 'The digest of the code it asks with whether it was answered.';
COMMENT ON COLUMN program_requests.poll_seconds IS 'How long it has to wait between two such questions. It grows when it asks sooner.';
COMMENT ON COLUMN program_requests.polled_at_ms IS 'When it last asked.';
COMMENT ON COLUMN program_requests.asked_from IS 'The network address it asked from. The page shows it for one that shows a code.';
COMMENT ON COLUMN program_requests.asked_at_ms IS 'When it asked.';
COMMENT ON COLUMN program_requests.expires_at_ms IS 'Until when it can be answered, and after a yes until when the answer can be traded.';
COMMENT ON COLUMN program_requests.user_id IS 'The first account that read it. For any other it is not there.';
COMMENT ON COLUMN program_requests.answer IS 'What the person said. Empty: nothing yet.';
COMMENT ON COLUMN program_requests.tenant_id IS 'The company they let it act in. Empty: their own space.';
COMMENT ON COLUMN program_requests.acts_as_user_id IS 'The non-human identity they let it act as. Empty: as themself.';
COMMENT ON COLUMN program_requests.given IS 'What they let it do.';
COMMENT ON COLUMN program_requests.ends_at_ms IS 'Until when they let it. 0: until somebody ends it.';
COMMENT ON COLUMN program_requests.proofs IS 'What their session had proved when they said yes, as it goes into the grant.';
COMMENT ON COLUMN program_requests.answered_from IS 'The network address the yes came from.';
COMMENT ON COLUMN program_requests.answered_at_ms IS 'When they answered.';
COMMENT ON COLUMN program_requests.trade_sha256 IS 'The digest of the code the program trades. It is good for a minute and once.';
COMMENT ON COLUMN program_requests.traded_at_ms IS 'When it was traded. A second trade ends the grant.';
COMMENT ON COLUMN program_requests.grant_id IS 'The grant the trade made.';
COMMENT ON COLUMN program_requests.revision IS 'Goes up when an account takes the request and when it is answered, so that a page answers what it showed.';
CREATE UNIQUE INDEX program_requests_shown ON program_requests (project_id, shown_sha256) WHERE shown_sha256 IS NOT NULL;
CREATE UNIQUE INDEX program_requests_poll ON program_requests (project_id, poll_sha256) WHERE poll_sha256 IS NOT NULL;
CREATE UNIQUE INDEX program_requests_trade ON program_requests (project_id, trade_sha256) WHERE trade_sha256 IS NOT NULL;
CREATE INDEX program_requests_by_user ON program_requests (project_id, user_id) WHERE user_id <> '' AND traded_at_ms = 0;
CREATE INDEX program_requests_old ON program_requests (project_id, expires_at_ms);
ALTER TABLE program_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE program_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY program_requests_project_isolation ON program_requests
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE program_tokens (
  sha256         BYTEA PRIMARY KEY CHECK (octet_length(sha256) = 32),
  project_id     TEXT NOT NULL,
  grant_id       TEXT NOT NULL REFERENCES program_grants (id) ON DELETE CASCADE,
  kind           TEXT NOT NULL CHECK (kind IN ('refresh', 'by_hand')),
  made_at_ms     BIGINT NOT NULL,
  used_at_ms     BIGINT NOT NULL DEFAULT 0,
  expires_at_ms  BIGINT NOT NULL DEFAULT 0,
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  CHECK (kind = 'refresh' OR used_at_ms = 0)
);
COMMENT ON TABLE program_tokens IS 'The digest of a token a program holds: one it renews with, or one made by hand. Access tokens are signed and not kept.';
COMMENT ON COLUMN program_tokens.sha256 IS 'The digest of the token.';
COMMENT ON COLUMN program_tokens.project_id IS 'The project.';
COMMENT ON COLUMN program_tokens.grant_id IS 'The grant it belongs to.';
COMMENT ON COLUMN program_tokens.kind IS 'refresh: traded once for the next. by_hand: shown to the person once, and sent to the service as it is.';
COMMENT ON COLUMN program_tokens.made_at_ms IS 'When it was given out.';
COMMENT ON COLUMN program_tokens.used_at_ms IS 'When it was first traded. The same one again within the project''s replay_seconds is answered with a token of its own, and later ends the grant. 0: not yet.';
COMMENT ON COLUMN program_tokens.expires_at_ms IS 'When it stops by itself. 0: with the grant.';
CREATE INDEX program_tokens_by_grant ON program_tokens (grant_id);
CREATE INDEX program_tokens_used ON program_tokens (project_id, used_at_ms) WHERE used_at_ms > 0;
ALTER TABLE program_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE program_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY program_tokens_project_isolation ON program_tokens
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE program_assertions (
  project_id     TEXT NOT NULL,
  client_id      TEXT COLLATE "C" NOT NULL,
  jti_sha256     BYTEA NOT NULL CHECK (octet_length(jti_sha256) = 32),
  expires_at_ms  BIGINT NOT NULL,
  PRIMARY KEY (project_id, client_id, jti_sha256),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE
);
COMMENT ON TABLE program_assertions IS 'A signed word a program proved itself with, so that it is taken once.';
COMMENT ON COLUMN program_assertions.project_id IS 'The project.';
COMMENT ON COLUMN program_assertions.client_id IS 'The program.';
COMMENT ON COLUMN program_assertions.jti_sha256 IS 'The digest of the id the program gave it.';
COMMENT ON COLUMN program_assertions.expires_at_ms IS 'When it would run out by itself. The row is dropped then.';
CREATE INDEX program_assertions_old ON program_assertions (project_id, expires_at_ms);
ALTER TABLE program_assertions ENABLE ROW LEVEL SECURITY;
ALTER TABLE program_assertions FORCE ROW LEVEL SECURITY;
CREATE POLICY program_assertions_project_isolation ON program_assertions
    USING (project_id = current_setting('app.current_project_id', true));

-- project_resource_servers: what a service says of itself to people whose
-- programs want to act in it.
ALTER TABLE project_resource_servers
  ADD COLUMN name TEXT NOT NULL DEFAULT '',
  ADD COLUMN scopes JSONB NOT NULL DEFAULT '[]',
  ADD COLUMN places TEXT NOT NULL DEFAULT 'both' CHECK (places IN ('both', 'own_space', 'tenants')),
  ADD COLUMN non_human BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN revision BIGINT NOT NULL DEFAULT 1,
  ADD COLUMN updated_by TEXT NOT NULL DEFAULT '',
  ADD COLUMN updated_at_ms BIGINT NOT NULL DEFAULT 0;
COMMENT ON COLUMN project_resource_servers.name IS 'What people are told the service is called.';
COMMENT ON COLUMN project_resource_servers.scopes IS 'What a program can be let do there, as a list of {"scope", "labels", "changes", "by_default"}. Empty: it takes no program.';
COMMENT ON COLUMN project_resource_servers.places IS 'In which places it takes programs: people''s own spaces, companies, or both.';
COMMENT ON COLUMN project_resource_servers.non_human IS 'Whether a program may act there as a non-human identity of its person.';
COMMENT ON COLUMN project_resource_servers.revision IS 'Goes up with every change, so two people do not change it over each other.';
COMMENT ON COLUMN project_resource_servers.updated_by IS 'Who changed it last.';
COMMENT ON COLUMN project_resource_servers.updated_at_ms IS 'When.';

-- apps: an app may act for people as a program does.
ALTER TABLE apps ADD COLUMN acts_at JSONB NOT NULL DEFAULT '[]';
COMMENT ON COLUMN apps.acts_at IS 'In which services the app may act for people, and the most it may ask for, as a list of {"resource", "scopes"}. Empty: it only signs people in.';

-- tenant_rules: which programs a company takes.
ALTER TABLE tenant_rules ADD COLUMN programs JSONB NOT NULL DEFAULT '{}';
COMMENT ON COLUMN tenant_rules.programs IS 'The ProgramRule: which programs may act for its people, and what they may do. Empty: what the project gives a company.';

-- groups: a company makes its own, or its directory sends them.
DROP INDEX groups_project_name_uidx;
CREATE UNIQUE INDEX groups_project_name_uidx ON groups (project_id, name) WHERE tenant_id = '';
ALTER TABLE groups
  ADD COLUMN by_directory BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN external_id TEXT NOT NULL DEFAULT '',
  ADD CONSTRAINT groups_directory_check CHECK (by_directory OR external_id = ''),
  ADD CONSTRAINT groups_directory_tenant_check CHECK (NOT by_directory OR tenant_id <> '');
CREATE UNIQUE INDEX groups_tenant_name ON groups (project_id, tenant_id, lower(name)) WHERE tenant_id <> '' AND NOT by_directory;
CREATE UNIQUE INDEX groups_one_external_id ON groups (project_id, tenant_id, external_id) WHERE external_id <> '';
COMMENT ON COLUMN groups.by_directory IS 'The company''s directory sends it, and only the directory changes it. Two of these may share a name, as they may there.';
COMMENT ON COLUMN groups.external_id IS 'The directory''s own id for it. Empty where the directory sends none.';

CREATE TABLE directory_group_people (
  project_id  TEXT NOT NULL,
  group_id    TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
  person_id   TEXT NOT NULL,
  PRIMARY KEY (group_id, person_id),
  FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
  FOREIGN KEY (project_id, person_id) REFERENCES directory_people (project_id, id) ON DELETE CASCADE
);
COMMENT ON TABLE directory_group_people IS 'Who the directory says is in a group of its own. It is kept beside group_memberships, which holds only those with an account and a place in the company: a joiner who still waits is put into their groups when the place is made.';
COMMENT ON COLUMN directory_group_people.project_id IS 'The project.';
COMMENT ON COLUMN directory_group_people.group_id IS 'The group.';
COMMENT ON COLUMN directory_group_people.person_id IS 'The person, as directory_people.id.';
CREATE INDEX directory_group_people_by_person ON directory_group_people (project_id, person_id);
ALTER TABLE directory_group_people ENABLE ROW LEVEL SECURITY;
ALTER TABLE directory_group_people FORCE ROW LEVEL SECURITY;
CREATE POLICY directory_group_people_project_isolation ON directory_group_people
    USING (project_id = current_setting('app.current_project_id', true));

-- The clients that acted for people.

-- In which services a client could act for people, and the most it could ask
-- for there. It is none where the client never sent anybody to a page that
-- asks them, and a service of which no scope can be read is left out: with no
-- scopes it would stand for all that the service has.
CREATE FUNCTION identity_older_reach(registration JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT COALESCE(jsonb_agg(jsonb_build_object('resource', r.service->'resource', 'scopes', r.service->'scopes') ORDER BY r.n), '[]')
  FROM jsonb_path_query(registration, '$.resources[*]') WITH ORDINALITY AS r (service, n)
  WHERE registration @? '$.grant_types[*] ? (@ == "authorization_code")'
    AND jsonb_typeof(r.service->'resource') = 'string' AND r.service->>'resource' <> ''
    AND jsonb_typeof(r.service->'scopes') = 'array' AND r.service->'scopes' <> '[]'
    AND NOT r.service @? 'strict $.scopes[*] ? (@.type() <> "string" || @ == "")'
$$;

-- An app of the project may have the id of a client already. The two are not
-- the same, so the app stays as it is and the client is left out.
DO $$
DECLARE
 project TEXT;
 clients BIGINT;
 taken BIGINT;
 copied BIGINT;
 acting BIGINT;
BEGIN
 FOR project IN SELECT p.id FROM projects p ORDER BY p.id LOOP
  PERFORM set_config('app.current_project_id', project, true);
  SELECT count(*), count(c.id) INTO clients, taken
   FROM oauth_clients o LEFT JOIN oidc_clients c ON c.project_id = o.project_id AND c.id = o.id WHERE o.project_id = project;
  CONTINUE WHEN clients = 0;

  WITH registered AS (
   INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent,
     access_token_seconds, id_token_seconds, disabled, revision, created_at_ms, updated_at_ms)
   SELECT project, o.id, COALESCE(NULLIF(btrim(o.registration_json->>'name'), ''), o.id), 'public',
     CASE jsonb_typeof(o.registration_json->'redirect_uris') WHEN 'array' THEN o.registration_json->'redirect_uris' ELSE '[]' END,
     '[]', true, true, 3600, 300, COALESCE(o.registration_json->'disabled', 'false') <> 'false', o.revision, o.created_at_ms, o.updated_at_ms
    FROM oauth_clients o WHERE o.project_id = project
   ON CONFLICT (project_id, id) DO NOTHING
   RETURNING id
  ), opened AS (
   INSERT INTO apps (project_id, client_id, acts_at, updated_by, updated_at_ms)
   SELECT project, o.id, identity_older_reach(o.registration_json), '', o.updated_at_ms
    FROM registered r JOIN oauth_clients o ON o.project_id = project AND o.id = r.id
   RETURNING client_id
  )
  INSERT INTO app_access (project_id, client_id, position, who_kind)
  SELECT project, a.client_id, 0, 'everyone' FROM opened a;
  GET DIAGNOSTICS copied = ROW_COUNT;

  IF copied + taken <> clients THEN
   RAISE EXCEPTION 'project %: % clients that act for people, and % were expected. Nothing was copied.',
     project, copied, clients - taken USING ERRCODE = 'data_exception';
  END IF;
  SELECT count(*) INTO acting FROM apps a WHERE a.project_id = project AND a.acts_at <> '[]';
  RAISE NOTICE 'project %, clients that act for people: % copied, % of them with a service, % left out, as an app has their id',
    project, copied, acting, taken;
 END LOOP;
 PERFORM set_config('app.current_project_id', '', true);
END $$;

-- A client that a server of the release before registers would be an app nobody sees.
CREATE TRIGGER older_clients BEFORE INSERT OR UPDATE ON oauth_clients FOR EACH ROW EXECUTE FUNCTION refuse_older_server();

DROP FUNCTION identity_older_reach(JSONB);
