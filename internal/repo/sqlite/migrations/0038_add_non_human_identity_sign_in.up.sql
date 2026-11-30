-- 0038_add_non_human_identity_sign_in.up.sql
--
-- SQLite mirror of postgres 0079: a non-human identity signs in by itself,
-- with a key of its own (ADR-0025).
--
-- The tables are the same, minus row-level security (every statement of the
-- store names its project_id) and minus the removal of the keys a
-- provisioning service registered, which this driver never had.
--
--   - non_human_identity_keys: the public keys an identity signs with. A
--     public key is unique in its project for good, so a revoked key cannot be
--     enrolled again. A key is never stored as revoked at or after its expiry
--     (the stops check), so "when it stops" is one expression, and the stops
--     index is on it.
--   - non_human_identity_retired_keys: the public key of every key that was
--     revoked, kept after the key's own row is gone (it cascades with its
--     identity, and the sweep deletes it a year after it stopped). It
--     references only the project.
--   - non_human_identity_assertions: the one-time ids of the assertions an
--     identity has signed in, renewed or rotated with, kept until each
--     assertion expires.
--   - non_human_identity_sessions: the session a sign-in opens, with the
--     deadlines it was created with (expires_at_ms, 0 for none; and
--     idle_timeout_ms, 0 for none). Whether it was revoked is in the sessions
--     row of the same sid, which is what an access token is checked against.
--   - non_human_identity_states: what is kept about an identity beside its
--     account: the networks it may sign in from, when it lost its owner, when
--     it was last active, when it last rotated a key and the authority that
--     suspended it (suspended_authority: 0 none, 1 sweep, 2 owner, 3 tenant
--     admin, 4 project admin, 5 operator; set in the statement that
--     deactivates the account, and back to 0 when the account is active
--     again). A suspension is lifted only by an authority at least as high.
--
-- The rule that a tenant's sessions end with an identity's membership of it,
-- or with the tenant, is Postgres-only, because only Postgres has tenants:
-- tenant_id here is only an attribute of a session.
--
-- Users has a primary key of id alone here, so a unique index on
-- (project_id, id) is what lets every identity column reference its account by
-- project as well, as in Postgres: a row can name no account of another
-- project, whatever statement wrote it. The store still checks it first, to
-- answer ErrNotFound.
--
-- A session's key is checked by the store, in the transaction that inserts the
-- session, to be a key of the session's identity (R2 ends a key's sessions by
-- key_id). It is not a foreign key: the sweep deletes keys a year after they
-- stopped, which a restricting reference would block and a cascading one would
-- answer by deleting the session row and leaving its SessionRecord live.
--
-- Three triggers on users, so that every writer of users is covered:
--   - non_human_identity_owner_delete: deleting an account that owns none
--     (owner_user_id = '', a human's) stamps each account it owned, whose
--     owner_user_id goes on naming it, as unowned from now (R8).
--   - non_human_identity_owner_update: a change of an account's owner clears
--     that stamp (R8).
--   - non_human_identity_reactivated: setting a non-human identity's status
--     back to active starts its dormancy clock again, as a sign-in does (R9).
--     users.kind is not rewritten.
--
-- The states of the accounts that exist now are written here, because
-- nothing else will: v5 kept none of this. Each agent (kind 'agent' at this
-- file; 0040 relabels it) gets last_active_at_ms = now, so that the first
-- sweep after the upgrade measures dormancy from the upgrade and not from the
-- account's creation, which would suspend, and so revoke the delegated grants
-- of, every identity older than the dormancy period. An agent whose owner's
-- account no longer exists, which v5 left naming it, also gets
-- unowned_since_ms = now, because the owner_delete trigger only sees a
-- deletion that happens after it exists: the orphan grace starts at the
-- upgrade.
--
-- Clock: the database's, here and in every statement of the store, in
-- milliseconds.
BEGIN;

CREATE UNIQUE INDEX users_project_id_id_key ON users (project_id, id);

CREATE TABLE non_human_identity_keys (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 id TEXT NOT NULL,
 identity_id TEXT NOT NULL,
 name TEXT NOT NULL,
 algorithm TEXT NOT NULL CONSTRAINT non_human_identity_keys_algorithm_check CHECK (algorithm IN ('es256','eddsa')),
 public_key BLOB NOT NULL,
 created_by TEXT NOT NULL,
 created_at_ms INTEGER NOT NULL CONSTRAINT non_human_identity_keys_created_at_ms_check CHECK (created_at_ms > 0),
 expires_at_ms INTEGER NOT NULL,
 last_used_at_ms INTEGER NOT NULL DEFAULT 0,
 revoked_at_ms INTEGER NOT NULL DEFAULT 0,
 revocation_reason TEXT NOT NULL DEFAULT '',
 PRIMARY KEY (project_id, id),
 FOREIGN KEY (project_id, identity_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
 CONSTRAINT non_human_identity_keys_public_key_key UNIQUE (project_id, public_key),
 CONSTRAINT non_human_identity_keys_expires_check CHECK (expires_at_ms > created_at_ms),
 CONSTRAINT non_human_identity_keys_stops_check CHECK (revoked_at_ms < expires_at_ms),
 CONSTRAINT non_human_identity_keys_reason_check CHECK ((revoked_at_ms = 0) = (revocation_reason = ''))
);
CREATE INDEX non_human_identity_keys_identity_idx ON non_human_identity_keys (project_id, identity_id, created_at_ms DESC, id DESC);
CREATE INDEX non_human_identity_keys_stops_idx
    ON non_human_identity_keys (project_id, (CASE WHEN revoked_at_ms <> 0 THEN revoked_at_ms ELSE expires_at_ms END), id);

CREATE TABLE non_human_identity_retired_keys (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 public_key BLOB NOT NULL,
 retired_at_ms INTEGER NOT NULL CONSTRAINT non_human_identity_retired_keys_retired_at_ms_check CHECK (retired_at_ms > 0),
 revocation_reason TEXT NOT NULL CONSTRAINT non_human_identity_retired_keys_reason_check CHECK (revocation_reason <> ''),
 PRIMARY KEY (project_id, public_key)
);

CREATE TABLE non_human_identity_assertions (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 identity_id TEXT NOT NULL,
 jti TEXT NOT NULL,
 expires_at_ms INTEGER NOT NULL,
 PRIMARY KEY (project_id, identity_id, jti),
 FOREIGN KEY (project_id, identity_id) REFERENCES users (project_id, id) ON DELETE CASCADE
);
CREATE INDEX non_human_identity_assertions_sweep_idx ON non_human_identity_assertions (project_id, expires_at_ms, identity_id, jti);

CREATE TABLE non_human_identity_sessions (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 sid TEXT NOT NULL,
 identity_id TEXT NOT NULL,
 key_id TEXT NOT NULL,
 tenant_id TEXT NOT NULL DEFAULT '',
 ip_address TEXT NOT NULL DEFAULT '',
 user_agent TEXT NOT NULL DEFAULT '',
 created_at_ms INTEGER NOT NULL,
 renewed_at_ms INTEGER NOT NULL,
 expires_at_ms INTEGER NOT NULL DEFAULT 0,
 idle_timeout_ms INTEGER NOT NULL DEFAULT 0 CONSTRAINT non_human_identity_sessions_idle_timeout_ms_check CHECK (idle_timeout_ms >= 0),
 PRIMARY KEY (project_id, sid),
 FOREIGN KEY (project_id, identity_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
 CONSTRAINT non_human_identity_sessions_expires_check CHECK (expires_at_ms = 0 OR expires_at_ms > created_at_ms)
);
CREATE INDEX non_human_identity_sessions_identity_idx ON non_human_identity_sessions (project_id, identity_id, created_at_ms DESC, sid DESC);
CREATE INDEX non_human_identity_sessions_key_idx ON non_human_identity_sessions (project_id, key_id);
CREATE INDEX non_human_identity_sessions_expires_idx ON non_human_identity_sessions (project_id, expires_at_ms, sid) WHERE expires_at_ms <> 0;
CREATE INDEX non_human_identity_sessions_idle_idx ON non_human_identity_sessions (project_id, (renewed_at_ms + idle_timeout_ms), sid) WHERE idle_timeout_ms <> 0;

CREATE TABLE non_human_identity_states (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 identity_id TEXT NOT NULL,
 allowed_networks TEXT NOT NULL DEFAULT '[]' CONSTRAINT non_human_identity_states_allowed_networks_check CHECK (json_valid(allowed_networks) AND json_type(allowed_networks) = 'array'),
 unowned_since_ms INTEGER NOT NULL DEFAULT 0,
 last_active_at_ms INTEGER NOT NULL DEFAULT 0,
 last_rotated_at_ms INTEGER NOT NULL DEFAULT 0,
 suspended_authority INTEGER NOT NULL DEFAULT 0 CONSTRAINT non_human_identity_states_suspended_authority_check CHECK (suspended_authority BETWEEN 0 AND 5),
 PRIMARY KEY (project_id, identity_id),
 FOREIGN KEY (project_id, identity_id) REFERENCES users (project_id, id) ON DELETE CASCADE
);
CREATE INDEX non_human_identity_states_unowned_idx ON non_human_identity_states (project_id, unowned_since_ms, identity_id) WHERE unowned_since_ms <> 0;

INSERT INTO non_human_identity_states (project_id, identity_id, last_active_at_ms, unowned_since_ms)
 SELECT u.project_id, u.id, MAX(1, CAST(ROUND(unixepoch('subsec')*1000) AS INTEGER)),
        CASE WHEN EXISTS (SELECT 1 FROM users o WHERE o.project_id = u.project_id AND o.id = u.owner_user_id)
             THEN 0 ELSE MAX(1, CAST(ROUND(unixepoch('subsec')*1000) AS INTEGER)) END
   FROM users u WHERE u.kind = 'agent';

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
