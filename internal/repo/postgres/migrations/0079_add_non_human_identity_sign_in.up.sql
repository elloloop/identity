-- 0079_add_non_human_identity_sign_in.up.sql
--
-- A non-human identity signs in by itself, with a key of its own (ADR-0025).
--
-- Removed: the keys a provisioning service registered (ADR-0024). Their four
-- tables are dropped with every row, which revokes all of them at once, and
-- the non_human_identity_key_provisioner credentials, which authorize nothing
-- any more, are deleted so that the kind can leave the CHECK. The accounts
-- survive, without keys: each enrolls one after the upgrade
-- (AddNonHumanIdentityKey).
--
-- Added, each under forced row-level security like every data-plane table:
--   - non_human_identity_keys: the public keys an identity signs with. A
--     public key is unique in its project for good, so a revoked key cannot
--     be enrolled again. A key is never stored as revoked at or after its
--     expiry (the _stops check), so "when it stops" is one expression, and
--     the stops index is on it.
--   - non_human_identity_retired_keys: the public key of every key that was
--     revoked, kept after the key's own row is gone. The keys row cascades
--     with its identity and the sweep deletes it a year after it stopped, so
--     it cannot be the memory of "for good"; this table references only the
--     project, and nothing deletes from it but the project.
--   - non_human_identity_assertions: the one-time ids of the assertions an
--     identity has signed in, renewed or rotated with, kept until each
--     assertion expires.
--   - non_human_identity_sessions: the session a sign-in opens. Whether it
--     was revoked is in the sessions row of the same sid, which is what an
--     access token is checked against. The store opens one only on a key of
--     its own identity, since revoking a key ends the sessions that name it.
--     That is checked where the row is written rather than by a foreign key
--     to the keys: the sweep deletes a key a year after it stopped, and the
--     session's revocation lives in its sessions row, which a cascade would
--     not reach.
--   - non_human_identity_states: what is kept about an identity beside its
--     account: the networks it may sign in from, when it lost its owner,
--     when it was last active, when it last rotated a key and the authority
--     that suspended it (suspended_authority: 0 none, 1 sweep, 2 owner, 3
--     tenant admin, 4 project admin, 5 operator; set in the statement that
--     deactivates the account, and back to 0 when the account is active
--     again). A suspension is lifted only by an authority at least as high.
--
--   The states of the accounts that exist now are written here, because
--   nothing else will: v5 kept none of this. Each agent (kind 'agent' at this
--   file; 0082 relabels it) gets last_active_at_ms = now, so that the first
--   sweep after the upgrade measures dormancy from the upgrade and not from
--   the account's creation, which would suspend, and so revoke the
--   delegated grants of, every identity older than the dormancy period. An
--   agent whose owner's account no longer exists, which v5 left naming it,
--   also gets unowned_since_ms = now, because the trigger below only sees a
--   deletion that happens after it exists: the orphan grace starts at the
--   upgrade.
--
--   A session stores its absolute deadline (expires_at_ms) and its idle
--   timeout when it opens, from the session policy then in force, so a
--   renewal, a listing and the sweep judge it without that policy.
--
-- Three triggers on users keep what an identity's state says about its
-- account, so that every writer of users is covered:
--   - Deleting an account that owns none (owner_user_id = '', a human's)
--     stamps unowned_since_ms on each account it owned, whose owner_user_id
--     goes on naming it.
--   - A change of an account's owner clears the stamp.
--   - An account that has an owner (a non-human identity) set back to active
--     gets last_active_at_ms now, so a reactivated identity has the whole
--     dormancy period again, and its suspended_authority is cleared.
-- Each sets app.current_project_id for its statement and restores it, as the
-- control-plane triggers of 0041 do.
--
-- Clock: clock_timestamp(), the database's, here and in every statement of
-- the store.
--
-- Every table that names an identity references users (project_id, id), not
-- users (id) alone: a foreign key is checked past row-level security, so one
-- on the id alone would admit an account of another project. The unique
-- index that reference needs is built here; on a large users table an
-- operator may build users_project_id_id_key first with CREATE UNIQUE INDEX
-- CONCURRENTLY, and the IF NOT EXISTS guard then skips the build.
--
-- Locks: DROP TABLE takes ACCESS EXCLUSIVE on each dropped table, and the
-- CHECK swap on project_credentials, for as long as it takes to validate
-- that small table. The index build takes SHARE on users, which blocks
-- writes to it, not reads, until the file commits; CREATE TRIGGER takes
-- SHARE ROW EXCLUSIVE, likewise. lock_timeout bounds the wait to acquire
-- each. On a timeout, or any failure, the file rolls back and version 79 is
-- left dirty: `identity migrate force 78`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE UNIQUE INDEX IF NOT EXISTS users_project_id_id_key ON users (project_id, id);

DROP TABLE non_human_identity_key_challenges;
DROP TABLE non_human_identity_key_approvals;
DROP TABLE non_human_identity_key_revoked_external_ids;
DROP TABLE non_human_identity_keys;

DELETE FROM project_credentials WHERE kind = 'non_human_identity_key_provisioner';
ALTER TABLE project_credentials DROP CONSTRAINT project_credentials_kind_check;
ALTER TABLE project_credentials ADD CONSTRAINT project_credentials_kind_check
    CHECK (kind IN ('publishable','secret','mtls','directory_reader','tenant_operator','managed_child_reader','account_classifier'));

CREATE TABLE non_human_identity_keys (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 id TEXT COLLATE "C" NOT NULL,
 identity_id TEXT NOT NULL,
 name TEXT NOT NULL,
 algorithm TEXT NOT NULL CONSTRAINT non_human_identity_keys_algorithm_check CHECK (algorithm IN ('es256','eddsa')),
 public_key BYTEA NOT NULL,
 created_by TEXT NOT NULL,
 created_at_ms BIGINT NOT NULL CONSTRAINT non_human_identity_keys_created_at_ms_check CHECK (created_at_ms > 0),
 expires_at_ms BIGINT NOT NULL,
 last_used_at_ms BIGINT NOT NULL DEFAULT 0,
 revoked_at_ms BIGINT NOT NULL DEFAULT 0,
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
ALTER TABLE non_human_identity_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY non_human_identity_keys_project_isolation ON non_human_identity_keys
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE non_human_identity_retired_keys (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 public_key BYTEA NOT NULL,
 retired_at_ms BIGINT NOT NULL CONSTRAINT non_human_identity_retired_keys_retired_at_ms_check CHECK (retired_at_ms > 0),
 revocation_reason TEXT NOT NULL CONSTRAINT non_human_identity_retired_keys_reason_check CHECK (revocation_reason <> ''),
 PRIMARY KEY (project_id, public_key)
);
ALTER TABLE non_human_identity_retired_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_retired_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY non_human_identity_retired_keys_project_isolation ON non_human_identity_retired_keys
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE non_human_identity_assertions (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 identity_id TEXT NOT NULL,
 jti TEXT COLLATE "C" NOT NULL,
 expires_at_ms BIGINT NOT NULL,
 PRIMARY KEY (project_id, identity_id, jti),
 FOREIGN KEY (project_id, identity_id) REFERENCES users (project_id, id) ON DELETE CASCADE
);
CREATE INDEX non_human_identity_assertions_sweep_idx ON non_human_identity_assertions (project_id, expires_at_ms, identity_id, jti);
ALTER TABLE non_human_identity_assertions ENABLE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_assertions FORCE ROW LEVEL SECURITY;
CREATE POLICY non_human_identity_assertions_project_isolation ON non_human_identity_assertions
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE non_human_identity_sessions (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 sid TEXT COLLATE "C" NOT NULL,
 identity_id TEXT NOT NULL,
 key_id TEXT COLLATE "C" NOT NULL,
 tenant_id TEXT NOT NULL DEFAULT '',
 ip_address TEXT NOT NULL DEFAULT '',
 user_agent TEXT NOT NULL DEFAULT '',
 created_at_ms BIGINT NOT NULL,
 renewed_at_ms BIGINT NOT NULL,
 expires_at_ms BIGINT NOT NULL DEFAULT 0,
 idle_timeout_ms BIGINT NOT NULL DEFAULT 0 CONSTRAINT non_human_identity_sessions_idle_timeout_ms_check CHECK (idle_timeout_ms >= 0),
 PRIMARY KEY (project_id, sid),
 FOREIGN KEY (project_id, identity_id) REFERENCES users (project_id, id) ON DELETE CASCADE,
 CONSTRAINT non_human_identity_sessions_expires_check CHECK (expires_at_ms = 0 OR expires_at_ms > created_at_ms)
);
CREATE INDEX non_human_identity_sessions_identity_idx ON non_human_identity_sessions (project_id, identity_id, created_at_ms DESC, sid DESC);
CREATE INDEX non_human_identity_sessions_key_idx ON non_human_identity_sessions (project_id, key_id);
CREATE INDEX non_human_identity_sessions_expires_idx ON non_human_identity_sessions (project_id, expires_at_ms, sid) WHERE expires_at_ms <> 0;
CREATE INDEX non_human_identity_sessions_idle_idx ON non_human_identity_sessions (project_id, (renewed_at_ms + idle_timeout_ms), sid) WHERE idle_timeout_ms <> 0;
ALTER TABLE non_human_identity_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY non_human_identity_sessions_project_isolation ON non_human_identity_sessions
    USING (project_id = current_setting('app.current_project_id', true));

CREATE TABLE non_human_identity_states (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 identity_id TEXT NOT NULL,
 allowed_networks JSONB NOT NULL DEFAULT '[]' CONSTRAINT non_human_identity_states_allowed_networks_check CHECK (jsonb_typeof(allowed_networks) = 'array'),
 unowned_since_ms BIGINT NOT NULL DEFAULT 0,
 last_active_at_ms BIGINT NOT NULL DEFAULT 0,
 last_rotated_at_ms BIGINT NOT NULL DEFAULT 0,
 suspended_authority SMALLINT NOT NULL DEFAULT 0 CONSTRAINT non_human_identity_states_suspended_authority_check CHECK (suspended_authority BETWEEN 0 AND 5),
 PRIMARY KEY (project_id, identity_id),
 FOREIGN KEY (project_id, identity_id) REFERENCES users (project_id, id) ON DELETE CASCADE
);
CREATE INDEX non_human_identity_states_unowned_idx ON non_human_identity_states (project_id, unowned_since_ms, identity_id) WHERE unowned_since_ms <> 0;
ALTER TABLE non_human_identity_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE non_human_identity_states FORCE ROW LEVEL SECURITY;
CREATE POLICY non_human_identity_states_project_isolation ON non_human_identity_states
    USING (project_id = current_setting('app.current_project_id', true));

-- Each project in turn, as the tables are under FORCE ROW LEVEL SECURITY,
-- with app.current_project_id set for the transaction as 0082 does.
DO $$
DECLARE
    project TEXT;
    now_ms BIGINT := GREATEST(1, (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT);
BEGIN
    FOR project IN SELECT id FROM projects LOOP
        PERFORM set_config('app.current_project_id', project, true);
        INSERT INTO non_human_identity_states (project_id, identity_id, last_active_at_ms, unowned_since_ms)
         SELECT u.project_id, u.id, now_ms,
                CASE WHEN EXISTS (SELECT 1 FROM users o WHERE o.project_id = u.project_id AND o.id = u.owner_user_id) THEN 0 ELSE now_ms END
           FROM users u
          WHERE u.project_id = project AND u.kind = 'agent';
    END LOOP;
    PERFORM set_config('app.current_project_id', '', true);
END $$;

CREATE FUNCTION mark_non_human_identities_unowned() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE prior_project TEXT := current_setting('app.current_project_id', true);
BEGIN
 PERFORM set_config('app.current_project_id', OLD.project_id, true);
 INSERT INTO non_human_identity_states (project_id, identity_id, unowned_since_ms)
  SELECT u.project_id, u.id, GREATEST(1, (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT) FROM users u
   WHERE u.project_id = OLD.project_id AND u.owner_user_id <> '' AND u.owner_user_id = OLD.id
 ON CONFLICT (project_id, identity_id) DO UPDATE SET unowned_since_ms = EXCLUDED.unowned_since_ms;
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
 RETURN NULL;
END; $$;
CREATE TRIGGER non_human_identity_owner_delete AFTER DELETE ON users FOR EACH ROW
 WHEN (OLD.owner_user_id = '') EXECUTE FUNCTION mark_non_human_identities_unowned();

CREATE FUNCTION mark_non_human_identity_owned() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE prior_project TEXT := current_setting('app.current_project_id', true);
BEGIN
 PERFORM set_config('app.current_project_id', NEW.project_id, true);
 UPDATE non_human_identity_states SET unowned_since_ms = 0
  WHERE project_id = NEW.project_id AND identity_id = NEW.id AND unowned_since_ms <> 0;
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
 RETURN NULL;
END; $$;
CREATE TRIGGER non_human_identity_owner_update AFTER UPDATE OF owner_user_id ON users FOR EACH ROW
 WHEN (OLD.owner_user_id IS DISTINCT FROM NEW.owner_user_id) EXECUTE FUNCTION mark_non_human_identity_owned();

CREATE FUNCTION mark_non_human_identity_reactivated() RETURNS TRIGGER LANGUAGE plpgsql AS $$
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

-- A non-human identity's session in a tenant lasts only while its membership
-- of that tenant is active and the tenant may act: whatever ends one (a
-- suspension or removal of the member, the tenant's suspension or deletion)
-- revokes, in the same transaction, the sessions it signed in to that tenant
-- with. Triggers, so that no writer of memberships or tenants, present or
-- later, can miss it. A human has no non_human_identity_sessions rows, so a
-- human member's sessions are never touched.
CREATE FUNCTION end_non_human_identity_tenant_sessions(project TEXT, tenant TEXT, member TEXT) RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE prior_project TEXT := current_setting('app.current_project_id', true);
BEGIN
 PERFORM set_config('app.current_project_id', project, true);
 -- In sid order, as every other revocation of these sessions locks them, so
 -- that two never wait on each other in a cycle.
 WITH ending AS (
  SELECT s.sid FROM sessions s JOIN non_human_identity_sessions n ON n.project_id = s.project_id AND n.sid = s.sid
   WHERE s.project_id = project AND s.revoked_at_ms = 0 AND n.tenant_id = tenant AND (member IS NULL OR n.identity_id = member)
   ORDER BY s.sid FOR UPDATE OF s)
 UPDATE sessions SET revoked_at_ms = GREATEST(1, (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT)
  FROM ending WHERE sessions.project_id = project AND sessions.sid = ending.sid;
 PERFORM set_config('app.current_project_id', COALESCE(prior_project, ''), true);
END; $$;

CREATE FUNCTION end_non_human_identity_membership_sessions() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 PERFORM end_non_human_identity_tenant_sessions(OLD.project_id, OLD.tenant_id, OLD.user_id);
 RETURN NULL;
END; $$;
CREATE TRIGGER non_human_identity_membership_ended AFTER UPDATE OF status ON tenant_memberships FOR EACH ROW
 WHEN (OLD.status = 'active' AND NEW.status <> 'active') EXECUTE FUNCTION end_non_human_identity_membership_sessions();
CREATE TRIGGER non_human_identity_membership_removed AFTER DELETE ON tenant_memberships FOR EACH ROW
 WHEN (OLD.status = 'active') EXECUTE FUNCTION end_non_human_identity_membership_sessions();

CREATE FUNCTION end_non_human_identity_tenant_sessions_of_tenant() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
 PERFORM end_non_human_identity_tenant_sessions(OLD.project_id, OLD.id, NULL);
 RETURN NULL;
END; $$;
CREATE TRIGGER non_human_identity_tenant_stopped AFTER UPDATE OF status ON tenants FOR EACH ROW
 WHEN (OLD.status IN ('latent', 'claimed') AND NEW.status NOT IN ('latent', 'claimed'))
 EXECUTE FUNCTION end_non_human_identity_tenant_sessions_of_tenant();
CREATE TRIGGER non_human_identity_tenant_deleted AFTER DELETE ON tenants FOR EACH ROW
 EXECUTE FUNCTION end_non_human_identity_tenant_sessions_of_tenant();

-- config_json gains a non_human_identities section: the policy for a
-- project's non-human identities' own keys, sign-in and lifecycle. No
-- delegated grant depends on it (a delegated token carries the human's
-- authority, not the identity's own role), so a change to it leaves the
-- project's agent authorizations standing. agent_authority_settings is
-- redefined from 0076 with non_human_identities among the settings delegated
-- authority does not depend on; nothing else changes.
CREATE OR REPLACE FUNCTION agent_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','non_human_identities','phone','tenants']
 END
$$;

-- A sign-in reads the identity's membership before the transaction that
-- opens its session, so a suspension committed in between would leave a
-- session the triggers above never saw. A session in a tenant therefore opens
-- only while, in its own transaction, the membership is active and the tenant
-- may act, both read FOR SHARE: a suspension or removal that committed first
-- is seen, and one that comes later waits for this insert and then ends the
-- session it opened. Refused with SQLSTATE NHI01, which the store reports as
-- ErrNonHumanIdentityTenantRefused; a deadlock or serialization failure on
-- the same rows is reported as ErrNonHumanIdentityTenantChanging.
CREATE FUNCTION require_non_human_identity_tenant_member() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE member_status TEXT; tenant_status TEXT;
BEGIN
 IF NEW.tenant_id = '' THEN
  RETURN NEW;
 END IF;
 -- The tenant first, then the membership: the order a tenant's deletion
 -- takes them (the tenant row, then its memberships by cascade), so the two
 -- never wait on each other in a cycle.
 SELECT status INTO tenant_status FROM tenants
  WHERE project_id = NEW.project_id AND id = NEW.tenant_id FOR SHARE;
 SELECT status INTO member_status FROM tenant_memberships
  WHERE project_id = NEW.project_id AND tenant_id = NEW.tenant_id AND user_id = NEW.identity_id FOR SHARE;
 IF member_status IS DISTINCT FROM 'active' OR tenant_status IS NULL OR tenant_status NOT IN ('latent', 'claimed') THEN
  RAISE EXCEPTION 'the identity is not an active member of a tenant that may act' USING ERRCODE = 'NHI01';
 END IF;
 RETURN NEW;
END; $$;
CREATE TRIGGER non_human_identity_session_tenant BEFORE INSERT ON non_human_identity_sessions FOR EACH ROW
 EXECUTE FUNCTION require_non_human_identity_tenant_member();
