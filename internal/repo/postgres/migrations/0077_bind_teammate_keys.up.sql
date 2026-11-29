-- 0077_bind_teammate_keys.up.sql
--
-- A teammate key is exchanged for a token only while the facts it was
-- registered under still hold, so each key now records two of them:
--   - teammate_owner_id: who owned the teammate when its hire was granted.
--     The grant records it (hire_grants.teammate_owner_id) and the key copies
--     it, so a key stops when the teammate changes owner, whoever granted
--     the hire.
--   - registrar_credential_id: the teammate_key_manager credential that
--     registered it, so revoking that credential stops the keys it made.
-- teammate_keys_bound keeps every working key bound to both.
--
-- Existing keys. A key granted by the teammate's present owner is bound to
-- that owner. A key a project admin granted for someone else's teammate
-- cannot say who owned the teammate then, and is revoked. A key is bound to
-- its project's teammate_key_manager credential when the project has only
-- ever had one (credentials are revoked, never deleted, so that one
-- registered it); in a project with several, nothing says which registered
-- the key, and it is revoked. Revoked means reason 'removed', now, with no
-- drain, as in 0055; a key already revoked keeps its time and reason.
-- Grants not yet used were made before the owner was recorded and register
-- nothing: they are left to expire.
--
-- The backfill reads users and writes teammate_keys under FORCE ROW LEVEL
-- SECURITY, one project at a time with app.current_project_id set for this
-- transaction, so no table's row security is lifted and users is not
-- locked. projects and project_credentials have no row security (0016).
--
-- revoked_teammate_claims records a claim revoked before any key was
-- registered for it, so a registration that arrives afterwards is refused.
-- The index on teammate_keys serves a teammate's key listing.
--
-- Locks: ALTER TABLE takes ACCESS EXCLUSIVE on hire_grants and
-- teammate_keys, both small, for the rest of the transaction; lock_timeout
-- bounds the wait. On a timeout the file rolls back and version 77 is left
-- dirty: `identity migrate force 76`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

ALTER TABLE hire_grants ADD COLUMN teammate_owner_id TEXT NOT NULL DEFAULT '';

ALTER TABLE teammate_keys
    ADD COLUMN teammate_owner_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN registrar_credential_id TEXT NOT NULL DEFAULT '';

DO $$
DECLARE
    project TEXT;
    now_ms BIGINT := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT;
BEGIN
    FOR project IN SELECT id FROM projects LOOP
        PERFORM set_config('app.current_project_id', project, true);
        UPDATE teammate_keys k
           SET teammate_owner_id = u.owner_user_id
          FROM users u
         WHERE k.project_id = project AND u.project_id = project AND u.id = k.teammate_id
           AND u.kind = 'agent' AND u.owner_user_id <> '' AND u.owner_user_id = k.owner_user_id;
        UPDATE teammate_keys k
           SET registrar_credential_id = c.id
          FROM (SELECT min(id) AS id FROM project_credentials
                 WHERE project_id = project AND kind = 'teammate_key_manager'
                HAVING count(*) = 1) c
         WHERE k.project_id = project AND k.grant_id <> '';
        UPDATE teammate_keys
           SET revoked_at_ms = now_ms, revocation_reason = 'removed'
         WHERE project_id = project AND (revoked_at_ms = 0 OR revoked_at_ms > now_ms)
           AND (teammate_owner_id = '' OR registrar_credential_id = '');
    END LOOP;
END $$;

ALTER TABLE teammate_keys
    ADD CONSTRAINT teammate_keys_bound CHECK (revoked_at_ms <> 0 OR (teammate_owner_id <> '' AND registrar_credential_id <> ''));
CREATE INDEX teammate_keys_teammate_idx ON teammate_keys(project_id,teammate_id,id);

CREATE TABLE revoked_teammate_claims (
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 claim_id TEXT COLLATE "C" NOT NULL,
 revoked_at_ms BIGINT NOT NULL CHECK (revoked_at_ms > 0),
 revocation_reason TEXT NOT NULL CHECK (revocation_reason <> ''),
 PRIMARY KEY(project_id,claim_id)
);
CREATE INDEX revoked_teammate_claims_sweep_idx ON revoked_teammate_claims(project_id,revoked_at_ms,claim_id);
ALTER TABLE revoked_teammate_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE revoked_teammate_claims FORCE ROW LEVEL SECURITY;
CREATE POLICY revoked_teammate_claims_project_isolation ON revoked_teammate_claims USING (project_id=current_setting('app.current_project_id',true));
