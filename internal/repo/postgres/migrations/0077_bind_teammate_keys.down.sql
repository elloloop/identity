-- 0077_bind_teammate_keys.down.sql
--
-- Drops what each key and grant recorded about the teammate's owner and the
-- registering credential, and the claims revoked before they had a key. The
-- keys the up migration revoked stay revoked. An older release reads the
-- keys that are left without either binding: a key outlives a change of the
-- teammate's owner when a project admin granted it, and outlives its
-- registering credential.
SET LOCAL lock_timeout = '10s';

DROP TABLE revoked_teammate_claims;
DROP INDEX teammate_keys_teammate_idx;
ALTER TABLE teammate_keys
    DROP CONSTRAINT teammate_keys_bound,
    DROP COLUMN registrar_credential_id,
    DROP COLUMN teammate_owner_id;
ALTER TABLE hire_grants DROP COLUMN teammate_owner_id;
