-- 0092_add_oauth_client_consent_revision.up.sql
--
-- An OAuth client gets a second revision. revision still advances on every
-- update and is what an update names; consent_revision is the one a delegated
-- grant is bound to, and it stays put on an update that only adds scopes to
-- the client's registered resources. The trigger that revoked a client's
-- delegated grants on every revision change now fires on a consent_revision
-- change instead, so adding a scope no longer revokes them.
--
-- Every existing client's consent_revision is its revision, the revision its
-- grants were bound to, so no grant is revoked by the upgrade. The backfill
-- runs with row security lifted for the table owner only for this
-- transaction, as in 0055: under FORCE it would see no project's rows. The
-- column is added with a constant default, which PostgreSQL stores without
-- rewriting the table, and the default is dropped once every row has its
-- value: every new client sets the column.
--
-- Locks: ACCESS EXCLUSIVE on oauth_clients for the transaction, a table of
-- one row per registered client. On a timeout the file rolls back and
-- version 92 is left dirty: `identity migrate force 91`, then `identity
-- migrate` again.
SET LOCAL lock_timeout = '10s';

DROP TRIGGER non_human_identity_delegation_client_update ON oauth_clients;

ALTER TABLE oauth_clients ADD COLUMN consent_revision BIGINT NOT NULL DEFAULT 1;
ALTER TABLE oauth_clients NO FORCE ROW LEVEL SECURITY;
UPDATE oauth_clients SET consent_revision = revision;
ALTER TABLE oauth_clients FORCE ROW LEVEL SECURITY;
ALTER TABLE oauth_clients ALTER COLUMN consent_revision DROP DEFAULT;
ALTER TABLE oauth_clients ADD CONSTRAINT oauth_clients_consent_revision CHECK (consent_revision > 0 AND consent_revision <= revision);

CREATE TRIGGER non_human_identity_delegation_client_update AFTER UPDATE OF consent_revision ON oauth_clients FOR EACH ROW
 WHEN (OLD.consent_revision IS DISTINCT FROM NEW.consent_revision)
 EXECUTE FUNCTION revoke_non_human_identity_delegation_client_authority();
