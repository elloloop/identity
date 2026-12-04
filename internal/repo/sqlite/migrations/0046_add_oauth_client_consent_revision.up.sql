-- 0046_add_oauth_client_consent_revision.up.sql
--
-- An OAuth client gets a second revision. revision still advances on every
-- update and is what an update names; consent_revision is the one a delegated
-- grant is bound to, and it stays put on an update that only adds scopes to
-- the client's registered resources. The trigger that revoked a client's
-- delegated grants on every revision change now fires on a consent_revision
-- change instead, so adding a scope no longer revokes them.
--
-- Every existing client's consent_revision is its revision, the revision its
-- grants were bound to, so no grant is revoked by the upgrade. SQLite adds a
-- NOT NULL column only with a default, so the column keeps DEFAULT 1; every
-- new client sets it.
DROP TRIGGER non_human_identity_delegation_client_update;

ALTER TABLE oauth_clients ADD COLUMN consent_revision INTEGER NOT NULL DEFAULT 1 CHECK (consent_revision > 0 AND consent_revision <= revision);
UPDATE oauth_clients SET consent_revision = revision;

CREATE TRIGGER non_human_identity_delegation_client_update AFTER UPDATE OF consent_revision ON oauth_clients WHEN OLD.consent_revision IS NOT NEW.consent_revision BEGIN UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND client_id=OLD.id AND revoked_at_ms=0; END;
