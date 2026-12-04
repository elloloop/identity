-- 0046_add_oauth_client_consent_revision.down.sql
--
-- The trigger fires on every revision change again and consent_revision is
-- dropped. A grant is bound to the consent_revision it was approved under,
-- and the release before this one compares it with revision, so a grant whose
-- client had a scope added since is refused by that release: it fails closed,
-- and its owner approves it again.
DROP TRIGGER non_human_identity_delegation_client_update;
ALTER TABLE oauth_clients DROP COLUMN consent_revision;
CREATE TRIGGER non_human_identity_delegation_client_update AFTER UPDATE OF revision ON oauth_clients WHEN OLD.revision IS NOT NEW.revision BEGIN UPDATE non_human_identity_authorizations SET revoked_at_ms=MAX(1,CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)),revision=revision+1 WHERE project_id=OLD.project_id AND client_id=OLD.id AND revoked_at_ms=0; END;
