-- 0098_add_oauth_client_consent_revision.down.sql
--
-- The trigger fires on every revision change again and consent_revision is
-- dropped. A grant is bound to the consent_revision it was approved under,
-- and the release before this one compares it with revision, so a grant whose
-- client had a scope added since is refused by that release: it fails closed,
-- and its owner approves it again.
SET LOCAL lock_timeout = '10s';

DROP TRIGGER non_human_identity_delegation_client_update ON oauth_clients;
ALTER TABLE oauth_clients DROP COLUMN consent_revision;
CREATE TRIGGER non_human_identity_delegation_client_update AFTER UPDATE OF revision ON oauth_clients FOR EACH ROW
 WHEN (OLD.revision IS DISTINCT FROM NEW.revision)
 EXECUTE FUNCTION revoke_non_human_identity_delegation_client_authority();
