-- 0086_add_oidc_authorization_requester.down.sql
--
-- Drops the column and its index. Nothing else reads them: a client's
-- pending requests are then bounded in total only, as before 0086.
SET LOCAL lock_timeout = '10s';

DROP INDEX IF EXISTS oidc_authorizations_pending_requester_idx;
ALTER TABLE oidc_authorizations DROP COLUMN requester_digest;
