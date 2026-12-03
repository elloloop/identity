-- 0042_add_oidc_authorization_requester.down.sql (sqlite)
DROP INDEX IF EXISTS oidc_authorizations_pending_requester_idx;
ALTER TABLE oidc_authorizations DROP COLUMN requester_digest;
