-- 0042_add_oidc_authorization_requester.up.sql
--
-- SQLite mirror of postgres 0086: the SHA-256 digest of the requester's
-- rate-limit subject on each OpenID Connect authorization, so a client's
-- pending requests are bounded per requester as well as in total. Rows that
-- exist get '', which no requester's digest equals.
ALTER TABLE oidc_authorizations
    ADD COLUMN requester_digest TEXT NOT NULL DEFAULT '';
CREATE INDEX oidc_authorizations_pending_requester_idx ON oidc_authorizations (project_id, client_id, requester_digest, expires_at_ms) WHERE status = 'pending' AND revoked_at_ms = 0;
