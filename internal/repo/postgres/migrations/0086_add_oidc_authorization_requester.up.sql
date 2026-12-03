-- 0086_add_oidc_authorization_requester.up.sql
--
-- Records who asked for each OpenID Connect authorization (ADR-0026 §4): the
-- SHA-256 digest of the requester's rate-limit subject, an IPv4 address or an
-- IPv6 /64. A client's pending requests are bounded per requester as well as
-- in total, so that a few addresses cannot fill the client's whole bound.
--
-- Every row that exists gets '', which no requester's digest equals. Rows
-- still pending at the upgrade count toward their client's total until they
-- expire, ten minutes at most, and toward no requester's share. The default
-- is only for the rows that exist; every new request sets the column.
--
-- The column is added with a constant default, which PostgreSQL stores in the
-- catalog without rewriting the table. The index builds non-CONCURRENTLY,
-- taking a SHARE lock that holds authorization writes for the build; the
-- table holds only rows not yet past their retention, so the build is short.
-- lock_timeout bounds the wait to acquire the locks, as in 0084. On a timeout
-- the file rolls back and version 86 is left dirty: `identity migrate force
-- 85`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

ALTER TABLE oidc_authorizations ADD COLUMN requester_digest TEXT COLLATE "C" NOT NULL DEFAULT '';
-- oidc_authorizations_pending_requester_idx serves the count of one
-- requester's requests to a client awaiting a decision that bounds them
-- (MaxOIDCPendingAuthorizationsPerRequester).
CREATE INDEX oidc_authorizations_pending_requester_idx ON oidc_authorizations (project_id, client_id, requester_digest, expires_at_ms) WHERE status = 'pending' AND revoked_at_ms = 0;
