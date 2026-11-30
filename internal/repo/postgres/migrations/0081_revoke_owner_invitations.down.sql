-- 0081_revoke_owner_invitations.down.sql
--
-- The up migration changes no schema. The owner invitations and set-up links
-- it revoked stay revoked: nothing records which they were, and under the
-- previous release an owner sends them again.
SET LOCAL lock_timeout = '10s';
