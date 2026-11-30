-- 0084_add_membership_role_granted_by.down.sql
--
-- Drops the column. Nothing else reads it, so nothing is lost but the
-- provenance itself, which 0084 cannot restore: a role granted while the
-- column existed has no provenance after a rollback and a second migration.
SET LOCAL lock_timeout = '10s';

ALTER TABLE tenant_memberships DROP COLUMN role_granted_by;
