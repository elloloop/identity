-- 0084_add_membership_role_granted_by.up.sql
--
-- Records who granted the role a tenant membership holds now: the granting
-- account's id, or 'operator' for the operator. The reach rule (ADR-0025 §8)
-- reads it to tell a tenant role an identity's owner may be held to from one
-- a stranger gave it.
--
-- Every row that exists gets '', which names nobody: nothing says who gave it
-- its role, and a role with no provenance never counts against an identity's
-- owner. The default is only for the rows that exist; every write that sets
-- a role sets this too.
--
-- The column is added with a constant default, which PostgreSQL stores in the
-- catalog without rewriting the table. The ALTER takes an ACCESS EXCLUSIVE
-- lock on tenant_memberships that lasts for the file, a catalog change only;
-- lock_timeout bounds the wait to acquire it, as in 0053. On a timeout the
-- file rolls back and version 84 is left dirty: `identity migrate force 83`,
-- then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

ALTER TABLE tenant_memberships ADD COLUMN role_granted_by TEXT NOT NULL DEFAULT '';
