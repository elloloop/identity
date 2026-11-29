-- 0075_add_project_owner_admissions.down.sql
--
-- Drops the appointments still waiting on a person: invitations nobody has
-- accepted and claims nobody has redeemed. The memberships already granted
-- stay (project_members), and so do the developer accounts an invitation
-- created, waiting for a link that no longer makes them an owner.
SET LOCAL lock_timeout = '10s';

DROP TABLE IF EXISTS project_owner_admissions;
