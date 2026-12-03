-- 0089_add_project_resource_servers.down.sql
--
-- Drops the projects' resource servers, and the record that the
-- environment's were imported, so upgrading again imports
-- GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON afresh.
-- Their secrets were only ever stored as digests, so a rollback loses the
-- registrations: put them back in that variable for the release rolled back
-- to.
SET LOCAL lock_timeout = '10s';

DROP TABLE IF EXISTS project_resource_servers;
DELETE FROM upgrade_steps WHERE name = 'resource_servers_from_environment';
