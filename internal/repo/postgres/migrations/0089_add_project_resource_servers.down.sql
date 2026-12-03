-- 0089_add_project_resource_servers.down.sql
--
-- Drops the projects' resource servers. Their secrets were only ever stored
-- as digests, so a rollback loses the registrations: put them back in
-- GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON for the
-- release rolled back to, and clear the resource_servers_from_environment
-- row of upgrade_steps before upgrading again.
SET LOCAL lock_timeout = '10s';

DROP TABLE IF EXISTS project_resource_servers;
