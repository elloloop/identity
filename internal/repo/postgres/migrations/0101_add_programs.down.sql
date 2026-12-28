-- 0101_add_programs.down.sql
--
-- Takes programs and companies' groups away again. A company's groups go, as
-- two of one name would not fit the older rule of one name in a project.
-- The apps that were clients in oauth_clients go too, so the next upgrade
-- copies them again. One that signs people in by now is an app of its own and
-- stays.
-- Row security is lifted for the table's owner while they go, as in 0098:
-- under FORCE it would see no project's rows, and the index would fail.
SET LOCAL lock_timeout = '10s';

LOCK TABLE projects, users, groups, project_resource_servers, oauth_clients, oidc_clients, directory_people, apps, app_access,
    tenant_rules IN ACCESS EXCLUSIVE MODE;

DROP TRIGGER older_clients ON oauth_clients;
ALTER TABLE oauth_clients NO FORCE ROW LEVEL SECURITY;
ALTER TABLE oidc_clients NO FORCE ROW LEVEL SECURITY;
DELETE FROM oidc_clients c USING oauth_clients o
 WHERE o.project_id = c.project_id AND o.id = c.id AND c.type = 'public' AND c.scopes = '[]';
ALTER TABLE oidc_clients FORCE ROW LEVEL SECURITY;
ALTER TABLE oauth_clients FORCE ROW LEVEL SECURITY;

DROP TABLE directory_group_people;
ALTER TABLE groups NO FORCE ROW LEVEL SECURITY;
DELETE FROM groups WHERE tenant_id <> '';
ALTER TABLE groups FORCE ROW LEVEL SECURITY;
DROP INDEX groups_one_external_id;
DROP INDEX groups_tenant_name;
DROP INDEX groups_project_name_uidx;
ALTER TABLE groups
  DROP CONSTRAINT groups_directory_tenant_check,
  DROP CONSTRAINT groups_directory_check,
  DROP COLUMN external_id,
  DROP COLUMN by_directory;
CREATE UNIQUE INDEX groups_project_name_uidx ON groups (project_id, name);

ALTER TABLE tenant_rules DROP COLUMN programs;
ALTER TABLE apps DROP COLUMN acts_at;
ALTER TABLE project_resource_servers
  DROP COLUMN updated_at_ms,
  DROP COLUMN updated_by,
  DROP COLUMN revision,
  DROP COLUMN non_human,
  DROP COLUMN places,
  DROP COLUMN scopes,
  DROP COLUMN name;

DROP TABLE program_assertions;
DROP TABLE program_tokens;
DROP TABLE program_requests;
DROP TABLE program_grants;
DROP TABLE program_asks;
DROP TABLE program_words;
DROP TABLE programs;
