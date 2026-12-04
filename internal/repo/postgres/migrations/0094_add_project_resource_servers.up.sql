-- 0094_add_project_resource_servers.up.sql
--
-- The resource servers registered for delegated non-human identity OAuth
-- (ADR-0025) become each project's own (ADR-0027): one row per resource
-- server, keyed by project and credential id. resource is the audience its
-- tokens name, unique within the project. secret_sha256 is the digest of
-- the secret it authenticates to the introspection endpoint with; the
-- secret itself is shown once and never stored.
--
-- Like the project data tables it has row-level security, forced, on
-- app.current_project_id (migration 0016): a query sees and writes only the
-- rows of the project its connection is bound to, on top of every query
-- naming its project. Deleting a project deletes its rows.
--
-- What GATEWAY_NON_HUMAN_IDENTITY_DELEGATION_RESOURCE_CREDENTIALS_JSON held is
-- moved into this table by a boot step recorded in upgrade_steps (0088), not
-- here: SQL cannot see the server's environment.
--
-- Locks: CREATE TABLE on a new table; lock_timeout bounds the wait for the
-- projects table the foreign key references.
SET LOCAL lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS project_resource_servers (
    project_id       TEXT   NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    id               TEXT   COLLATE "C" NOT NULL,
    resource         TEXT   COLLATE "C" NOT NULL,
    secret_sha256    BYTEA  NOT NULL CONSTRAINT project_resource_servers_digest_check CHECK (octet_length(secret_sha256) = 32),
    created_at_ms    BIGINT NOT NULL,
    secret_set_at_ms BIGINT NOT NULL,
    PRIMARY KEY (project_id, id),
    CONSTRAINT project_resource_servers_resource_key UNIQUE (project_id, resource)
);

ALTER TABLE project_resource_servers ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_resource_servers FORCE ROW LEVEL SECURITY;
CREATE POLICY project_resource_servers_project_isolation ON project_resource_servers
    USING (project_id = current_setting('app.current_project_id', true));
