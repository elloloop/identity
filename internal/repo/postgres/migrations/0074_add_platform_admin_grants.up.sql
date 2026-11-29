-- 0074_add_platform_admin_grants.up.sql
--
-- A platform admin is an account of the staff project
-- (GATEWAY_STAFF_PROJECT_ID) granted the right to act as the operator: every
-- operator RPC then accepts its access token as it accepts the admin secret
-- (ADR-0023). platform_admin_grants records each grant. A grant names the
-- staff project it was made in, so pointing GATEWAY_STAFF_PROJECT_ID at
-- another project leaves the old project's grants without effect.
--
-- It replaces platform_admins (0013): a table of operator emails and password
-- hashes that nothing ever signed in. Its rows conferred nothing, so they are
-- dropped rather than carried over; the first platform admin is made again
-- with CreateFirstPlatformAdmin, which now requires the admin secret.
--
-- Like project_members it is a governance table with no row-level security
-- (0016). Its rows go with the project or the account they name.
--
-- Locks: CREATE TABLE with REFERENCES takes SHARE ROW EXCLUSIVE on projects
-- and users while it adds the foreign-key triggers, blocking writes to them,
-- not reads, for as long as the catalog change takes; DROP TABLE takes
-- ACCESS EXCLUSIVE on platform_admins, which nothing reads. lock_timeout
-- bounds the wait. On a timeout the file rolls back and version 74 is left
-- dirty: `identity migrate force 73`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS platform_admin_grants (
    project_id     TEXT   NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id        TEXT   NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    granted_by     TEXT   NOT NULL DEFAULT '',
    created_at_ms  BIGINT NOT NULL,
    PRIMARY KEY (project_id, user_id)
);
CREATE INDEX IF NOT EXISTS platform_admin_grants_user_idx
    ON platform_admin_grants (user_id);

DROP TABLE IF EXISTS platform_admins;
