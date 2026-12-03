-- 0088_add_upgrade_steps.up.sql
--
-- Records the data upgrades the server runs once at boot, which a SQL
-- migration cannot do because they read the server's own configuration. The
-- first is the adoption of the host's default delivery sender by the projects
-- that already rely on it (ADR-0027). A step runs when its name has no row
-- and, once it has finished, writes one, so a later boot does not repeat it
-- and a project created after the upgrade is not given what it did not have.
--
-- Like the other control-plane tables it has no row-level security: it holds
-- no project's data. A new table takes no lock on an existing one.
SET LOCAL lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS upgrade_steps (
    name        TEXT   PRIMARY KEY,
    done_at_ms  BIGINT NOT NULL
);
