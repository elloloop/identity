-- 0088_add_upgrade_steps.down.sql
--
-- Drops the record of the data upgrades already run. The next boot of a
-- binary that has them runs each again; they are written to be repeated
-- safely, but a project created since would be adopted like an old one.
SET LOCAL lock_timeout = '10s';

DROP TABLE IF EXISTS upgrade_steps;
