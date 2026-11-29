-- 0073_add_session_second_factor.down.sql
--
-- Drops the record of which sessions a second factor opened. A platform
-- admin's operator call needs it, so after a rollback no session passes that
-- check until the column is back.
SET LOCAL lock_timeout = '10s';

ALTER TABLE sessions DROP COLUMN IF EXISTS second_factor;
