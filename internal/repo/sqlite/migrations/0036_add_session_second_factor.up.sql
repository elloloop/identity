-- 0036_add_session_second_factor.up.sql
--
-- Mirrors Postgres 0073: a session records whether the sign-in that opened
-- it proved a second factor. Existing sessions read as 0 (false).
ALTER TABLE sessions
    ADD COLUMN second_factor INTEGER NOT NULL DEFAULT 0;
