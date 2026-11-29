-- 0073_add_session_second_factor.up.sql
--
-- A session records whether the sign-in that opened it proved a second
-- factor (a TOTP or recovery code after the primary method, or a passkey
-- with user verification). Access tokens do not carry it; a check that
-- needs it, such as a platform admin's operator call, reads the session.
-- Sessions that exist before this migration were not recorded and read as
-- false, which fails closed: such a session must sign in again to reach
-- anything that requires a second factor.
--
-- Locks: ADD COLUMN with a constant default is a catalog-only change on
-- Postgres 11 and later, but it takes ACCESS EXCLUSIVE on sessions for that
-- moment, so lock_timeout bounds the wait. On a timeout the file rolls back
-- and version 73 is left dirty: `identity migrate force 72`, then
-- `identity migrate` again.
SET LOCAL lock_timeout = '10s';

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS second_factor BOOLEAN NOT NULL DEFAULT FALSE;
