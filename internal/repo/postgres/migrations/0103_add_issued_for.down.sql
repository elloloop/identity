-- 0103_add_issued_for.down.sql
--
-- No token is lost on the way back. One that was taken back stays written down
-- as used, so the older release goes on refusing it.
--
-- It waits at most 5 seconds for all three tables together, and changes nothing
-- when it gives up.
SET LOCAL statement_timeout = '5s';

LOCK TABLE refresh_tokens, program_tokens, app_renewals IN ACCESS EXCLUSIVE MODE;

ALTER TABLE app_renewals
    DROP COLUMN retired_at_ms,
    DROP COLUMN issued_for;
ALTER TABLE program_tokens
    DROP COLUMN retired_at_ms,
    DROP COLUMN issued_for;
ALTER TABLE refresh_tokens
    DROP COLUMN retired_at_ms,
    DROP COLUMN issued_for;

COMMENT ON COLUMN app_renewals.used_at_ms IS 'When it was first traded. The same one again within the project''s replay_seconds is answered with a token of its own, and later it is a copy and ends the app session. 0: not yet.';
COMMENT ON COLUMN program_tokens.used_at_ms IS 'When it was first traded. The same one again within the project''s replay_seconds is answered with a token of its own, and later ends the grant. 0: not yet.';
