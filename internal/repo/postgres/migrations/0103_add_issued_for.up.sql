-- 0103_add_issued_for.up.sql
--
-- For telling an answer that was lost from a token that two hold.
--
-- A refresh token that is used gets the next one in the answer, and nothing
-- said for which token one was given out. So a used token that came late was
-- taken for a copy, also where the answer had never arrived. Now the next one
-- names it (refresh_tokens.issued_for). Where none that was given out for a
-- token was ever used, its answer was lost: these are taken back
-- (refresh_tokens.retired_at_ms), and the token is answered anew. The same for
-- what programs and apps renew with (program_tokens, app_renewals). Those have
-- no id, so the digest of the token stands for it.
--
-- It only adds columns that may be empty, and it fills in none: nobody knows
-- what an older token was given out for, and such a token is treated as before.
-- A server of the release before this one that runs goes on running after it. A
-- token that was taken back is also written down as used, long ago, so that
-- server refuses it as a copy and ends its session, its grant or its app session.
--
-- Locks: ACCESS EXCLUSIVE on refresh_tokens, program_tokens and app_renewals, all
-- three before anything is changed and until the end. Renewals wait behind it
-- from the moment it begins to wait for the first. A lock_timeout counts for
-- each table alone, so three of them could add up. The statement_timeout counts
-- for the one statement that takes all three: after 5 seconds it gives up. Once
-- it has them no row is read or written, so the rest takes a moment.
--
-- When it gives up, or the database ends it for a deadlock with a call that
-- holds one of the tables, it changes nothing and leaves version 103 dirty:
-- `identity migrate force 102`, then `identity migrate` again.
SET LOCAL statement_timeout = '5s';

LOCK TABLE refresh_tokens, program_tokens, app_renewals IN ACCESS EXCLUSIVE MODE;

ALTER TABLE refresh_tokens
    ADD COLUMN issued_for    TEXT,
    ADD COLUMN retired_at_ms BIGINT;
ALTER TABLE program_tokens
    ADD COLUMN issued_for    BYTEA,
    ADD COLUMN retired_at_ms BIGINT;
ALTER TABLE app_renewals
    ADD COLUMN issued_for    BYTEA,
    ADD COLUMN retired_at_ms BIGINT;

COMMENT ON COLUMN refresh_tokens.issued_for IS 'The id of the token it was given out for at a renewal. Empty for one that a sign-in gave. NULL where nobody knows, as a release before 8.2.0 wrote it.';
COMMENT ON COLUMN refresh_tokens.retired_at_ms IS 'When it was taken back unused, as the answer that carried it was lost. NULL is never. It counts as used from then on.';
COMMENT ON COLUMN program_tokens.issued_for IS 'The digest of the refresh token it was given out for. Empty for the first of a grant. NULL for one made by hand, and where nobody knows, as a release before 8.2.0 wrote it.';
COMMENT ON COLUMN program_tokens.retired_at_ms IS 'When it was taken back unused, as the answer that carried it was lost. NULL is never. It counts as used from then on.';
COMMENT ON COLUMN app_renewals.issued_for IS 'The digest of the token it was given out for. Empty for the first of an app session. NULL where nobody knows, as a release before 8.2.0 wrote it.';
COMMENT ON COLUMN app_renewals.retired_at_ms IS 'When it was taken back unused, as the answer that carried it was lost. NULL is never. It counts as used from then on, and the access token given out with it has stopped.';

-- What these two said before is no longer so: a later showing is not always a copy.
COMMENT ON COLUMN program_tokens.used_at_ms IS 'When it was first traded, or a time long ago once it was taken back. The same one again within the project''s replay_seconds is answered with a token of its own. Later it is answered anew where nothing that was given out for it was ever used, and else ends the grant. Where replay_seconds is 0 it always ends it. 0: not yet.';
COMMENT ON COLUMN app_renewals.used_at_ms IS 'When it was first traded, or a time long ago once it was taken back. The same one again within the project''s replay_seconds is answered with a token of its own. Later it is answered anew where nothing that was given out for it was ever used, and else ends the app session. Where replay_seconds is 0 it always ends it. 0: not yet.';
