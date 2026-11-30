-- 0083_validate_non_human_identity_kind.down.sql
--
-- Drops the indexes 0083 built and puts the three checks back as 0082 left them,
-- NOT VALID: a validated constraint cannot be unvalidated, so each is dropped
-- and added again. Nothing is lost; enforcement on write is unchanged.
SET LOCAL lock_timeout = '10s';

DROP INDEX users_project_created_id_human_idx;
DROP INDEX users_project_non_human_idx;

ALTER TABLE users
    DROP CONSTRAINT users_kind_check,
    DROP CONSTRAINT users_non_human_identity_owner_check,
    DROP CONSTRAINT users_non_human_identity_pending_owner_check;
ALTER TABLE users
    ADD CONSTRAINT users_kind_check
        CHECK (identity_kind IN ('human', 'non_human')) NOT VALID,
    ADD CONSTRAINT users_non_human_identity_owner_check
        CHECK ((identity_kind = 'non_human') = (owner_user_id <> '')) NOT VALID,
    ADD CONSTRAINT users_non_human_identity_pending_owner_check
        CHECK (pending_owner_user_id = '' OR identity_kind = 'non_human') NOT VALID;
