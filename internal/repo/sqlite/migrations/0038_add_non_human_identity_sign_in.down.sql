-- 0038_add_non_human_identity_sign_in.down.sql
BEGIN;

DROP TRIGGER non_human_identity_reactivated;
DROP TRIGGER non_human_identity_owner_update;
DROP TRIGGER non_human_identity_owner_delete;
DROP TABLE non_human_identity_states;
DROP TABLE non_human_identity_sessions;
DROP TABLE non_human_identity_assertions;
DROP TABLE non_human_identity_keys;
DROP INDEX users_project_id_id_key;

COMMIT;
