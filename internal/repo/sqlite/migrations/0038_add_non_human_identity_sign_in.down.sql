-- 0038_add_non_human_identity_sign_in.down.sql
--
-- Drops what an identity signs in with and what is kept beside its account;
-- the accounts stay. The sessions an identity opened are revoked first, each
-- in its sessions row, the record an access token is checked against:
-- dropping non_human_identity_sessions would otherwise leave those records
-- live, and a token an identity was issued would go on authenticating under
-- the schema that no longer knows it opened one.
BEGIN;

UPDATE sessions SET revoked_at_ms = MAX(1, CAST(ROUND(unixepoch('subsec')*1000) AS INTEGER))
 WHERE revoked_at_ms = 0
   AND EXISTS (SELECT 1 FROM non_human_identity_sessions n WHERE n.project_id = sessions.project_id AND n.sid = sessions.sid);

DROP TRIGGER non_human_identity_reactivated;
DROP TRIGGER non_human_identity_owner_update;
DROP TRIGGER non_human_identity_owner_delete;
DROP TABLE non_human_identity_states;
DROP TABLE non_human_identity_sessions;
DROP TABLE non_human_identity_assertions;
DROP TABLE non_human_identity_retired_keys;
DROP TABLE non_human_identity_keys;
DROP INDEX users_project_id_id_key;

COMMIT;
