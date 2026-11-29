-- 0078_rename_non_human_identity_keys.up.sql
--
-- Renames the tables behind non-human identity keys, and everything that
-- hangs off them, to the names the feature has from v5.0.0 (ADR-0024). Its
-- first names described one way of using it; nothing it stores is specific to
-- that use. Every row is kept.
--
--   teammate_keys            -> non_human_identity_keys
--   teammate_key_challenges  -> non_human_identity_key_challenges
--   hire_grants              -> non_human_identity_key_approvals
--   revoked_teammate_claims  -> non_human_identity_key_revoked_external_ids
--
-- Columns: claim_id -> external_id, teammate_id -> agent_user_id, grant_id ->
-- approval_id, teammate_owner_id -> agent_owner_user_id, used_claim_id ->
-- used_external_id, registrar_credential_id -> provisioner_credential_id.
-- owner_user_id on a key and on an approval was the person who approved,
-- never the agent's owner, and becomes approved_by_user_id. Constraints,
-- indexes and row security policies take their table's new name; row
-- security stays enabled and forced on all four tables, and a renamed policy
-- keeps its expression. One name is shortened: the check on a revoked
-- external id's reason is
-- non_human_identity_key_revoked_external_ids_reason_check, since the
-- column's full name would pass PostgreSQL's 63-byte limit on names.
--
-- Labels where there were named columns. A key recorded company_id and
-- workstation_id, and an approval company_id and placement_id. Identity
-- could verify none of them, so it no longer names them: a key and an
-- approval each carry labels, a JSON object of the provisioning service's
-- own names and values. Each old column becomes a label under its old name
-- (a blank one becomes no label), so a key's tokens carry the values they
-- carried, and an approval still asks a registration for the placement and
-- company it was made for.
--
-- Stored values. The credential kind 'teammate_key_manager' becomes
-- 'non_human_identity_key_provisioner', on revoked credentials too, and the
-- kind CHECK lists the new name. Three revocation reasons are renamed, on
-- keys and on external ids revoked before they had a key: 'released' ->
-- 'unenrolled', 'reclaimed' -> 'retired', 'drifted' -> 'key_compromised'.
-- 'removed' and 'stopped' stay.
--
-- The data updates run under FORCE ROW LEVEL SECURITY, one project at a
-- time with app.current_project_id set for this transaction, as in 0077.
-- projects and project_credentials have no row security (0016).
--
-- A server of the previous release reads the old names: with the feature on
-- it fails every non-human identity key call from this migration on, and its
-- sweeper logs an error each pass. Nothing else it serves reads these tables.
--
-- Locks: each ALTER TABLE takes ACCESS EXCLUSIVE on its table, all of them
-- small, for the rest of the transaction; project_credentials is taken last,
-- after the tables a non-human identity key statement reads before it.
-- lock_timeout bounds each wait. On a timeout, or a deadlock with a call
-- still running, the file rolls back and version 78 is left dirty: `identity
-- migrate force 77`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

ALTER TABLE teammate_keys RENAME TO non_human_identity_keys;
ALTER TABLE non_human_identity_keys RENAME COLUMN claim_id TO external_id;
ALTER TABLE non_human_identity_keys RENAME COLUMN teammate_id TO agent_user_id;
ALTER TABLE non_human_identity_keys RENAME COLUMN grant_id TO approval_id;
ALTER TABLE non_human_identity_keys RENAME COLUMN owner_user_id TO approved_by_user_id;
ALTER TABLE non_human_identity_keys RENAME COLUMN teammate_owner_id TO agent_owner_user_id;
ALTER TABLE non_human_identity_keys RENAME COLUMN registrar_credential_id TO provisioner_credential_id;
ALTER TABLE non_human_identity_keys
    ADD COLUMN labels JSONB NOT NULL DEFAULT '{}' CONSTRAINT non_human_identity_keys_labels_check CHECK (jsonb_typeof(labels) = 'object');
ALTER TABLE non_human_identity_keys RENAME CONSTRAINT teammate_keys_pkey TO non_human_identity_keys_pkey;
ALTER TABLE non_human_identity_keys RENAME CONSTRAINT teammate_keys_project_id_claim_id_key TO non_human_identity_keys_project_id_external_id_key;
ALTER TABLE non_human_identity_keys RENAME CONSTRAINT teammate_keys_project_id_public_key_key TO non_human_identity_keys_project_id_public_key_key;
ALTER TABLE non_human_identity_keys RENAME CONSTRAINT teammate_keys_project_id_fkey TO non_human_identity_keys_project_id_fkey;
ALTER TABLE non_human_identity_keys RENAME CONSTRAINT teammate_keys_algorithm_check TO non_human_identity_keys_algorithm_check;
ALTER TABLE non_human_identity_keys RENAME CONSTRAINT teammate_keys_created_at_ms_check TO non_human_identity_keys_created_at_ms_check;
ALTER TABLE non_human_identity_keys RENAME CONSTRAINT teammate_keys_check TO non_human_identity_keys_check;
ALTER TABLE non_human_identity_keys RENAME CONSTRAINT teammate_keys_granted TO non_human_identity_keys_approved;
ALTER TABLE non_human_identity_keys RENAME CONSTRAINT teammate_keys_bound TO non_human_identity_keys_bound;
ALTER INDEX teammate_keys_revoked_idx RENAME TO non_human_identity_keys_revoked_idx;
ALTER INDEX teammate_keys_teammate_idx RENAME TO non_human_identity_keys_agent_idx;
ALTER POLICY teammate_keys_project_isolation ON non_human_identity_keys RENAME TO non_human_identity_keys_project_isolation;

ALTER TABLE teammate_key_challenges RENAME TO non_human_identity_key_challenges;
ALTER TABLE non_human_identity_key_challenges RENAME CONSTRAINT teammate_key_challenges_pkey TO non_human_identity_key_challenges_pkey;
ALTER TABLE non_human_identity_key_challenges RENAME CONSTRAINT teammate_key_challenges_project_id_key_id_fkey TO non_human_identity_key_challenges_project_id_key_id_fkey;
ALTER TABLE non_human_identity_key_challenges RENAME CONSTRAINT teammate_key_challenges_check TO non_human_identity_key_challenges_check;
ALTER INDEX teammate_key_challenges_key_idx RENAME TO non_human_identity_key_challenges_key_idx;
ALTER INDEX teammate_key_challenges_sweep_idx RENAME TO non_human_identity_key_challenges_sweep_idx;
ALTER POLICY teammate_key_challenges_project_isolation ON non_human_identity_key_challenges RENAME TO non_human_identity_key_challenges_project_isolation;

ALTER TABLE hire_grants RENAME TO non_human_identity_key_approvals;
ALTER TABLE non_human_identity_key_approvals RENAME COLUMN owner_user_id TO approved_by_user_id;
ALTER TABLE non_human_identity_key_approvals RENAME COLUMN teammate_id TO agent_user_id;
ALTER TABLE non_human_identity_key_approvals RENAME COLUMN used_claim_id TO used_external_id;
ALTER TABLE non_human_identity_key_approvals RENAME COLUMN teammate_owner_id TO agent_owner_user_id;
ALTER TABLE non_human_identity_key_approvals
    ADD COLUMN labels JSONB NOT NULL DEFAULT '{}' CONSTRAINT non_human_identity_key_approvals_labels_check CHECK (jsonb_typeof(labels) = 'object');
ALTER TABLE non_human_identity_key_approvals RENAME CONSTRAINT hire_grants_pkey TO non_human_identity_key_approvals_pkey;
ALTER TABLE non_human_identity_key_approvals RENAME CONSTRAINT hire_grants_project_id_fkey TO non_human_identity_key_approvals_project_id_fkey;
ALTER TABLE non_human_identity_key_approvals RENAME CONSTRAINT hire_grants_owner_user_id_check TO non_human_identity_key_approvals_approved_by_user_id_check;
ALTER TABLE non_human_identity_key_approvals RENAME CONSTRAINT hire_grants_created_at_ms_check TO non_human_identity_key_approvals_created_at_ms_check;
ALTER TABLE non_human_identity_key_approvals RENAME CONSTRAINT hire_grants_check TO non_human_identity_key_approvals_check;
ALTER TABLE non_human_identity_key_approvals RENAME CONSTRAINT hire_grants_check1 TO non_human_identity_key_approvals_check1;
ALTER INDEX hire_grants_sweep_idx RENAME TO non_human_identity_key_approvals_sweep_idx;
ALTER POLICY hire_grants_project_isolation ON non_human_identity_key_approvals RENAME TO non_human_identity_key_approvals_project_isolation;

ALTER TABLE revoked_teammate_claims RENAME TO non_human_identity_key_revoked_external_ids;
ALTER TABLE non_human_identity_key_revoked_external_ids RENAME COLUMN claim_id TO external_id;
ALTER TABLE non_human_identity_key_revoked_external_ids RENAME CONSTRAINT revoked_teammate_claims_pkey TO non_human_identity_key_revoked_external_ids_pkey;
ALTER TABLE non_human_identity_key_revoked_external_ids RENAME CONSTRAINT revoked_teammate_claims_project_id_fkey TO non_human_identity_key_revoked_external_ids_project_id_fkey;
ALTER TABLE non_human_identity_key_revoked_external_ids RENAME CONSTRAINT revoked_teammate_claims_revoked_at_ms_check TO non_human_identity_key_revoked_external_ids_revoked_at_ms_check;
ALTER TABLE non_human_identity_key_revoked_external_ids RENAME CONSTRAINT revoked_teammate_claims_revocation_reason_check TO non_human_identity_key_revoked_external_ids_reason_check;
ALTER INDEX revoked_teammate_claims_sweep_idx RENAME TO non_human_identity_key_revoked_external_ids_sweep_idx;
ALTER POLICY revoked_teammate_claims_project_isolation ON non_human_identity_key_revoked_external_ids RENAME TO non_human_identity_key_revoked_external_ids_project_isolation;

DO $$
DECLARE
    project TEXT;
BEGIN
    FOR project IN SELECT id FROM projects LOOP
        PERFORM set_config('app.current_project_id', project, true);
        UPDATE non_human_identity_keys
           SET labels = jsonb_strip_nulls(jsonb_build_object(
                   'company_id', NULLIF(company_id, ''),
                   'workstation_id', NULLIF(workstation_id, ''))),
               revocation_reason = CASE revocation_reason
                   WHEN 'released' THEN 'unenrolled'
                   WHEN 'reclaimed' THEN 'retired'
                   WHEN 'drifted' THEN 'key_compromised'
                   ELSE revocation_reason END
         WHERE project_id = project;
        UPDATE non_human_identity_key_approvals
           SET labels = jsonb_strip_nulls(jsonb_build_object(
                   'company_id', NULLIF(company_id, ''),
                   'placement_id', NULLIF(placement_id, '')))
         WHERE project_id = project;
        UPDATE non_human_identity_key_revoked_external_ids
           SET revocation_reason = CASE revocation_reason
                   WHEN 'released' THEN 'unenrolled'
                   WHEN 'reclaimed' THEN 'retired'
                   WHEN 'drifted' THEN 'key_compromised' END
         WHERE project_id = project AND revocation_reason IN ('released','reclaimed','drifted');
    END LOOP;
END $$;

ALTER TABLE non_human_identity_keys DROP COLUMN company_id, DROP COLUMN workstation_id;
ALTER TABLE non_human_identity_key_approvals DROP COLUMN company_id, DROP COLUMN placement_id;

ALTER TABLE project_credentials DROP CONSTRAINT project_credentials_kind_check;
UPDATE project_credentials SET kind = 'non_human_identity_key_provisioner' WHERE kind = 'teammate_key_manager';
ALTER TABLE project_credentials ADD CONSTRAINT project_credentials_kind_check
    CHECK (kind IN ('publishable','secret','mtls','directory_reader','non_human_identity_key_provisioner','tenant_operator','managed_child_reader','account_classifier'));
