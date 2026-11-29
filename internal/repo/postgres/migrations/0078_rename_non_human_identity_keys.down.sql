-- 0078_rename_non_human_identity_keys.down.sql
--
-- Gives the tables behind non-human identity keys, their columns,
-- constraints, indexes and policies, the provisioning credential's kind and
-- the three renamed revocation reasons the names the previous release reads.
-- Every row is kept.
--
-- What does not come back. The previous release names three values where a
-- row now has labels, so each column is filled from the label of its name
-- and every other label is dropped. A key or an approval made before the up
-- migration gets back what it had. One made after it has those columns only
-- if its provisioning service still sends labels under those names; without
-- them the columns are blank, the previous release issues no token for the
-- key, and the approval registers nothing there.
SET LOCAL lock_timeout = '10s';

ALTER TABLE non_human_identity_keys RENAME TO teammate_keys;
ALTER TABLE teammate_keys RENAME COLUMN external_id TO claim_id;
ALTER TABLE teammate_keys RENAME COLUMN agent_user_id TO teammate_id;
ALTER TABLE teammate_keys RENAME COLUMN approval_id TO grant_id;
ALTER TABLE teammate_keys RENAME COLUMN approved_by_user_id TO owner_user_id;
ALTER TABLE teammate_keys RENAME COLUMN agent_owner_user_id TO teammate_owner_id;
ALTER TABLE teammate_keys RENAME COLUMN provisioner_credential_id TO registrar_credential_id;
ALTER TABLE teammate_keys
    ADD COLUMN company_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN workstation_id TEXT NOT NULL DEFAULT '';
ALTER TABLE teammate_keys RENAME CONSTRAINT non_human_identity_keys_pkey TO teammate_keys_pkey;
ALTER TABLE teammate_keys RENAME CONSTRAINT non_human_identity_keys_project_id_external_id_key TO teammate_keys_project_id_claim_id_key;
ALTER TABLE teammate_keys RENAME CONSTRAINT non_human_identity_keys_project_id_public_key_key TO teammate_keys_project_id_public_key_key;
ALTER TABLE teammate_keys RENAME CONSTRAINT non_human_identity_keys_project_id_fkey TO teammate_keys_project_id_fkey;
ALTER TABLE teammate_keys RENAME CONSTRAINT non_human_identity_keys_algorithm_check TO teammate_keys_algorithm_check;
ALTER TABLE teammate_keys RENAME CONSTRAINT non_human_identity_keys_created_at_ms_check TO teammate_keys_created_at_ms_check;
ALTER TABLE teammate_keys RENAME CONSTRAINT non_human_identity_keys_check TO teammate_keys_check;
ALTER TABLE teammate_keys RENAME CONSTRAINT non_human_identity_keys_approved TO teammate_keys_granted;
ALTER TABLE teammate_keys RENAME CONSTRAINT non_human_identity_keys_bound TO teammate_keys_bound;
ALTER INDEX non_human_identity_keys_revoked_idx RENAME TO teammate_keys_revoked_idx;
ALTER INDEX non_human_identity_keys_agent_idx RENAME TO teammate_keys_teammate_idx;
ALTER POLICY non_human_identity_keys_project_isolation ON teammate_keys RENAME TO teammate_keys_project_isolation;

ALTER TABLE non_human_identity_key_challenges RENAME TO teammate_key_challenges;
ALTER TABLE teammate_key_challenges RENAME CONSTRAINT non_human_identity_key_challenges_pkey TO teammate_key_challenges_pkey;
ALTER TABLE teammate_key_challenges RENAME CONSTRAINT non_human_identity_key_challenges_project_id_key_id_fkey TO teammate_key_challenges_project_id_key_id_fkey;
ALTER TABLE teammate_key_challenges RENAME CONSTRAINT non_human_identity_key_challenges_check TO teammate_key_challenges_check;
ALTER INDEX non_human_identity_key_challenges_key_idx RENAME TO teammate_key_challenges_key_idx;
ALTER INDEX non_human_identity_key_challenges_sweep_idx RENAME TO teammate_key_challenges_sweep_idx;
ALTER POLICY non_human_identity_key_challenges_project_isolation ON teammate_key_challenges RENAME TO teammate_key_challenges_project_isolation;

ALTER TABLE non_human_identity_key_approvals RENAME TO hire_grants;
ALTER TABLE hire_grants RENAME COLUMN approved_by_user_id TO owner_user_id;
ALTER TABLE hire_grants RENAME COLUMN agent_user_id TO teammate_id;
ALTER TABLE hire_grants RENAME COLUMN used_external_id TO used_claim_id;
ALTER TABLE hire_grants RENAME COLUMN agent_owner_user_id TO teammate_owner_id;
ALTER TABLE hire_grants
    ADD COLUMN placement_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN company_id TEXT NOT NULL DEFAULT '';
ALTER TABLE hire_grants RENAME CONSTRAINT non_human_identity_key_approvals_pkey TO hire_grants_pkey;
ALTER TABLE hire_grants RENAME CONSTRAINT non_human_identity_key_approvals_project_id_fkey TO hire_grants_project_id_fkey;
ALTER TABLE hire_grants RENAME CONSTRAINT non_human_identity_key_approvals_approved_by_user_id_check TO hire_grants_owner_user_id_check;
ALTER TABLE hire_grants RENAME CONSTRAINT non_human_identity_key_approvals_created_at_ms_check TO hire_grants_created_at_ms_check;
ALTER TABLE hire_grants RENAME CONSTRAINT non_human_identity_key_approvals_check TO hire_grants_check;
ALTER TABLE hire_grants RENAME CONSTRAINT non_human_identity_key_approvals_check1 TO hire_grants_check1;
ALTER INDEX non_human_identity_key_approvals_sweep_idx RENAME TO hire_grants_sweep_idx;
ALTER POLICY non_human_identity_key_approvals_project_isolation ON hire_grants RENAME TO hire_grants_project_isolation;

ALTER TABLE non_human_identity_key_revoked_external_ids RENAME TO revoked_teammate_claims;
ALTER TABLE revoked_teammate_claims RENAME COLUMN external_id TO claim_id;
ALTER TABLE revoked_teammate_claims RENAME CONSTRAINT non_human_identity_key_revoked_external_ids_pkey TO revoked_teammate_claims_pkey;
ALTER TABLE revoked_teammate_claims RENAME CONSTRAINT non_human_identity_key_revoked_external_ids_project_id_fkey TO revoked_teammate_claims_project_id_fkey;
ALTER TABLE revoked_teammate_claims RENAME CONSTRAINT non_human_identity_key_revoked_external_ids_revoked_at_ms_check TO revoked_teammate_claims_revoked_at_ms_check;
ALTER TABLE revoked_teammate_claims RENAME CONSTRAINT non_human_identity_key_revoked_external_ids_reason_check TO revoked_teammate_claims_revocation_reason_check;
ALTER INDEX non_human_identity_key_revoked_external_ids_sweep_idx RENAME TO revoked_teammate_claims_sweep_idx;
ALTER POLICY non_human_identity_key_revoked_external_ids_project_isolation ON revoked_teammate_claims RENAME TO revoked_teammate_claims_project_isolation;

DO $$
DECLARE
    project TEXT;
BEGIN
    FOR project IN SELECT id FROM projects LOOP
        PERFORM set_config('app.current_project_id', project, true);
        UPDATE teammate_keys
           SET company_id = COALESCE(labels->>'company_id', ''),
               workstation_id = COALESCE(labels->>'workstation_id', ''),
               revocation_reason = CASE revocation_reason
                   WHEN 'unenrolled' THEN 'released'
                   WHEN 'retired' THEN 'reclaimed'
                   WHEN 'key_compromised' THEN 'drifted'
                   ELSE revocation_reason END
         WHERE project_id = project;
        UPDATE hire_grants
           SET company_id = COALESCE(labels->>'company_id', ''),
               placement_id = COALESCE(labels->>'placement_id', '')
         WHERE project_id = project;
        UPDATE revoked_teammate_claims
           SET revocation_reason = CASE revocation_reason
                   WHEN 'unenrolled' THEN 'released'
                   WHEN 'retired' THEN 'reclaimed'
                   WHEN 'key_compromised' THEN 'drifted' END
         WHERE project_id = project AND revocation_reason IN ('unenrolled','retired','key_compromised');
    END LOOP;
END $$;

ALTER TABLE teammate_keys
    DROP COLUMN labels,
    ALTER COLUMN company_id DROP DEFAULT,
    ALTER COLUMN workstation_id DROP DEFAULT;
ALTER TABLE hire_grants
    DROP COLUMN labels,
    ALTER COLUMN placement_id DROP DEFAULT,
    ALTER COLUMN company_id DROP DEFAULT;

ALTER TABLE project_credentials DROP CONSTRAINT project_credentials_kind_check;
UPDATE project_credentials SET kind = 'teammate_key_manager' WHERE kind = 'non_human_identity_key_provisioner';
ALTER TABLE project_credentials ADD CONSTRAINT project_credentials_kind_check
    CHECK (kind IN ('publishable','secret','mtls','directory_reader','teammate_key_manager','tenant_operator','managed_child_reader','account_classifier'));
