-- 0090_add_project_limits_settings.up.sql
--
-- The project's new rate_limits, invitations, managed_help and retention
-- settings sections join the sections whose change does not revoke delegated
-- non-human identity grants (ADR-0016): they only bound how much a project
-- sends, accepts or keeps, and delegation admission never reads them. A
-- section not on that list revokes every grant of the project when it
-- changes, so the list in non_human_identity_delegation_authority_settings,
-- last written by 0089, is replaced with those four added and nothing else
-- changed. (The tenants section was already on it.)
--
-- Locks: CREATE OR REPLACE FUNCTION only; no table is rewritten. On any
-- failure the file rolls back and version 90 is left dirty:
-- `identity migrate force 89`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','idv','invitations','managed_help','non_human_identities','oidc_provider','phone','rate_limits','retention','tenants']
 END
$$;
