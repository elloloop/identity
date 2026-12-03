-- 0089_exempt_idv_from_delegation_revocation.up.sql
--
-- The project's idv settings section, which now holds the project's own
-- identity-verification requirement and its source (ADR-0027), joins the
-- sections whose change does not revoke delegated non-human identity grants
-- (ADR-0016). Delegation admission (admitHuman) reads the requirement every
-- time a grant is used, and revokes the grant when its owner no longer
-- passes it, so a project that starts requiring verification loses the
-- grants of its unverified owners at their next use, and keeps the others.
-- Left off the list, the boot that records the host's requirement on every
-- existing project would revoke every grant of every project.
--
-- The list in non_human_identity_delegation_authority_settings, last written
-- by 0085, is replaced with 'idv' added and nothing else changed.
--
-- Locks: CREATE OR REPLACE FUNCTION only.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','idv','non_human_identities','oidc_provider','phone','tenants']
 END
$$;
