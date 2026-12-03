-- 0090_exempt_links_from_non_human_identity_revocation.up.sql
--
-- The project's new links settings section joins the sections whose change
-- does not revoke delegated non-human identity grants (ADR-0016): delegation
-- admission never reads the addresses an email or QR code points at. A
-- section not on that list revokes every grant of the project when it
-- changes, so the list in non_human_identity_delegation_authority_settings,
-- last written by 0089, is replaced with 'links' added and nothing else
-- changed.
--
-- Locks: CREATE OR REPLACE FUNCTION only. On a failure the file rolls back
-- and version 90 is left dirty: `identity migrate force 89`, then
-- `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION only.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','idv','links','non_human_identities','oidc_provider','phone','tenants']
 END
$$;
