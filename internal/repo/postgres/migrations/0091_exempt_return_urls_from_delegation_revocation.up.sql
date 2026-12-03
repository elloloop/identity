-- 0091_exempt_return_urls_from_delegation_revocation.up.sql
--
-- The project's new return_urls settings section, the app URLs its sign-ins
-- may send a browser back to, joins the sections whose change does not revoke
-- delegated non-human identity grants (ADR-0016): delegation admission never
-- reads it. A section not on that list revokes every grant of the project
-- when it changes, and the boot-time adoption of the host's return URLs
-- (ADR-0027) writes return_urls.source on every existing project, so without
-- this every delegated grant would be revoked by the upgrade. The list in
-- non_human_identity_delegation_authority_settings, last written by 0090, is
-- replaced with 'return_urls' added and nothing else changed.
--
-- Locks: CREATE OR REPLACE FUNCTION only. On a failure the file rolls back
-- and version 91 is left dirty: `identity migrate force 90`, then
-- `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','idv','invitations','managed_help','non_human_identities','oidc_provider','phone','rate_limits','retention','return_urls','tenants']
 END
$$;
