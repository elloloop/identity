-- 0096_add_saml_idp_settings_authority.up.sql
--
-- The project's saml_idp settings section (whether it serves SAML, where its
-- signing key comes from, the sealed signing key and the retiring
-- certificate) joins the sections whose change does not revoke delegated
-- non-human identity grants (ADR-0016): delegation admission never reads it,
-- and rotating a project's SAML signing key rewrites the section. A section
-- not on that list revokes every grant of the project when it changes, so
-- the list in non_human_identity_delegation_authority_settings, last written
-- by 0089, is replaced with 'saml_idp' added and nothing else changed.
--
-- Locks: CREATE OR REPLACE FUNCTION only.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
   (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
   '{}'::jsonb)) ELSE config END
  - ARRAY['accounts','anonymous','branding','console','cors','email_delivery','guardian','idv','non_human_identities','oidc_provider','phone','saml_idp','tenants']
 END
$$;
