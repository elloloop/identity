-- 0096_add_saml_idp_settings_authority.up.sql
--
-- The project's saml_idp settings section (whether it serves SAML, where its
-- signing key comes from, the sealed signing key and the retiring
-- certificate) joins the sections whose change does not revoke delegated
-- non-human identity grants (ADR-0016): delegation admission never reads it,
-- and rotating a project's SAML signing key rewrites the section. A section
-- not on that list revokes every grant of the project when it changes, so
-- the list in non_human_identity_delegation_authority_settings, last written
-- by 0092, is replaced with 'saml_idp' added. The function is replaced whole,
-- so it keeps every exemption the migrations before this one wrote, and
-- setting login.source aside.
--
-- Locks: CREATE OR REPLACE FUNCTION only. lock_timeout bounds the wait for the
-- catalog lock. On a timeout, or any failure, the file rolls back and version
-- 96 is left dirty: `identity migrate force 95`, then `identity migrate` again.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  (SELECT CASE WHEN jsonb_typeof(p->'login') = 'object' THEN
    CASE WHEN (p->'login') - 'source' = '{}'::jsonb THEN p - 'login' ELSE jsonb_set(p, '{login}', (p->'login') - 'source') END
   ELSE p END
   - ARRAY['accounts','anonymous','branding','console','cooldowns','cors','email_delivery','guardian','idv','invitations','lifetimes','managed_help','non_human_identities','oidc_provider','phone','rate_limits','retention','return_urls','saml_idp','sessions','tenants']
   FROM (SELECT CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
    (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
    '{}'::jsonb)) ELSE config END AS p) products)
 END
$$;
