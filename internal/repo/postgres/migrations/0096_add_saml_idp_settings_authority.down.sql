-- 0096_add_saml_idp_settings_authority.down.sql
--
-- The delegation settings list goes back to 0092's, without 'saml_idp': a
-- change to a project's saml_idp section revokes its delegated grants again.
SET LOCAL lock_timeout = '10s';

CREATE OR REPLACE FUNCTION non_human_identity_delegation_authority_settings(config JSONB) RETURNS JSONB LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN jsonb_typeof(config) <> 'object' THEN config ELSE
  (SELECT CASE WHEN jsonb_typeof(p->'login') = 'object' THEN
    CASE WHEN (p->'login') - 'source' = '{}'::jsonb THEN p - 'login' ELSE jsonb_set(p, '{login}', (p->'login') - 'source') END
   ELSE p END
   - ARRAY['accounts','anonymous','branding','console','cooldowns','cors','email_delivery','guardian','idv','invitations','lifetimes','managed_help','non_human_identities','oidc_provider','phone','rate_limits','retention','return_urls','sessions','tenants']
   FROM (SELECT CASE WHEN jsonb_typeof(config->'products') = 'object' THEN jsonb_set(config, '{products}', COALESCE(
    (SELECT jsonb_object_agg(key, CASE WHEN jsonb_typeof(value) = 'object' THEN value - 'branding' ELSE value END) FROM jsonb_each(config->'products')),
    '{}'::jsonb)) ELSE config END AS p) products)
 END
$$;
